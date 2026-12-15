#!/bin/sh
# Regression check for security.shed-on-overload: the default is off, and
# when operators enable it the probe logs one start and one end for every DPI
# overload shedding episode, including the number of distinct sessions whose
# packets were not verified. The generated capture starts with an overload
# episode in which no new session is shed, then uses ten one-packet TCP
# sessions to cross a test threshold of ten followed by exactly one new TCP
# session; interleaved ARP packets are session-less and are never counted. A
# separate capture crosses the threshold on its final packet.
#
# Usage: check_shed_on_overload.sh [PROBE] [WORKDIR]
# Overrides via env: RUN_TIMEOUT (seconds per run, default 120).

set -u

PROBE=${1:-./probe}
WORK_DIR=${2:-}
RUN_TIMEOUT=${RUN_TIMEOUT:-120}

export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-print_stacktrace=1}"

SELF_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
GEN=$SELF_DIR/gen_overload_episode_pcap.py

CLEAN=0
if [ -z "$WORK_DIR" ]; then
	WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mmt-shed-on-overload.XXXXXX")
	CLEAN=1
else
	mkdir -p "$WORK_DIR"
fi
# shellcheck disable=SC2317 # invoked by the trap below
cleanup() {
	[ "$CLEAN" -eq 1 ] && rm -rf "$WORK_DIR"
}
trap cleanup EXIT

fail() {
	echo "ERROR: $*" >&2
	exit 2
}

[ -x "$PROBE" ] || fail "probe binary not found or not executable: $PROBE"
command -v python3 >/dev/null || fail "python3 not found"

VERSION=$("$PROBE" -v 2>&1) || fail "'$PROBE -v' failed: $VERSION"
case $VERSION in
*"Modules:"*SECURITY*) ;;
*)
	echo "SKIP shed-on-overload (probe built without SECURITY_MODULE)"
	exit 0
	;;
esac
MMT_BASE=$(printf '%s\n' "$VERSION" | sed -n 's/^- MMT_BASE: //p')
if ! ls "${MMT_BASE:-/opt/mmt}"/security/rules/13.*.so > /dev/null 2>&1; then
	echo "SKIP shed-on-overload (rule 13 of MMT-Security not installed under ${MMT_BASE:-/opt/mmt}/security/rules)"
	exit 0
fi

TIMEOUT=
command -v timeout > /dev/null && TIMEOUT="timeout -s KILL $RUN_TIMEOUT"

EPISODES_PCAP=$WORK_DIR/episodes.pcap
EOF_PCAP=$WORK_DIR/eof-mid-overload.pcap
FINAL_CROSSING_PCAP=$WORK_DIR/final-crossing.pcap
BELOW_PCAP=$WORK_DIR/below-threshold.pcap
python3 "$GEN" "$EPISODES_PCAP" episodes || fail "cannot generate $EPISODES_PCAP"
python3 "$GEN" "$EOF_PCAP" eof || fail "cannot generate $EOF_PCAP"
python3 "$GEN" "$FINAL_CROSSING_PCAP" final-crossing || fail "cannot generate $FINAL_CROSSING_PCAP"
python3 "$GEN" "$BELOW_PCAP" below-threshold || fail "cannot generate $BELOW_PCAP"

write_conf() {
	cat > "$1" <<EOF
probe-id = 3
stack-type = 1
stack-offset = 0
stats-period = 3600
enable-report-version-info = false
input {
	mode = OFFLINE
	source = "$2"
	snap-len = 0
	buffer-size = 0
	timeout = 0
	pcap-filter = ""
}
output {
	format = CSV
	cache-max = 100000
	cache-period = 5
}
file-output {
	enable = true
	output-file = "data.csv"
	output-dir = "$3/"
	sample-file = false
	retain-files = 0
}
thread-nb = 0
thread-queue = 1024
security {
	enable = true
	thread-nb = 0
	exclude-rules = ""
	rules-mask = ""
	output-channel = {file}
	report-rule-description = true
	ignore-remain-flow = true
	input.max-message-size = 60000
	security.max-instances = 100000
	security.smp.ring-size = 1000
	ip-encapsulation-index = LAST
}
session-report {
	enable = false
	output-channel = {file}
}
session-timeout {
	default-session-timeout = 1
	short-session-timeout = 1
	long-session-timeout = 1
	live-session-timeout = 1
	overload-active-sessions = 10
	overload-session-timeout = 1
}
EOF
}

run_probe() {
	name=$1
	pcap=$2
	shed=$3
	outdir=$WORK_DIR/$name-reports
	mkdir -p "$outdir"
	conf=$WORK_DIR/$name.conf
	log=$WORK_DIR/$name.log
	write_conf "$conf" "$pcap" "$outdir"
	if [ -n "$shed" ]; then
		$TIMEOUT "$PROBE" -c "$conf" -X "security.shed-on-overload=$shed" >"$log" 2>&1
	else
		$TIMEOUT "$PROBE" -c "$conf" >"$log" 2>&1
	fi
	echo "$? $log"
}

line_no() {
	pattern=$1
	log=$2
	line=$(grep -n "$pattern" "$log" | tail -n 1 | cut -d: -f1)
	echo "${line:-0}"
}

count_lines() {
	pattern=$1
	log=$2
	grep -c "$pattern" "$log" 2>/dev/null || true
}

shed_counts() {
	sed -n 's/.*DPI session overload shedding episode [0-9][0-9]* ended: \([0-9][0-9]*\) sessions were not verified.*/\1/p' "$1" | tr '\n' ' ' | sed 's/ $//'
}

alert_count() {
	sed -n 's/.*generated \([0-9][0-9]*\) alerts.*/\1/p' "$1" | awk '{ s += $1 } END { print s + 0 }'
}

nb_fail=0
nb_run=0

report_failure() {
	name=$1
	why=$2
	log=$3
	echo "FAIL $name: $why (log: $log)"
	[ "$CLEAN" -eq 1 ] && sed 's/^/    /' "$log" | tail -n 25
	nb_fail=$((nb_fail + 1))
}

check_common() {
	name=$1
	result=$2
	rc=$(printf '%s' "$result" | awk '{print $1}')
	log=$(printf '%s' "$result" | awk '{print $2}')
	problems=""
	[ "$rc" -eq 0 ] || problems="$problems exit=$rc"
	grep -q "reached to the end of pcap file" "$log" || problems="$problems no-eof"
	if grep -qE 'ERROR: (AddressSanitizer|ThreadSanitizer|LeakSanitizer)|runtime error:' "$log"; then
		problems="$problems sanitizer-report"
	fi
	echo "$problems|$log"
}

nb_run=$((nb_run + 1))
result=$(run_probe default-off "$EPISODES_PCAP" "")
check=$(check_common default-off "$result")
problems=${check%%|*}
log=${check#*|}
starts=$(count_lines "DPI session overload shedding episode .* started" "$log")
ends=$(count_lines "DPI session overload shedding episode .* ended" "$log")
legacy_starts=$(count_lines "security verification of sessions created during the DPI session overload is suspended" "$log")
overload_starts=$(count_lines "active sessions reached the overload threshold" "$log")
default_alerts=$(alert_count "$log")
[ "$default_alerts" -gt 0 ] || problems="$problems default-alerts=$default_alerts"
[ "$starts" -eq 0 ] || problems="$problems default-start-lines=$starts"
[ "$ends" -eq 0 ] || problems="$problems default-end-lines=$ends"
[ "$legacy_starts" -eq 0 ] || problems="$problems default-legacy-start-lines=$legacy_starts"
[ "$overload_starts" -eq 3 ] || problems="$problems overload-episodes=$overload_starts"
if [ -z "$problems" ]; then
	echo "PASS default-off (no shedding lines across $overload_starts overload episodes; $default_alerts alerts verified)"
else
	report_failure default-off "$problems" "$log"
fi

nb_run=$((nb_run + 1))
result=$(run_probe overload-episodes "$EPISODES_PCAP" true)
check=$(check_common overload-episodes "$result")
problems=${check%%|*}
log=${check#*|}
starts=$(count_lines "DPI session overload shedding episode .* started" "$log")
ends=$(count_lines "DPI session overload shedding episode .* ended" "$log")
counts=$(shed_counts "$log")
on_alerts=$(alert_count "$log")
last_end=$(line_no "DPI session overload shedding episode .* ended" "$log")
eof_line=$(line_no "reached to the end of pcap file" "$log")
[ "$on_alerts" -lt "$default_alerts" ] || problems="$problems alerts-not-reduced($on_alerts>=$default_alerts)"
[ "$starts" -eq 3 ] || problems="$problems start-lines=$starts"
[ "$ends" -eq 3 ] || problems="$problems end-lines=$ends"
[ "$counts" = "0 1 1" ] || problems="$problems counts='$counts'"
[ "$last_end" -gt 0 ] && [ "$eof_line" -gt "$last_end" ] || problems="$problems end-not-before-eof($last_end>=$eof_line)"
if grep -q "DPI session overload shedding episode 1 started" "$log" && grep -q "DPI session overload shedding episode 2 started" "$log" && grep -q "DPI session overload shedding episode 3 started" "$log"; then
	:
else
	problems="$problems missing-episode-numbers"
fi
if [ -z "$problems" ]; then
	echo "PASS overload-episodes (per-episode sessions not verified: $counts; alerts $on_alerts < $default_alerts)"
else
	report_failure overload-episodes "$problems" "$log"
fi

nb_run=$((nb_run + 1))
result=$(run_probe eof-mid-overload "$EOF_PCAP" true)
check=$(check_common eof-mid-overload "$result")
problems=${check%%|*}
log=${check#*|}
starts=$(count_lines "DPI session overload shedding episode .* started" "$log")
ends=$(count_lines "DPI session overload shedding episode .* ended" "$log")
counts=$(shed_counts "$log")
last_end=$(line_no "DPI session overload shedding episode .* ended" "$log")
eof_line=$(line_no "reached to the end of pcap file" "$log")
first_count=$(printf '%s' "$counts" | awk '{print $1}')
[ "$starts" -eq 1 ] || problems="$problems start-lines=$starts"
[ "$ends" -eq 1 ] || problems="$problems end-lines=$ends"
[ -n "$first_count" ] && [ "$first_count" -gt 0 ] 2>/dev/null || problems="$problems count='$counts'"
[ "$last_end" -gt 0 ] && [ "$eof_line" -gt 0 ] && [ "$last_end" -gt "$eof_line" ] || problems="$problems end-not-after-eof($last_end<=$eof_line)"
if [ -z "$problems" ]; then
	echo "PASS eof-mid-overload (release logged $first_count sessions not verified)"
else
	report_failure eof-mid-overload "$problems" "$log"
fi

nb_run=$((nb_run + 1))
result=$(run_probe final-crossing "$FINAL_CROSSING_PCAP" true)
check=$(check_common final-crossing "$result")
problems=${check%%|*}
log=${check#*|}
starts=$(count_lines "DPI session overload shedding episode .* started" "$log")
ends=$(count_lines "DPI session overload shedding episode .* ended" "$log")
counts=$(shed_counts "$log")
overload_starts=$(count_lines "active sessions reached the overload threshold" "$log")
start_line=$(line_no "DPI session overload shedding episode .* started" "$log")
end_line=$(line_no "DPI session overload shedding episode .* ended" "$log")
eof_line=$(line_no "reached to the end of pcap file" "$log")
[ "$overload_starts" -eq 1 ] || problems="$problems overload-episodes=$overload_starts"
[ "$starts" -eq 1 ] || problems="$problems start-lines=$starts"
[ "$ends" -eq 1 ] || problems="$problems end-lines=$ends"
[ "$counts" = "0" ] || problems="$problems counts='$counts'"
[ "$start_line" -gt 0 ] && [ "$eof_line" -gt "$start_line" ] || problems="$problems start-not-before-eof($start_line>=$eof_line)"
[ "$end_line" -gt "$eof_line" ] || problems="$problems end-not-after-eof($end_line<=$eof_line)"
if [ -z "$problems" ]; then
	echo "PASS final-crossing (final-packet overload episode started before EOF and ended with 0 sessions not verified)"
else
	report_failure final-crossing "$problems" "$log"
fi


nb_run=$((nb_run + 1))
result=$(run_probe benign-default "$BELOW_PCAP" "")
check=$(check_common benign-default "$result")
problems=${check%%|*}
default_log=${check#*|}
result=$(run_probe benign-shed-on "$BELOW_PCAP" true)
check=$(check_common benign-shed-on "$result")
problems="$problems${check%%|*}"
on_log=${check#*|}
default_benign_alerts=$(alert_count "$default_log")
on_benign_alerts=$(alert_count "$on_log")
[ "$default_benign_alerts" -gt 0 ] || problems="$problems default-benign-alerts=$default_benign_alerts"
[ "$on_benign_alerts" -eq "$default_benign_alerts" ] || problems="$problems alerts=$on_benign_alerts/$default_benign_alerts"
[ "$(count_lines "DPI session overload shedding episode" "$on_log")" -eq 0 ] || problems="$problems unexpected-shedding-lines"
[ "$(count_lines "active sessions reached the overload threshold" "$on_log")" -eq 0 ] || problems="$problems unexpected-overload"
if sh "$SELF_DIR/check_benign_reports.sh" "$WORK_DIR/benign-default-reports" "$WORK_DIR/benign-shed-on-reports" >"$WORK_DIR/benign-compare.log" 2>&1; then
	:
else
	problems="$problems reports-differ"
fi
benign_rows=$(cat "$WORK_DIR/benign-default-reports"/*data.* 2>/dev/null | wc -l | tr -d ' ')
[ "$benign_rows" -gt 0 ] 2>/dev/null || problems="$problems report-rows=$benign_rows"
if [ -z "$problems" ]; then
	echo "PASS benign-no-overload ($on_benign_alerts alerts and $benign_rows report rows identical with shedding enabled)"
else
	report_failure benign-no-overload "$problems" "$on_log"
fi

if [ "$nb_fail" -gt 0 ]; then
	echo "FAIL shed-on-overload: $nb_fail/$nb_run checks failed"
	exit 1
fi
echo "PASS shed-on-overload ($nb_run checks)"
exit 0
