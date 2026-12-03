#!/bin/sh
# Regression check for issue #60: the alerts of the ARP-correlating
# security rules must not depend on thread-nb.
#
# Each mmt-probe worker runs its own MMT-Security engine. The SMP dispatch
# hashes a frame by what it believes is the IPv4 source/destination pair:
# for a VLAN-tagged frame it read the two words after the tag whatever the
# tagged payload was, so tagged ARP replies - the exchange the spoofing
# rules 4 and 5 correlate - were spread over the engines and none saw the
# whole sequence (issue #60, the remaining symptom of upstream
# Montimage/mmt-probe#29). A tagged non-IPv4 frame now hashes to 0 like an
# untagged one, sending all of them to worker 0.
#
# The legs replay a generated capture of VLAN-tagged ARP traffic: a
# request followed by two replies claiming the same address with
# different sender MACs, crafted so that the old hash scattered the three
# bodies over different workers (gen_pcap.py). The single-threaded run is
# the reference: it must raise the rule-4 and rule-5 alerts; each threaded
# run must write exactly the same alerts (order aside), exit 0 and process
# every packet.
#
# Usage: check_arp_threadnb.sh [PROBE] [WORKDIR]
#   PROBE    probe binary (default: ./probe)
#   WORKDIR  scratch dir for the capture, confs, reports and logs
#            (default: a new mktemp -d, removed on exit)
# Overrides via env: RUN_TIMEOUT (seconds per run, default 120).

set -u

PROBE=${1:-./probe}
WORK_DIR=${2:-}

RUN_TIMEOUT=${RUN_TIMEOUT:-120}

#when the probe is built with sanitizers: a clean run must report nothing;
# leak reports are out of scope for this check
export ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0}
export UBSAN_OPTIONS=${UBSAN_OPTIONS:-print_stacktrace=1}

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

CLEAN=0
if [ -z "$WORK_DIR" ]; then
	WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mmt-arp-threadnb.XXXXXX")
	CLEAN=1
else
	mkdir -p "$WORK_DIR"
fi
cleanup() {
	[ "$CLEAN" -eq 1 ] && rm -rf "$WORK_DIR"
}
trap cleanup EXIT

fail() {
	echo "ERROR: $*" >&2
	exit 2
}

[ -x "$PROBE" ] || fail "probe binary not found or not executable: $PROBE"

VERSION=$("$PROBE" -v 2>&1) || fail "'$PROBE -v' failed: $VERSION"
case $VERSION in
*"- MMT-Probe "*) ;;
*) fail "'$PROBE -v' printed no version: $VERSION" ;;
esac
case $VERSION in
*"Modules:"*SECURITY*) ;;
*)
	echo "SKIP arp-threadnb (probe built without SECURITY_MODULE)"
	exit 0
	;;
esac
MMT_BASE=$(printf '%s\n' "$VERSION" | sed -n 's/^- MMT_BASE: //p')
if ! ls "${MMT_BASE:-/opt/mmt}"/security/rules/4.*.so > /dev/null 2>&1 \
|| ! ls "${MMT_BASE:-/opt/mmt}"/security/rules/5.*.so > /dev/null 2>&1; then
	echo "SKIP arp-threadnb (rules 4 and 5 of MMT-Security not installed under ${MMT_BASE:-/opt/mmt}/security/rules)"
	exit 0
fi
if ! command -v python3 > /dev/null; then
	echo "SKIP arp-threadnb (python3 not found)"
	exit 0
fi

TIMEOUT=
command -v timeout > /dev/null && TIMEOUT="timeout -s KILL $RUN_TIMEOUT"

GEN_PCAP=$WORK_DIR/arp-spoof.pcap
python3 "$SELF_DIR/gen_pcap.py" "$GEN_PCAP" || fail "cannot generate $GEN_PCAP"

# write_conf FILE OUT_DIR THREADS
write_conf() {
	cat > "$1" <<EOF
probe-id = 3
stack-type = 1
stack-offset = 0
stats-period = 3600
input {
	mode = OFFLINE
	source = "$GEN_PCAP"
	snap-len = 0
}
output {
	format = JSON
	cache-max = 100000
	cache-period = 5
}
file-output {
	enable = true
	output-file = "data.json"
	output-dir = "$2/"
	sample-file = false
	retain-files = 0
}
thread-nb = $3
thread-queue = 1024
security {
	enable = true
	thread-nb = 0
	exclude-rules = ""
	rules-mask = ""
	output-channel = {file}
	report-rule-description = true
	ignore-remain-flow = false
	input.max-message-size = 60000
	security.max-instances = 100000
	security.smp.ring-size = 1000
	ip-encapsulation-index = LAST
}
session-report {
	enable = false
	output-channel = {file}
}
EOF
}

# alerts of a run as a sorted list of rule ids, order aside: STIX bundles
# on a STIX_FORMAT build, security rows (report type 10) otherwise - or for
# a bundle too big for the report buffer
list_alerts() {
	cat "$1"/*data.* 2> /dev/null | grep -o '"external_id": "[0-9]*"' | sed 's/.*"\([0-9]*\)"/\1/'
	cat "$1"/*data.* 2> /dev/null | grep -oE '^\[?10,[^,]*,"[^"]*",[0-9.]+,[0-9]+' | sed 's/.*,//'
}

nb_fail=0

# leg NAME THREADS: run once, print PASS/FAIL; the single-threaded leg is
# the reference and must raise at least one rule-4 and one rule-5 alert
leg() {
	name=$1 threads=$2
	dir=$WORK_DIR/$name
	mkdir -p "$dir/out"
	write_conf "$dir/probe.conf" "$dir/out" "$threads"
	$TIMEOUT "$PROBE" -c "$dir/probe.conf" > "$dir/log" 2>&1
	rc=$?
	why=
	[ "$rc" -eq 0 ] || why="exit status $rc"
	grep -qE '^mmt-probe: (Worker [0-9]+|MMT) processed' "$dir/log" ||
		why="${why:+$why, }no final statistics"
	if grep -qE 'ERROR: (AddressSanitizer|ThreadSanitizer|LeakSanitizer)|runtime error:' "$dir/log"; then
		why="${why:+$why, }sanitizer report"
	fi
	#every packet must reach a worker: nothing dropped
	processed=$(grep -E '^mmt-probe: (Worker [0-9]+|MMT) processed' "$dir/log" |
		sed 's/.*processed \([0-9]*\) packets.*/\1/' | awk '{ s += $1 } END { print s + 0 }')
	dropped=$(grep -E '^mmt-probe: (Worker [0-9]+|MMT) processed' "$dir/log" |
		sed 's/.*dropped \([0-9]*\) packets.*/\1/' | awk '{ s += $1 } END { print s + 0 }')
	[ "$processed" -eq 65 ] && [ "$dropped" -eq 0 ] ||
		why="${why:+$why, }$processed processed/$dropped dropped of 65"
	if [ "$threads" -gt 1 ]; then
		#SMP must really be engaged: at least two workers saw packets
		workers=$(grep -cE '^mmt-probe: Worker [0-9]+ processed [1-9]' "$dir/log")
		[ "$workers" -ge 2 ] || why="${why:+$why, }only $workers worker(s) got packets"
	fi
	list_alerts "$dir/out" | sort -n > "$dir/alerts"
	if [ "$name" = t0 ]; then
		a4=$(grep -cx '4' "$dir/alerts")
		a5=$(grep -cx '5' "$dir/alerts")
		[ "$a4" -ge 1 ] && [ "$a5" -ge 1 ] ||
			why="${why:+$why, }reference run raised no rule-4/rule-5 alert ($a4/$a5)"
	else
		cmp -s "$WORK_DIR/t0/alerts" "$dir/alerts" ||
			why="${why:+$why, }alerts differ from thread-nb 0"
	fi
	if [ -n "$why" ]; then
		echo "FAIL $name: $why (log: $dir/log)"
		[ "$CLEAN" -eq 1 ] && sed 's/^/    /' "$dir/log" | tail -n 20
		nb_fail=$((nb_fail + 1))
	else
		total=$(wc -l < "$dir/alerts" | tr -d ' ')
		echo "PASS $name: same alerts as thread-nb 0 ($total alerts)"
	fi
}

echo "[arp-threadnb] VLAN-tagged ARP spoofing exchange, alerts vs thread-nb"

leg t0 0
leg t2 2
leg t4 4
leg t8 8

echo "[arp-threadnb] $nb_fail failed legs"
[ "$nb_fail" -eq 0 ]
