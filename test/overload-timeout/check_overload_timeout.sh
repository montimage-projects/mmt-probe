#!/bin/sh
# Usage: check_overload_timeout.sh [PROBE] [WORKDIR]

set -u

PROBE=${1:-./probe}
WORK_DIR=${2:-}
PACKETS=${PACKETS:-12000}
RATE=${RATE:-2000}
THRESHOLD=${THRESHOLD:-100}
OVERLOAD_TIMEOUT=${OVERLOAD_TIMEOUT:-1}
PROTECTED_MAX=${PROTECTED_MAX:-4500}
CONTROL_MIN=${CONTROL_MIN:-11000}
CLASSIFIED_FLOWS=${CLASSIFIED_FLOWS:-4000}
CLASSIFIED_RATE=${CLASSIFIED_RATE:-1000}
CLASSIFIED_MAX=${CLASSIFIED_MAX:-2600}
CLASSIFIED_MAX_GROWTH=${CLASSIFIED_MAX_GROWTH:-250}
RUN_TIMEOUT=${RUN_TIMEOUT:-120}

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GEN=$SELF_DIR/gen_pcap.py
GEN_CLASSIFIED=$SELF_DIR/gen_classified_pcap.py

CLEAN=0
if [ -z "$WORK_DIR" ]; then
	WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mmt-overload-timeout.XXXXXX")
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
command -v python3 >/dev/null || fail "python3 not found"

PCAP=$WORK_DIR/synurg-flood.pcap
python3 "$GEN" "$PCAP" "$PACKETS" "$RATE" || fail "cannot generate $PCAP"
CLASSIFIED_PCAP=$WORK_DIR/classified-http-flood.pcap
python3 "$GEN_CLASSIFIED" "$CLASSIFIED_PCAP" "$CLASSIFIED_FLOWS" "$CLASSIFIED_RATE" \
	|| fail "cannot generate $CLASSIFIED_PCAP"

write_conf() {
	cat > "$1" <<EOF
probe-id = 3
stack-type = 1
stack-offset = 0
stats-period = 1
enable-report-version-info = false
input {
	mode = OFFLINE
	source = "$3"
	snap-len = 0
	buffer-size = 0
	timeout = 0
	pcap-filter = ""
}
output {
	format = CSV
	cache-max = 100000
	cache-period = 1
}
file-output {
	enable = true
	output-file = "data.csv"
	output-dir = "$2/"
	sample-file = false
	retain-files = 0
}
session-report {
	enable = true
	output-channel = {file}
}
security {
	enable = false
}
thread-nb = 0
thread-queue = 1024
session-timeout {
	default-session-timeout = 60
	short-session-timeout = 15
	long-session-timeout = 600
	live-session-timeout = 1500
	overload-active-sessions = 100000
	overload-session-timeout = 1
}
EOF
}

max_active() {
	python3 - "$1" <<'PY'
import csv
import glob
import sys
maximum = 0
rows = 0
for name in glob.glob(sys.argv[1] + "/*data.csv"):
    with open(name, newline="", errors="replace") as handle:
        for row in csv.reader(handle):
            if len(row) > 8 and row[0] == "100":
                rows += 1
                maximum = max(maximum, int(row[8]))
print(maximum, rows)
PY
}

run_case() {
	name=$1
	pcap=$2
	shift 2
	outdir=$WORK_DIR/$name-reports
	mkdir -p "$outdir"
	conf=$WORK_DIR/$name.conf
	log=$WORK_DIR/$name.log
	write_conf "$conf" "$outdir" "$pcap"
	timeout -s KILL "$RUN_TIMEOUT" "$PROBE" -c "$conf" -t "$pcap" "$@" >"$log" 2>&1
	rc=$?
	set -- $(max_active "$outdir")
	maximum=${1:-0}
	rows=${2:-0}
	echo "$rc $maximum $rows $log"
}

nb_fail=0
nb_run=0

check_case() {
	name=$1
	pcap=$2
	shift 2
	result=$(run_case "$name" "$pcap" "$@")
	rc=$(printf '%s' "$result" | awk '{print $1}')
	maximum=$(printf '%s' "$result" | awk '{print $2}')
	rows=$(printf '%s' "$result" | awk '{print $3}')
	log=$(printf '%s' "$result" | awk '{print $4}')
	nb_run=$((nb_run + 1))
	problems=""
	[ "$rc" -eq 0 ] || problems="$problems exit=$rc"
	grep -q "reached to the end of pcap file" "$log" || problems="$problems no-eof"
	[ "$rows" -gt 0 ] || problems="$problems no-session-reports"
	if [ "$name" = protected ]; then
		[ "$maximum" -le "$PROTECTED_MAX" ] || problems="$problems max-active=$maximum>$PROTECTED_MAX"
		grep -q "active sessions reached the overload threshold" "$log" || problems="$problems no-overload-log"
	else
		[ "$maximum" -ge "$CONTROL_MIN" ] || problems="$problems max-active=$maximum<$CONTROL_MIN"
	fi
	if [ -z "$problems" ]; then
		echo "PASS $name (max-active=$maximum rows=$rows)"
	else
		echo "FAIL $name:$problems (log: $log)"
		nb_fail=$((nb_fail + 1))
	fi
}

check_case protected "$PCAP" \
	-X session-timeout.overload-active-sessions="$THRESHOLD" \
	-X session-timeout.overload-session-timeout="$OVERLOAD_TIMEOUT"
check_case control "$PCAP" -X session-timeout.overload-active-sessions=0

active_growth_by_second() {
	python3 - "$1" <<'PY'
import csv
import glob
import sys

by_second = {}
for name in glob.glob(sys.argv[1] + "/*data.csv"):
    with open(name, newline="", errors="replace") as handle:
        for row in csv.reader(handle):
            if len(row) > 8 and row[0] == "100":
                second = int(float(row[3]))
                by_second[second] = max(by_second.get(second, 0), int(row[8]))
values = [by_second[second] for second in sorted(by_second)]
growth = 0
if len(values) > 2:
    growth = max(values[2:]) - values[2]
print(growth, len(values), ",".join(str(value) for value in values) if values else "none")
PY
}

# HTTP classification applies the long timeout after the GET. The final packet
# of each flow arrives in a later whole second, so an unfixed probe refreshes
# the milestone with that long timeout and the active count keeps growing by
# CLASSIFIED_RATE each second. With the timeout preserved, whole-second expiry
# granularity still lets the first two seconds reach about one and then two
# seconds worth of flows, but the series must stop growing afterwards.
check_classified_case() {
	name=classified
	result=$(run_case "$name" "$CLASSIFIED_PCAP" \
		-X session-timeout.overload-active-sessions="$THRESHOLD" \
		-X session-timeout.overload-session-timeout="$OVERLOAD_TIMEOUT")
	rc=$(printf '%s' "$result" | awk '{print $1}')
	maximum=$(printf '%s' "$result" | awk '{print $2}')
	rows=$(printf '%s' "$result" | awk '{print $3}')
	log=$(printf '%s' "$result" | awk '{print $4}')
	shape=$(active_growth_by_second "$WORK_DIR/$name-reports")
	growth=$(printf '%s' "$shape" | awk '{print $1}')
	points=$(printf '%s' "$shape" | awk '{print $2}')
	series=$(printf '%s' "$shape" | awk '{print $3}')
	nb_run=$((nb_run + 1))
	problems=""
	[ "$rc" -eq 0 ] || problems="$problems exit=$rc"
	grep -q "reached to the end of pcap file" "$log" || problems="$problems no-eof"
	[ "$rows" -gt 0 ] || problems="$problems no-session-reports"
	grep -q "active sessions reached the overload threshold" "$log" || problems="$problems no-overload-log"
	[ "$points" -ge 4 ] || problems="$problems active-series-points=$points<4"
	[ "$maximum" -le "$CLASSIFIED_MAX" ] || problems="$problems max-active=$maximum>$CLASSIFIED_MAX"
	[ "$growth" -le "$CLASSIFIED_MAX_GROWTH" ] || problems="$problems late-growth=$growth>$CLASSIFIED_MAX_GROWTH"
	if [ -z "$problems" ]; then
		echo "PASS $name (max-active=$maximum late-growth=$growth active-by-second=$series)"
	else
		echo "FAIL $name:$problems active-by-second=$series (log: $log)"
		nb_fail=$((nb_fail + 1))
	fi
}

check_classified_case

expect_reject() {
	name=$1
	shift
	log=$WORK_DIR/reject-$name.log
	nb_run=$((nb_run + 1))
	conf=$WORK_DIR/reject-$name.conf
	mkdir -p "$WORK_DIR/reject-$name-reports"
	write_conf "$conf" "$WORK_DIR/reject-$name-reports" "$PCAP"
	timeout -s KILL "$RUN_TIMEOUT" "$PROBE" -c "$conf" -t "$PCAP" "$@" >"$log" 2>&1
	rc=$?
	if [ "$rc" -eq 3 ] && ! grep -q "reached to the end of pcap file" "$log"; then
		echo "PASS reject-$name (exit=3)"
	else
		echo "FAIL reject-$name: exit=$rc or capture ran (log: $log)"
		nb_fail=$((nb_fail + 1))
	fi
}

expect_reject timeout-zero -X session-timeout.overload-session-timeout=0
expect_reject threshold-too-large -X session-timeout.overload-active-sessions=100000001

if [ "$nb_fail" -gt 0 ]; then
	echo "FAIL overload-timeout: $nb_fail/$nb_run checks failed"
	exit 1
fi
echo "PASS overload-timeout ($nb_run checks)"
exit 0
