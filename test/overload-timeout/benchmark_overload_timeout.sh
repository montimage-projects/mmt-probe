#!/bin/sh
# Usage: benchmark_overload_timeout.sh [PROBE] [WORKDIR]
# Generates a synthetic one-packet-flow SYN+URG flood and compares peak RSS
# with the overload protection enabled and disabled. Set PACKETS, RATE,
# THRESHOLD or OVERLOAD_TIMEOUT to change the shape; RUN_TIMEOUT bounds each run.

set -u

PROBE=${1:-./probe}
WORK_DIR=${2:-}
PACKETS=${PACKETS:-1000000}
RATE=${RATE:-100000}
THRESHOLD=${THRESHOLD:-1000}
OVERLOAD_TIMEOUT=${OVERLOAD_TIMEOUT:-1}
RUN_TIMEOUT=${RUN_TIMEOUT:-300}
TIME_BIN=${TIME_BIN:-/usr/bin/time}

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GEN=$SELF_DIR/gen_pcap.py

CLEAN=0
if [ -z "$WORK_DIR" ]; then
	WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mmt-overload-bench.XXXXXX")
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
[ -x "$TIME_BIN" ] || fail "GNU time not found or not executable: $TIME_BIN"
command -v python3 >/dev/null || fail "python3 not found"

PCAP=$WORK_DIR/synurg-flood.pcap
python3 "$GEN" "$PCAP" "$PACKETS" "$RATE" || fail "cannot generate $PCAP"

CONF=$WORK_DIR/probe.conf
cat > "$CONF" <<EOF
probe-id = 3
stack-type = 1
stack-offset = 0
stats-period = 5
enable-report-version-info = false
input {
	mode = OFFLINE
	source = "$PCAP"
	snap-len = 0
	buffer-size = 0
	timeout = 0
	pcap-filter = ""
}
output {
	format = CSV
	cache-max = 1000
	cache-period = 5
}
file-output {
	enable = false
}
session-report {
	enable = false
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

run_one() {
	name=$1
	shift
	log=$WORK_DIR/$name.log
	timeout -s KILL "$RUN_TIMEOUT" $TIME_BIN -v "$PROBE" -c "$CONF" -t "$PCAP" \
		-X file-output.enable=false -X session-report.enable=false "$@" \
		>"$log" 2>&1
	rc=$?
	rss=$(sed -n 's/.*Maximum resident set size (kbytes): //p' "$log")
	[ -n "$rss" ] || fail "no Maximum resident set size in $log"
	[ "$rc" -eq 0 ] || fail "$name exited $rc (log: $log)"
	printf '%s %s\n' "$name" "$rss"
}

control=$(run_one control -X session-timeout.overload-active-sessions=0) || fail "control leg failed"
protected=$(run_one protected \
	-X session-timeout.overload-active-sessions="$THRESHOLD" \
	-X session-timeout.overload-session-timeout="$OVERLOAD_TIMEOUT") || fail "protected leg failed"

control_rss=$(printf '%s' "$control" | awk '{print $2}')
protected_rss=$(printf '%s' "$protected" | awk '{print $2}')
[ -n "$control_rss" ] || fail "missing control peak RSS"
[ -n "$protected_rss" ] || fail "missing protected peak RSS"
printf 'control peak RSS: %s KiB\n' "$control_rss"
printf 'protected peak RSS: %s KiB\n' "$protected_rss"
printf 'packets=%s rate=%s/s threshold=%s overload-timeout=%ss\n' \
	"$PACKETS" "$RATE" "$THRESHOLD" "$OVERLOAD_TIMEOUT"

if [ "$protected_rss" -ge "$control_rss" ]; then
	echo "FAIL overload benchmark: protected peak RSS is not lower than control" >&2
	exit 1
fi

echo "PASS overload benchmark"
