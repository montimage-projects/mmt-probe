#!/bin/sh
# Measure security.shed-on-overload=false versus =true on an existing capture.
# Usage: benchmark_shed_on_overload.sh PROBE PCAP [WORKDIR]
# Run the probe in a memory-limited container or cgroup when assessing a flood;
# this script reports GNU time's peak RSS, exit status and elapsed wall time but
# does not itself impose a memory limit. RUN_TIMEOUT bounds each leg.

set -u

PROBE=${1:?usage: benchmark_shed_on_overload.sh PROBE PCAP [WORKDIR]}
PCAP=${2:?usage: benchmark_shed_on_overload.sh PROBE PCAP [WORKDIR]}
WORK_DIR=${3:-}
RUN_TIMEOUT=${RUN_TIMEOUT:-3600}
TIME_BIN=${TIME_BIN:-/usr/bin/time}

CLEAN=0
if [ -z "$WORK_DIR" ]; then
	WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mmt-shed-bench.XXXXXX")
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
[ -r "$PCAP" ] || fail "pcap not readable: $PCAP"
[ -x "$TIME_BIN" ] || fail "GNU time not found or not executable: $TIME_BIN"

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
thread-nb = 0
thread-queue = 1024
EOF

run_one() {
	name=$1
	shed=$2
	log=$WORK_DIR/$name.log
	start=$(date +%s%N)
	timeout -s KILL "$RUN_TIMEOUT" "$TIME_BIN" -v "$PROBE" -c "$CONF" \
		-X "security.shed-on-overload=$shed" >"$log" 2>&1
	rc=$?
	end=$(date +%s%N)
	rss=$(sed -n 's/.*Maximum resident set size (kbytes): //p' "$log" | tail -n 1)
	completed=no
	grep -q "reached to the end of pcap file" "$log" && [ "$rc" -eq 0 ] && completed=yes
	wall_ns=$((end - start))
	printf '%s shed=%s rc=%s completed=%s peak_rss_kib=%s wall_ms=%s\n' \
		"$name" "$shed" "$rc" "$completed" "${rss:-unknown}" $((wall_ns / 1000000))
}

run_one shedding-off false
run_one shedding-on true
