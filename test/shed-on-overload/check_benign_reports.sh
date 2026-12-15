#!/bin/sh
# Compare two report directories produced from the same benign capture.
# Usage: check_benign_reports.sh BASELINE_DIR CANDIDATE_DIR
# Report file names embed the wall-clock run time, so the comparison uses the
# sorted concatenation of report rows rather than file names or row order.

set -u

BASELINE=${1:?usage: check_benign_reports.sh BASELINE_DIR CANDIDATE_DIR}
CANDIDATE=${2:?usage: check_benign_reports.sh BASELINE_DIR CANDIDATE_DIR}

fail() {
	echo "ERROR: $*" >&2
	exit 2
}

[ -d "$BASELINE" ] || fail "baseline report directory not found: $BASELINE"
[ -d "$CANDIDATE" ] || fail "candidate report directory not found: $CANDIDATE"

WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mmt-benign-diff.XXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT

collect() {
	src=$1
	dst=$2
	set -- "$src"/*data.*
	[ -f "$1" ] || fail "no report data files under $src"
	for file do
		cat "$file"
	done | sort > "$dst"
}

collect "$BASELINE" "$WORK_DIR/baseline.rows"
collect "$CANDIDATE" "$WORK_DIR/candidate.rows"

if cmp -s "$WORK_DIR/baseline.rows" "$WORK_DIR/candidate.rows"; then
	base_lines=$(wc -l < "$WORK_DIR/baseline.rows" | tr -d ' ')
	echo "PASS benign-reports ($base_lines sorted report rows identical)"
	exit 0
fi

echo "FAIL benign-reports: sorted report rows differ" >&2
diff -u "$WORK_DIR/baseline.rows" "$WORK_DIR/candidate.rows" | head -100 >&2
exit 1
