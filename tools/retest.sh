#!/usr/bin/env bash
# tools/retest.sh — rerun named test batteries; results persist to
# test-results/ on the repo dir (D:). Usage: retest.sh [test ...]
cd "$(dirname "$0")/.." || exit 1
mkdir -p test-results
for t in "$@"; do
    echo "########## $t"
    timeout -k 5 420 python3 "test_$t.py" >"test-results/$t.log" 2>&1
    rc=$?
    echo "rc=$rc $(date +%H:%M:%S) pass=$(grep -c 'PASS' "test-results/$t.log") fail=$(grep -c 'FAIL' "test-results/$t.log")"
    if [ "$rc" -ne 0 ]; then
        grep -A3 FAIL "test-results/$t.log" | head -20
    fi
done
echo RETEST_DONE