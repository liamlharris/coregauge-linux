#!/usr/bin/env bash
# tools/bat_status.sh — compact battery progress view (run inside WSL)
cd "$(dirname "$0")/.." || exit 1
echo "== test output files =="
for f in test-results/*.log; do
  [ -f "$f" ] || continue
  n=$(basename "$f" .log)
  oks=$(grep -c 'ok:' "$f" 2>/dev/null || true)
  pass=$(grep -c 'PASS' "$f" 2>/dev/null || true)
  last=$(tail -1 "$f" | head -c 90)
  printf '%-18s ok=%-4s PASS=%-4s | %s\n' "$n" "$oks" "$pass" "$last"
done
echo "== running =="
ps aux | grep '[t]est_\|[r]un_tests' | awk '{printf "%s %s\n", $2, $12" "$13}' | head -4
echo "== agent alive =="
ps aux | grep '[a]gent.py' | awk '{print $2, $3"%cpu", $4"%mem"}' | head -2