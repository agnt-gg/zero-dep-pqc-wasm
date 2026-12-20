#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
TOTAL=0
for f in "$DIR"/*.pv; do
  echo "=== ProVerif: $(basename "$f") ==="
  OUT="$(proverif "$f")"
  echo "$OUT" | grep -E "^RESULT"
  if echo "$OUT" | grep -qE "RESULT .* is false|RESULT .* cannot be proved|Syntax error|Error:"; then
    echo "FAIL: $f"
    echo "$OUT"
    exit 1
  fi
  COUNT="$(echo "$OUT" | grep -c "^RESULT .* is true")"
  if [ "$COUNT" -lt 1 ]; then
    echo "FAIL: no true RESULT in $f"
    exit 1
  fi
  TOTAL=$((TOTAL + COUNT))
done
echo "PASS: all $TOTAL ProVerif mechanized protocol queries verified TRUE."
