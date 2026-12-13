#!/usr/bin/env bash
# Checks that tests/run.sh keeps its files under $TMPDIR: something must appear there while it runs, the folder must be
# empty when it ends, and nothing named rlskit* may be left in /tmp.
set -euo pipefail
cd "$(dirname "$0")/.."

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
before=$(ls -d /tmp/rlskit* 2>/dev/null || true)

TMPDIR="$dir" bash tests/run.sh >/dev/null &
pid=$!
used=no
while kill -0 "$pid" 2>/dev/null; do
  [ -n "$(ls -A "$dir")" ] && used=yes
  sleep 0.1
done
wait "$pid"

after=$(ls -d /tmp/rlskit* 2>/dev/null || true)
[ "$used" = yes ] || { echo "FAIL: tests/run.sh wrote nothing under TMPDIR"; exit 1; }
[ -z "$(ls -A "$dir")" ] || { echo "FAIL: tests/run.sh left files under TMPDIR: $(ls -A "$dir")"; exit 1; }
[ "$before" = "$after" ] || { echo "FAIL: tests/run.sh left files in /tmp"; exit 1; }
echo "TMPDIR CHECK PASSED"
