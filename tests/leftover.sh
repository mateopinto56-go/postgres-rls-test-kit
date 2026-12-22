#!/usr/bin/env bash
# Checks that tests/run.sh, when it aborts inside a broken variant, leaves no throwaway database or role on an existing server.
# Uses the server in PGHOST; without it, starts a throwaway cluster for the duration of the check.
set -euo pipefail
cd "$(dirname "$0")/.."

dir=$(mktemp -d /tmp/leftover.XXXXXX)
cleanup() {
  if [ -d "$dir/data" ]; then pg_ctl -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true; fi
  rm -rf "$dir"
}
trap cleanup EXIT
if [ -z "${PGHOST:-}" ]; then
  # libpq prefers these two to PGHOST: inherited, they would send the whole check to another server.
  unset PGSERVICE PGHOSTADDR
  initdb -D "$dir/data" -A trust -U postgres >/dev/null
  export PGHOST="$dir" PGPORT=$((20000 + RANDOM % 20000)) PGUSER=postgres
  pg_ctl -D "$dir/data" -o "-p $PGPORT -k $dir -c listen_addresses=''" -l "$dir/log" -w start >/dev/null
fi

# A copy of the kit where one mutation text no longer matches, so the run aborts after creating its database.
cp -R sql tests "$dir/"
python3 -I - "$dir/sql/schema.sql" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
old = "alter table projects force row level security;"
assert old in s
open(p, "w").write(s.replace(old, "alter table projects  force row level security;"))
PY

left() { psql -X -Atc "select datname from pg_database where datname like 'rls\_kit\_%' union all select rolname from pg_roles where rolname like 'rls\_kit\_%' order by 1" -d postgres; }
before=$(left)
if bash "$dir/tests/run.sh" >"$dir/out" 2>&1; then echo "FAIL: tests/run.sh did not abort"; exit 1; fi
grep -q "mutation text not found" "$dir/out" || { cat "$dir/out"; exit 1; }
after=$(left)
[ "$before" = "$after" ] || { echo "FAIL: tests/run.sh left databases or roles on the server:" $after; exit 1; }
echo "LEFTOVER CHECK PASSED"
