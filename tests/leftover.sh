#!/usr/bin/env bash
# Checks that tests/run.sh, when it aborts inside a broken variant, leaves no throwaway database or role on an existing server,
# and that it stops a server of its own before any other call to psql.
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

# With its own server, the same run must stop that server first, before anything a time limit could cut short.
# PostgreSQL refuses to run as root, so this part is skipped there.
if [ "$(id -u)" != 0 ] && command -v initdb >/dev/null && command -v pg_ctl >/dev/null; then
  mkdir "$dir/bin"
  for t in psql pg_ctl; do
    printf '#!/bin/sh\necho "%s $*" >>"%s"\nexec "%s" "$@"\n' "$t" "$dir/calls" "$(command -v "$t")" >"$dir/bin/$t"
    chmod +x "$dir/bin/$t"
  done
  if env -u PGHOST -u PGPORT -u PGUSER PATH="$dir/bin:$PATH" bash "$dir/tests/run.sh" >"$dir/out" 2>&1; then echo "FAIL: tests/run.sh did not abort"; exit 1; fi
  grep -q "mutation text not found" "$dir/out" || { cat "$dir/out"; exit 1; }
  # The run aborts right after it creates a database: the next call must be the stop.
  if [[ "$(tail -2 "$dir/calls")" != psql*"create database"*$'\n'pg_ctl*stop ]]; then
    echo "FAIL: tests/run.sh did something else before stopping its own server:"; tail -3 "$dir/calls"; exit 1
  fi
fi
echo "LEFTOVER CHECK PASSED"
