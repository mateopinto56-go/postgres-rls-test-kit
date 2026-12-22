#!/usr/bin/env bash
# Checks that tests/run.sh only drops databases and roles that it created in the same run.
# Never touches a server: fake psql and initdb come first on the PATH, and psql records every statement it is given.
set -euo pipefail
cd "$(dirname "$0")/.."

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/bin"
cat >"$dir/bin/psql" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >>"$LOG"
case "$*" in *"$REFUSE"*) exit 1 ;; esac
case "$*" in *rolsuper*) echo t ;; *sql/tests.sql*) echo "ALL RLS TESTS PASSED" ;; esac
SH
printf '#!/bin/sh\nexit 1\n' >"$dir/bin/initdb"
chmod +x "$dir/bin/psql" "$dir/bin/initdb"

# aborted NAME REFUSED-STATEMENT [VARIABLE=VALUE...]: the run must abort; what it sent to psql is left in $dir/NAME.
aborted() {
  local name="$1" refuse="$2"; shift 2
  : >"$dir/$name"
  if env -u PGHOST PATH="$dir/bin:$PATH" LOG="$dir/$name" REFUSE="$refuse" \
    DB_MAIN=not_ours OUTSIDER=not_ours CREATED_DBS=not_ours CREATED_ROLE=not_ours "$@" bash tests/run.sh >"$dir/out" 2>&1; then
    echo "FAIL: $name: tests/run.sh did not abort"; exit 1
  fi
}
bad=0
never() { if grep -n "$2" "$dir/$1"; then echo "FAIL: $1: tests/run.sh dropped something it did not create"; bad=1; fi; }

aborted "cluster does not start" "nothing refused"
never "cluster does not start" "drop "

aborted "database already exists" "create database" PGHOST=fake
grep -q "create database" "$dir/database already exists" || { cat "$dir/out"; exit 1; }
never "database already exists" "drop "

aborted "role already exists" "create role" PGHOST=fake
grep -q "create role" "$dir/role already exists" || { cat "$dir/out"; exit 1; }
never "role already exists" "drop role"
never "role already exists" "not_ours"
# The two databases that this run did create must still go.
[ "$(grep -c "drop database" "$dir/role already exists")" -eq 2 ] || { echo "FAIL: databases of the run not dropped exactly once"; bad=1; }

[ "$bad" = 0 ] || exit 1
echo "OWNERSHIP CHECK PASSED"
