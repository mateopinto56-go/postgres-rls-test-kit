#!/usr/bin/env bash
# Checks that tests/run.sh works on a server that answers in another language. The psql that comes first on the PATH stands in
# for one: it runs the real psql and, unless English was asked for, translates the message that run.sh looks for.
set -euo pipefail
cd "$(dirname "$0")/.."

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cat >"$dir/psql" <<SH
#!/usr/bin/env bash
set -o pipefail
case "\${PGOPTIONS:-}" in *lc_messages=C*) exec "$(command -v psql)" "\$@" ;; esac
"$(command -v psql)" "\$@" 2>&1 | sed 's/permission denied to set role/se ha denegado el permiso para definir el rol/'
SH
chmod +x "$dir/psql"
PATH="$dir:$PATH" bash tests/run.sh >"$dir/out" 2>&1 || { echo "FAIL: tests/run.sh needs a server that answers in English"; tail -3 "$dir/out"; exit 1; }
echo "LANGUAGE CHECK PASSED"
