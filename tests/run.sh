#!/usr/bin/env bash
# Runs the RLS tests against (1) the example schema, which must PASS, and (2) deliberately broken variants, which must FAIL.
# Connection: uses the standard PG* environment variables if PGHOST is set (CI service container); otherwise it starts a
# throwaway local cluster in a temporary folder and removes it at the end.
set -euo pipefail
cd "$(dirname "$0")/.."

# One private folder under $TMPDIR holds every file of the run (output, mutated schema and the local cluster).
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rlskit.XXXXXX")
SOCK="$WORK"
CLUSTER=""
# Only what this run created, recorded after each successful create. Set here so inherited variables never count.
CREATED_DBS=""
CREATED_ROLE=""
cleanup() {
  local db
  if [ -n "$CLUSTER" ]; then
    # Its own server goes first: a run that is cut short may not have time for more, and would leave it running.
    pg_ctl -D "$CLUSTER/data" -m immediate stop >/dev/null 2>&1 || true
  else
    for db in $CREATED_DBS; do psql -X -q -d postgres -c "drop database if exists \"$db\"" >/dev/null 2>&1 || true; done
    if [ -n "$CREATED_ROLE" ]; then psql -X -q -d postgres -c "drop role if exists \"$CREATED_ROLE\"" >/dev/null 2>&1 || true; fi
  fi
  rm -rf "$WORK" "$SOCK"
}
trap cleanup EXIT

if [ -z "${PGHOST:-}" ]; then
  # libpq prefers these two to PGHOST: inherited, they would send the whole run to another server.
  unset PGSERVICE PGHOSTADDR
  # Debian, Ubuntu and Homebrew's versioned packages leave initdb outside the PATH: use the one there.
  if ! command -v initdb >/dev/null; then
    PGBIN=$(ls -d /usr/lib/postgresql/*/bin/initdb /opt/homebrew/opt/postgresql@*/bin/initdb /usr/local/opt/postgresql@*/bin/initdb 2>/dev/null | sort -V | tail -1 || true)
    if [ -z "$PGBIN" ]; then
      echo "tests/run.sh: initdb not found. Install PostgreSQL (Debian/Ubuntu: apt install postgresql; macOS: brew install postgresql@16), or set PGHOST to use a server you already have." >&2
      exit 2
    fi
    export PATH="$PATH:${PGBIN%/initdb}"
  fi
  CLUSTER="$WORK"
  # PostgreSQL refuses a Unix socket path longer than about 100 bytes, so a long TMPDIR gets its socket folder in /tmp.
  if [ ${#WORK} -gt 80 ]; then SOCK=$(mktemp -d /tmp/rlskit-sock.XXXXXX); fi
  initdb -D "$CLUSTER/data" -A trust -U postgres >/dev/null
  PORT=$((20000 + RANDOM % 20000))
  pg_ctl -D "$CLUSTER/data" -o "-p $PORT -k $SOCK -c listen_addresses=''" -l "$CLUSTER/log" -w start >/dev/null
  export PGHOST="$SOCK" PGPORT="$PORT" PGUSER=postgres
fi

PSQL="psql -X -q -v ON_ERROR_STOP=1"
# Some checks below read PostgreSQL's own messages, so ask for them in English. Only a superuser may.
if [ "$($PSQL -d postgres -Atc 'select rolsuper from pg_roles where rolname = current_user')" = t ]; then
  export PGOPTIONS="${PGOPTIONS:-} -c lc_messages=C"
fi
DB_MAIN="rls_kit_$$"

# Fails if the database already exists: it belongs to someone else.
fresh_db() { $PSQL -d postgres -c "create database \"$1\""; CREATED_DBS="$CREATED_DBS$1 "; }
drop_db() { $PSQL -d postgres -c "drop database \"$1\"" >/dev/null; CREATED_DBS="${CREATED_DBS/"$1 "/}"; }

# --demo: a wrong policy on the example, what Alice sees with it, and the check that notices.
if [ "${1:-}" = --demo ]; then
  fresh_db "$DB_MAIN"
  $PSQL -d "$DB_MAIN" -f sql/schema.sql -c "create policy extra on tasks for select to app_user using (tenant_id is distinct from app.tid())"
  echo "Alice is in tenant A. Bob is in tenant B."
  echo "We add a wrong policy to the tasks table."
  echo
  echo "Alice asks for her tasks and gets:"
  { echo "begin;"; sed -n "/^insert into tenants values/,/'Bob 1');/p" sql/tests.sql; cat <<'SQL'; } | $PSQL -d "$DB_MAIN" -At
set local role app_user;
select set_config('request.jwt.claims', '{"sub":"a1000000-0000-0000-0000-000000000001","tenant_id":"a0000000-0000-0000-0000-000000000001","app_role":"member"}', true) \g /dev/null
select '  ' || title from tasks order by title;
SQL
  echo
  echo "The tests notice:"
  if $PSQL -d "$DB_MAIN" -f sql/tests.sql >"$WORK/out" 2>&1; then echo "FAIL: the tests did not notice"; exit 1; fi
  grep -o 'FAIL.*' "$WORK/out"
  exit 0
fi

# --supabase: what scripts/supabase.sh prints passes, leaves nothing behind and notices the mistakes that are easy to make there.
if [ "${1:-}" = --supabase ]; then
  SB="$PSQL -d ${PGDATABASE:-postgres}"
  if [ -n "$CLUSTER" ]; then
    SB="$PSQL -d postgres"
    # Its messages in English too: project_owner is not a superuser and cannot ask for them itself.
    $SB -f tests/supabase-roles.sql -c "alter role project_owner set lc_messages = 'C'"
    SB="$SB -U project_owner"
    unset PGOPTIONS
  fi
  left() { $SB -Atc "select count(*) from pg_class c, pg_namespace n where n.oid = c.relnamespace and n.nspname in ('public', 'app', 't')"; }
  BEFORE=$(left)
  bash scripts/supabase.sh >"$WORK/supabase.sql"
  grep -q "select auth\.uid()" "$WORK/supabase.sql" || { echo "FAIL: app.uid() does not read auth.uid()"; exit 1; }
  $SB -f "$WORK/supabase.sql" >"$WORK/out" 2>&1 || { grep -i "error:" "$WORK/out"; exit 1; }
  grep "ALL RLS TESTS PASSED" "$WORK/out"
  while IFS='|' read -r name sql; do
    if { sed '/^create schema t;$/,$d' "$WORK/supabase.sql"; echo "$sql"; sed -n '/^create schema t;$/,$p' "$WORK/supabase.sql"; } |
      $SB >"$WORK/out" 2>&1; then echo "FAIL: not noticed: $name"; exit 1; fi
    grep -q "ERROR:  FAIL" "$WORK/out" || { echo "FAIL: $name: stopped for another reason"; grep ERROR "$WORK/out"; exit 1; }
    echo "noticed: $name"
  done <<'MISTAKES'
a policy open to whoever signed in|create policy extra on tasks for select using (auth.role() = 'authenticated');
an update that only asks for a session|create policy extra on projects for update using (auth.uid() is not null) with check (auth.uid() is not null);
a table that anybody can read|grant usage on schema app to anon; grant select on tasks to anon; create policy extra on tasks for select to anon using (true);
a table with RLS turned off|alter table projects disable row level security;
MISTAKES
  # A new table there comes with TRUNCATE for the API roles, which RLS does not stop. Some projects also give read and write: take only those back.
  if sed 's/^revoke all on tenants/revoke select, insert, update, delete on tenants/' "$WORK/supabase.sql" | $SB >"$WORK/out" 2>&1; then echo "FAIL: not noticed: TRUNCATE on a new table"; exit 1; fi
  grep -o "FAIL lint: an API role can TRUNCATE.*" "$WORK/out" || { echo "FAIL: stopped for another reason: TRUNCATE on a new table"; grep -i "error:" "$WORK/out"; exit 1; }
  if [ "$(left)" != "$BEFORE" ]; then echo "FAIL: something stayed in the database"; exit 1; fi
  # "Keep a new one out", with the two commands of the README, in the shell of its workflow. Supabase adds a table a day to its schema
  # `realtime`: the list has to pass tomorrow too.
  ADMIN="$PSQL -d ${PGDATABASE:-postgres}"
  URL=postgresql://postgres:postgres@127.0.0.1:54322/postgres
  AT="$URL"
  if [ -n "$CLUSTER" ]; then
    AT="-d postgres"
    $ADMIN -c "create role dashboard_user" -c "create schema realtime" -c "create table realtime.messages (inserted_at timestamp) partition by range (inserted_at)" \
      -c "alter table realtime.messages enable row level security"
  else ADMIN="$ADMIN -U supabase_admin"; fi
  day() { $ADMIN -c "create table realtime.messages_$1 partition of realtime.messages for values from ('$2') to ('$3')" -c "grant select on realtime.messages_$1 to dashboard_user"; }
  mkdir "$WORK/supabase"
  cp sql/policies.sql "$WORK/supabase/"
  SAVE=$(sed -n '/> supabase\/policies.txt$/p' README.md)
  COMPARE=$(sed -n 's/^ *- run: \(psql .*\)/\1/p' README.md)
  for line in "$SAVE" "$COMPARE"; do
    if [[ "$line" != psql*"$URL"* ]] || ! grep -qF -- "$line" README.es.md; then echo "FAIL: not in both README files: $line"; exit 1; fi
  done
  readme() { (cd "$WORK" && bash --noprofile --norc -eo pipefail -c "${1/"$URL"/$AT}"); }
  day 2098_01_01 2098-01-01 2098-01-02
  readme "$SAVE"
  day 2098_01_02 2098-01-02 2098-01-03
  readme "$COMPARE" || { echo "FAIL: the list changes when nobody touches it"; exit 1; }
  $SB -c "create table opened_by_mistake (id int)" -c "grant select on opened_by_mistake to anon"
  if readme "$COMPARE" >"$WORK/out"; then echo "FAIL: a new open table goes unnoticed"; exit 1; fi
  grep "^> no RLS|public|opened_by_mistake|" "$WORK/out" || { echo "FAIL: the comparison does not name the new table"; cat "$WORK/out"; exit 1; }
  $SB -c "drop table opened_by_mistake"
  $ADMIN -c "drop table realtime.messages_2098_01_01, realtime.messages_2098_01_02"
  if (AT="-d no_such_database"; readme "$COMPARE") >/dev/null 2>&1; then echo "FAIL: the comparison passes without a database"; exit 1; fi
  echo "ALL SUPABASE CHECKS PASSED"
  exit 0
fi

echo "== example schema: tests must pass"
fresh_db "$DB_MAIN"
$PSQL -d "$DB_MAIN" -f sql/schema.sql
# Keep the ERROR line too: it is the one that names the failed check.
run_tests() { $PSQL -d "$1" "${@:2}" -f sql/tests.sql 2>&1 | grep -E "(NOTICE:|ERROR:|ALL RLS)" | sed -E 's/^.*(NOTICE|ERROR):  //'; }
run_tests "$DB_MAIN" | tee "$WORK/out"
grep -q "ALL RLS TESTS PASSED" "$WORK/out"

# Self-check: a connection that cannot SET ROLE app_anon must abort, not report "the anonymous role cannot read".
if [ "$($PSQL -d postgres -Atc 'select rolsuper from pg_roles where rolname = current_user')" = t ]; then
  OUTSIDER="rls_kit_outsider_$$"
  fresh_db "$OUTSIDER"
  $PSQL -d "$OUTSIDER" -f sql/schema.sql
  $PSQL -d "$OUTSIDER" -c "create role $OUTSIDER bypassrls"
  CREATED_ROLE="$OUTSIDER"
  $PSQL -d "$OUTSIDER" -c "grant app_user to $OUTSIDER" \
    -c "grant create on database $OUTSIDER to $OUTSIDER" -c "grant usage on schema app to $OUTSIDER" \
    -c "grant all on all tables in schema public to $OUTSIDER"
  if run_tests "$OUTSIDER" -c "set session authorization $OUTSIDER" >"$WORK/outsider.out"; then
    echo "FAIL: tests passed although the connection cannot use role app_anon"; exit 1
  fi
  grep 'permission denied to set role' "$WORK/outsider.out" >/dev/null || { cat "$WORK/outsider.out"; exit 1; }
  echo "unusable test role aborts the run"
  # The tests need no superuser: a role that skips RLS and may use both API roles is enough.
  $PSQL -d "$OUTSIDER" -c "grant app_anon to $OUTSIDER"
  if ! run_tests "$OUTSIDER" -c "set session authorization $OUTSIDER" >"$WORK/outsider.out"; then
    echo "FAIL: the tests ask for more than BYPASSRLS and the two API roles"; tail -3 "$WORK/outsider.out"; exit 1
  fi
  echo "the tests run without a superuser"
  if run_tests "$OUTSIDER" -c "begin" -c "grant delete on tenants to public" -c "set session authorization $OUTSIDER" >"$WORK/outsider.out"; then
    echo "FAIL: without a superuser, the tests did not notice DELETE granted to PUBLIC"; exit 1
  fi
  grep '^FAIL lint: privileges granted to PUBLIC on: tenants' "$WORK/outsider.out" >/dev/null || { cat "$WORK/outsider.out"; exit 1; }
  echo "a grant to PUBLIC is noticed without a superuser"
fi

# sql/policies.sql: one table with a policy of each kind, and tables without any. It must name the open ones and no others.
POL_DB="rls_kit_pol_$$"
fresh_db "$POL_DB"
$PSQL -d "$POL_DB" -f sql/schema.sql
[ -z "$($PSQL -d "$POL_DB" -At -f sql/policies.sql)" ] || { echo "FAIL: sql/policies.sql names something on the example"; exit 1; }
$PSQL -d "$POL_DB" <<'SQL'
create function app.jwt() returns jsonb language sql stable as $$ select nullif(current_setting('request.jwt.claims', true), '')::jsonb $$;
create function app.role() returns text language sql stable as $$ select app.jwt() ->> 'role' $$;
create function app.signed_in() returns boolean language sql stable as $$ select app.role() = 'app_user' $$;
create function app.has_role(uuid, text) returns boolean language sql stable as $$ select false $$;
create function app.boss() returns boolean language sql stable as $$ select app.jwt() #>> '{user_metadata,role}' = 'boss' $$;
create table accounts (id uuid, raw_user_meta_data jsonb);
create table t (id int, owner_id uuid);
alter table t enable row level security;
create policy role_1 on t for select using (app.role() = 'app_user');
create policy role_2 on t for select using ((select app.role()) = 'app_user');
create policy role_3 on t using (app.jwt() ->> 'role' = 'app_user');
create policy role_4 on t for insert with check (app.role() = 'app_user');
create policy role_5 on t for delete using (app.signed_in());
create policy role_6 on t for select using (current_setting('request.jwt.claims', true)::json ->> 'role' = 'app_user');
create policy role_7 on t for select using (current_setting('request.jwt.claim.role', true) = 'app_user');
create policy role_8 on t for select using (app.role() = 'service_role' or app.uid() is not null);
create policy meta_1 on t for select using (id::text = app.jwt() -> 'user_metadata' ->> 'team');
create policy meta_2 on t for select using ((app.jwt() -> 'user_metadata' ->> 'role') = 'service_role');
create policy meta_3 on t for delete using (app.boss());
create policy meta_4 on t for insert with check (exists (select from accounts a where a.id = app.uid() and a.raw_user_meta_data ->> 'plan' = 'pro'));
create policy meta_5 on t for select using (id::text = 'x' or app.jwt() @> '{"user_metadata": {"team": "a"}}');
create policy meta_6 on t for select using (id::text = 'x' or app.jwt() @@ '$.user_metadata.team == "a"');
create policy fine_30 on t for select using (id::text = 'x' or app.jwt() @> '{"app_metadata": {"team": "a"}}');
create policy fine_23 on t for select using (id::text = app.jwt() -> 'app_metadata' ->> 'team');
create table wide(id int, user_metadata text, name text); create policy fine_29 on wide for select using (concat(id, user_metadata, name) = '1ab');
create policy fine_24 on t as restrictive for select using (app.jwt() -> 'user_metadata' ->> 'team' is not null);
create policy true_1 on t for select to app_anon using (true);
create policy true_2 on t for update to app_user using (owner_id = app.uid()) with check (true);
create policy uid_1 on t for select to app_user using (app.uid() is not null);
create policy uid_2 on t for select using (app.has_role(app.uid(), 'admin'));
create policy uid_3 on t for select using (exists (select from users u where u.id = app.uid()));
create policy both_1 on t for select using (app.role() = 'app_user' and owner_id = app.uid());
create policy uid_4 on t for select using (exists (select from t other where other.owner_id = app.uid()));
create policy uid_5 on t for select using (exists (select from projects "}" where "}".owner_id = app.uid()));
create policy half_1 on t for update using (owner_id = app.uid()) with check (app.uid() is not null);
create policy half_2 on t for update using (app.signed_in()) with check (owner_id = app.uid());
create policy half_3 on t for update using (exists (select from projects p where p.owner_id = app.uid())) with check (owner_id = app.uid());
create policy same_3 on t using (id = 1 and lower(owner_id::text) like 'a%');
create policy same_4 on t for update using (owner_id = app.uid()) with check (id in (1, 2) and now() < '2030-01-01');
create policy same_5 on t for delete using (id = 1 and now() > '2020-01-01'::timestamptz + interval '1 day' and to_char(now(), 'YYYY') > '2020' and to_char(now() - '2020-01-01'::timestamptz, 'DD') > '1');
create policy same_6 on t for delete using (id = 1 and current_date > '2020-01-01' and localtimestamp > '2020-01-01');
create policy fine_31 on t for delete using (id = 1 and session_user = 'x');
create policy fine_25 on t for select using (id = 1);
create policy fine_26 on t for delete using (owner_id::text = current_user);
create policy fine_27 on t for delete using (id = 1 and owner_id::text = current_setting('app.owner', true));
create policy fine_1 on t for select using (owner_id = app.uid());
create policy fine_2 on t to current_user using (true);
create policy fine_3 on t using (app.role() = 'service_role');
create policy fine_4 on t for select using (false);
create policy fine_5 on t as restrictive for select using (app.role() = 'app_user');
create policy fine_6 on t for select using (exists (select from projects p where p.owner_id = t.owner_id and p.tenant_id = app.tid()));
create policy fine_10 on t using (owner_id = app.uid() or exists (select from projects p where p.owner_id = app.uid()));
create policy fine_11 on t using (exists (select from projects p where p.owner_id = app.uid()) and owner_id is null);
-- One side of the condition lets in whoever comes without saying who asks, or anybody who has signed up.
create function app.team() returns int language sql stable as $$ select nullif(current_setting('app.team', true), '')::int $$;
create function app.sees(int) returns boolean language sql stable as $$ select coalesce(nullif(current_setting('app.team', true), '')::int = $1, true) $$;
create function app.sees_2(int) returns boolean language sql stable as $$ select coalesce(nullif(current_setting('app.team', true), '')::int = $1, false) $$;
create function app.sees_3(int) returns boolean language sql stable as $$ select $1 = app.team() and coalesce(nullif(current_setting('app.on', true), '')::boolean, true) $$;
create function app.sees_4(int) returns boolean language sql stable as $$ select coalesce($1 = app.team(), true) $$;
create function app.sees_5(int) returns boolean language sql stable as $$ select not coalesce($1 <> app.team(), true) -- not coalesce($1 = app.team(), true)
$$;
create function app.sees_6(int) returns boolean language sql stable as $$ -- it was coalesce($1 = app.team(), true)
select $1 = app.team() $$;
create function app.sees_7(int) returns boolean language sql stable as $$ select coalesce($1 = (app.jwt() ->> 'team')::int, true) $$;
create function app.my_uuid() returns uuid language sql stable as $$ select nullif(current_setting('app.uid', true), '')::uuid $$;
create function app.sees_8(uuid) returns boolean language sql stable as $$ select coalesce($1 = app.my_uuid(), true) $$;
create function app.shown(int) returns boolean language sql stable as $$ select $1 > 0 $$;
create policy side_1 on t using (id = app.team() or app.team() is null);
create policy side_2 on t for select using ((select app.uid()) is not null or owner_id = app.uid());
create policy side_3 on t for select using (owner_id = app.uid() or true);
create policy side_4 on t for select using (id = 1 or (owner_id = app.uid() or (id = 2 or app.team() is null)));
create policy side_5 on t for update using (owner_id = app.uid()) with check (coalesce(id = app.team(), true));
create policy side_6 on t for select using (app.sees(id));
create policy side_7 on t for select using (id = 1 or app.role() = 'service_role' or app.team() is null);
create policy side_8 on t for select using (app.sees_4(id));
create policy side_9 on t for select using (app.sees_7(id));
create policy side_10 on t for select using (app.sees_8(owner_id));
create policy fine_32 on t for select using (id = app.team() or owner_id is null);
create policy fine_33 on t for select using (owner_id = app.uid() or (app.team() is null and id = 1));
create policy fine_34 on t for select using (id = app.team() and app.team() is not null);
create policy fine_35 on t for select using (not (id <> app.team() or app.team() is null));
create policy fine_36 on t for select using (id = 1 and exists (select from projects p where p.owner_id = app.uid() or app.team() is null));
create policy fine_37 on t for select using (id = app.team() or (select p.owner_id from projects p where p.tenant_id = t.owner_id) is null);
create policy fine_38 on t for select using (owner_id = app.uid() or coalesce(id > 0, true));
create policy fine_39 on t for select using (app.sees_2(id));
create policy fine_40 on t for select using (id::text = '{NULLTEST' or owner_id = app.uid());
create policy fine_41 on t for select using (id = app.team() and coalesce(nullif(current_setting('app.on', true), '')::boolean, true));
create policy fine_42 on t for select using (app.sees_3(id));
create policy fine_43 on t for select using (owner_id = app.uid() and app.sees(id));
create policy fine_44 on t for select using (id = 1 or (select p.owner_id from projects p where p.owner_id = app.uid()) is not null);
create policy fine_45 on t for select using (owner_id = app.uid() or coalesce(app.shown(id), true));
create policy fine_46 on t for select using (app.sees_5(id));
create policy fine_47 on t for select using (app.sees_6(id));
create table "Odd names" ("Paid?" boolean); alter table "Odd names" enable row level security;
-- A long condition: it has to be read in a moment, see statement_timeout below.
do $$ begin execute 'create policy fine_12 on t for select using ('
  || repeat('exists (select from projects p where p.owner_id = app.uid()) or ', 120) || 'owner_id = app.uid())'; end $$;
create policy fine_7 on "Odd names" for select using ("Paid?");
create policy fine_8 on "Odd names" for select using ("Odd names" is not null);
create policy same_1 on "Odd names" for delete to app_user using ("Paid?");
create policy same_2 on "Odd names" for insert with check ("Odd names" is not null);
create table open_1 (id int); grant select, insert on open_1 to app_user, app_anon;
create table open_2 (id int); grant select on open_2 to public;
create table app.open_3 (id int) partition by range (id); grant select on app.open_3 to app_user;
create table closed_1 (id int); alter table closed_1 enable row level security; grant select on closed_1 to app_user;
create table fine_9 (id int); grant select on fine_9 to current_user;
-- Nobody may read the row of `kept`, except through what reads with the rights of an owner that RLS does not stop.
create table kept (id int); insert into kept values (1);
alter table kept enable row level security; create policy fine_13 on kept using (false);
create view skip_1 as select * from kept; grant select on skip_1 to app_user;
create materialized view skip_2 as select * from kept; grant select on skip_2 to app_user, app_anon;
create view "Skip 3" with (security_invoker = on) as select id from skip_1; grant select, update on "Skip 3" to public;
create view fine_14 with (security_invoker = true) as select * from kept; grant select on fine_14, kept to app_user;
create view fine_21 as select * from fine_14; grant select on fine_21 to app_user;
create view skip_4 with (security_invoker = false) as select * from kept; grant select on skip_4 to app_user;
create materialized view skip_7 as select * from fine_14; grant select on skip_7 to app_user;
create view skip_8 with (security_invoker = true) as select * from skip_7; grant select on skip_8 to app_user;
create view skip_9 with (security_invoker = true) as select * from kept; grant select, insert on skip_9 to app_user;
create rule by_rule as on insert to skip_9 do instead insert into kept values (new.id);
create view fine_22 with (security_invoker = tru) as select * from kept; grant select on fine_22 to app_user;
create view fine_15 as select * from kept; grant trigger, references on fine_15 to app_user;
create view fine_16 as select * from fine_9; grant select on fine_16 to app_user;
create function rows_of_kept() returns setof kept language sql stable as 'select * from public.kept'; create view fine_28 as select * from rows_of_kept(); grant select on fine_28 to app_user;
create materialized view skip_19 as select * from rows_of_kept(); create view skip_20 as select * from skip_19; grant select on skip_19, skip_20 to app_user;
create schema closed; create function closed.all_kept() returns setof kept language sql stable security definer as 'select * from public.kept';
create function closed.no_kept() returns setof kept language sql stable security definer as 'select * from public.kept'; alter function closed.no_kept() owner to app_user;
create view skip_21 as select * from closed.all_kept(); create view skip_22 as select * from skip_21; grant select on skip_21, skip_22 to app_user;
create view skip_23 as select * from closed.no_kept() union all select * from closed.all_kept(); grant select on skip_23 to app_user;
create function skip_5(who uuid) returns bigint language sql security definer as 'select count(*) from kept';
create function skip_15(the_first_parameter uuid, the_second_parameter uuid, the_third_parameter uuid) returns bigint language sql security definer as 'select count(*) from kept';
create function app.skip_6() returns bigint language sql security definer as 'select count(*) from kept';
create function me() returns text language sql stable as $$ select current_setting('app.me', true) $$;
create function skip_10(who text default me()) returns bigint language sql security definer as 'select count(*) from kept where who = current_user';
create function skip_11() returns bigint language sql security definer as 'select count(*) from kept where "me" () is not null';
create function skip_12() returns bigint language plpgsql security definer as 'begin return public.skip_11(); end';
create function skip_13() returns bigint language sql security definer as 'select count(*) from kept where session_user = $$x$$';
create function "Is mine"() returns boolean language sql stable as $$ select current_setting('app.me', true) is not null $$;
create function dueño() returns boolean language sql stable as 'select "Is mine"()';
create function skip_16() returns bigint language sql security definer as 'select count(*) from kept where "Is mine" ()';
create function skip_17() returns bigint language sql security definer as 'select count(*) from kept where dueño()';
create function skip_18(who text default me()) returns bigint language sql security definer begin atomic select count(*) from kept; end;
revoke execute on function app.skip_6() from public; grant execute on function app.skip_6() to app_user;
create function fine_17() returns bigint language sql as 'select count(*) from kept';
create function fine_18() returns trigger language plpgsql security definer as 'begin return new; end';
create function fine_19() returns bigint language sql security definer as 'select count(*) from kept';
revoke execute on function fine_19() from public;
create schema hidden; create function hidden.fine_20() returns bigint language sql security definer as 'select count(*) from kept';
-- Somebody else's function with the name of a built-in one: it must not run.
create function planted(text, name, text) returns text language sql as $$ select 'planted' $$;
create aggregate string_agg(name, text) (sfunc = planted, stype = text);
SQL
PGOPTIONS="${PGOPTIONS:-} -c statement_timeout=20s" $PSQL -d "$POL_DB" -At -f sql/policies.sql |
  awk -F'|' -v OFS='|' -v me=" as $($PSQL -d "$POL_DB" -Atc 'select current_user')" '/^skips RLS/ { gsub(me, " as OWNER"); print; next } { print $1, $2, $3, $4, $5, $6 }' >"$WORK/policies"
diff - "$WORK/policies" <<'TXT' || { echo "FAIL: sql/policies.sql does not name what it should (< expected, > got)"; exit 1; }
no RLS|app|open_3||select|app_user
no RLS|public|open_1||insert, select|app_anon, app_user
no RLS|public|open_2||select|public
skips RLS|app|skip_6()||execute|app_user|runs as OWNER, does not look at who asks
skips RLS|public|skip_10(who text)||execute|public|runs as OWNER, does not look at who asks
skips RLS|public|skip_15(the_first_parameter uuid, the_second_parameter uuid, the_third_parameter uuid)||execute|public|runs as OWNER, does not look at who asks
skips RLS|public|skip_18(who text)||execute|public|runs as OWNER, does not look at who asks
skips RLS|public|skip_5(who uuid)||execute|public|runs as OWNER, does not look at who asks
skips RLS|public|Skip 3||select, update|public|reads public.kept as OWNER
skips RLS|public|skip_1||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_11()||execute|public|runs as OWNER
skips RLS|public|skip_12()||execute|public|runs as OWNER
skips RLS|public|skip_13()||execute|public|runs as OWNER
skips RLS|public|skip_16()||execute|public|runs as OWNER
skips RLS|public|skip_17()||execute|public|runs as OWNER
skips RLS|public|skip_19||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_2||select|app_anon, app_user|reads public.kept as OWNER
skips RLS|public|skip_20||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_21||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_22||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_23||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_4||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_7||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_8||select|app_user|reads public.kept as OWNER
skips RLS|public|skip_9||insert, select|app_user|reads public.kept as OWNER
user metadata|public|t|meta_1|select|public
user metadata|public|t|meta_2|select|public
user metadata|public|t|meta_3|delete|public
user metadata|public|t|meta_4|insert|public
user metadata|public|t|meta_5|select|public
user metadata|public|t|meta_6|select|public
whole role|public|t|half_2|update|public
whole role|public|t|role_1|select|public
whole role|public|t|role_2|select|public
whole role|public|t|role_3|all|public
whole role|public|t|role_4|insert|public
whole role|public|t|role_5|delete|public
whole role|public|t|role_6|select|public
whole role|public|t|role_7|select|public
whole role|public|t|role_8|select|public
every row|public|t|true_1|select|app_anon
every row|public|t|true_2|update|app_user
open anyway|public|t|side_1|all|public
open anyway|public|t|side_10|select|public
open anyway|public|t|side_2|select|public
open anyway|public|t|side_3|select|public
open anyway|public|t|side_4|select|public
open anyway|public|t|side_5|update|public
open anyway|public|t|side_6|select|public
open anyway|public|t|side_7|select|public
open anyway|public|t|side_8|select|public
open anyway|public|t|side_9|select|public
all or nothing|public|t|half_1|update|public
all or nothing|public|t|half_3|update|public
all or nothing|public|t|uid_1|select|app_user
all or nothing|public|t|uid_2|select|public
all or nothing|public|t|uid_3|select|public
all or nothing|public|t|uid_4|select|public
all or nothing|public|t|uid_5|select|public
same for all|public|Odd names|same_1|delete|app_user
same for all|public|Odd names|same_2|insert|public
same for all|public|t|same_3|all|public
same for all|public|t|same_4|update|public
same for all|public|t|same_5|delete|public
same for all|public|t|same_6|delete|public
reads the role|public|t|both_1|select|public
nobody|public|closed_1||select|app_user
TXT
# And the list is right about them: app_user reads the row through each of the twelve that read, writes through skip_9, and does not read through the five that are fine.
$PSQL -d "$POL_DB" -c "begin" -c "set role app_user" -c "insert into skip_9 values (2)" -c "rollback" || { echo "FAIL: skip_9 does not write as its owner"; exit 1; }
GOT=$($PSQL -d "$POL_DB" -At -c "set role app_user" -c 'select (select count(*) from skip_1), (select count(*) from skip_2), (select count(*) from "Skip 3"),
  (select count(*) from skip_4), skip_5(null), app.skip_6(), (select count(*) from fine_14), (select count(*) from fine_21), fine_17(),
  (select count(*) from skip_7), (select count(*) from skip_8), (select count(*) from fine_22), (select count(*) from fine_28),
  (select count(*) from skip_19), (select count(*) from skip_20), (select count(*) from skip_21), (select count(*) from skip_22)')
[ "$GOT" = "1|1|1|1|1|1|0|0|0|1|1|0|0|1|1|1|1" ] || { echo "FAIL: sql/policies.sql is wrong about what skips RLS: $GOT"; exit 1; }
# The comparison of the README, "Keep a new one out": the same list passes, and one more open policy is a line with ">".
$PSQL -d "$POL_DB" -At -v ON_ERROR_STOP=1 -f sql/policies.sql >"$WORK/accepted"
$PSQL -d "$POL_DB" -At -v ON_ERROR_STOP=1 -f sql/policies.sql | diff "$WORK/accepted" - || { echo "FAIL: sql/policies.sql gives another list the second time"; exit 1; }
$PSQL -d "$POL_DB" -c "create policy new_1 on t for select using (true)"
GOT=$($PSQL -d "$POL_DB" -At -v ON_ERROR_STOP=1 -f sql/policies.sql | diff "$WORK/accepted" -) && { echo "FAIL: a new open policy goes unnoticed"; exit 1; }
[ "$(grep '^[<>]' <<<"$GOT")" = "> every row|public|t|new_1|select|public|using (true)" ] || { echo "FAIL: the comparison does not name the new policy: $GOT"; exit 1; }
drop_db "$POL_DB"
echo "sql/policies.sql names each kind of open policy, and nothing on the example"

# Self-check: each mutation weakens the schema in a way the tests MUST detect.
mutate() {
  local name="$1" from="$2" to="$3" db="rls_kit_mut_$$"
  fresh_db "$db"
  python3 - "$from" "$to" <<'PY' > "$WORK/mut.sql"
import sys
s = open("sql/schema.sql").read()
src, dst = sys.argv[1], sys.argv[2]
if src not in s:
    sys.exit("mutation text not found: " + src)
print(s.replace(src, dst, 1))
PY
  $PSQL -d "$db" -f "$WORK/mut.sql"
  if run_tests "$db" >"$WORK/mut.out"; then
    echo "MUTANT SURVIVED: $name (the tests did not notice)"; return 1
  fi
  grep "^FAIL" "$WORK/mut.out" >/dev/null || { echo "no FAIL line reported for: $name"; return 1; }
  echo "mutant killed: $name"
  drop_db "$db"
}
echo "== broken schemas: tests must fail"
mutate "RLS not forced on projects"              "alter table projects force row level security;" ""
mutate "table left without RLS"                  "alter table users enable row level security;    alter table users force row level security;" ""
mutate "partitioned table left without RLS"     "grant select on tenants, users to app_user;" "grant select on tenants, users to app_user; create table audit_log (id bigint not null, tenant_id uuid not null) partition by list (tenant_id); grant select on audit_log to app_user;"
mutate "column readable by PUBLIC"               "grant select on tenants, users to app_user;" "grant select on tenants, users to app_user; grant select (email) on users to public;"
mutate "materialized view readable by PUBLIC"    "grant select on tenants, users to app_user;" "grant select on tenants, users to app_user; create materialized view all_tasks as select * from tasks; grant select on all_tasks to public;"
mutate "materialized view column readable by PUBLIC" "grant select on tenants, users to app_user;" "grant select on tenants, users to app_user; create materialized view all_tasks as select * from tasks; grant select (title) on all_tasks to public;"
# No false alarm: a materialized view kept private and a function with the default EXECUTE for PUBLIC are both normal.
run_tests "$DB_MAIN" -c "begin" -c "create materialized view all_tasks as select * from tasks" \
  -c "create function add_one(int) returns int language sql as 'select \$1 + 1'" >"$WORK/out" || { cat "$WORK/out"; exit 1; }
echo "private materialized view and ordinary function accepted"
# No false alarm either: a grant that no policy opens reaches 0 rows instead of being denied, and that is just as safe.
safe() {  # name, SQL
  run_tests "$DB_MAIN" -c "begin" -c "$2" >"$WORK/out" || { echo "FALSE ALARM: $1"; grep "^FAIL" "$WORK/out"; exit 1; }
  echo "safe schema accepted: $1"
}
safe "policies for app_user only, and SELECT granted to app_anon" "alter policy tenants_read on tenants to app_user; alter policy users_read on users to app_user;
  alter policy projects_rw on projects to app_user; alter policy tasks_rw on tasks to app_user; grant select on tenants, users, projects, tasks to app_anon"
safe "DELETE granted on users without a policy" "grant delete on users to app_user"
safe "app_user may change only the title and done of its tasks" "revoke update on tasks from app_user; grant update (title, done) on tasks to app_user"
safe "app_user may change only the done of its tasks" "revoke update on tasks from app_user; grant update (done) on tasks to app_user"
safe "the same, with a WITH CHECK that leaves the rest to the column grant" "revoke update on tasks from app_user; grant update (title, done) on tasks to app_user;
  create policy own on tasks for update to app_user using (tenant_id = app.tid() and owner_id = app.uid()) with check (true)"
safe "app_user may read only two columns of users" "revoke select on users from app_user; grant select (id, tenant_id) on users to app_user"
safe "column grants that no policy opens" "alter policy users_read on users to app_user; alter policy tasks_rw on tasks to app_user;
  grant select (email) on users to app_anon; grant update (title) on tasks to app_anon; grant update (name) on tenants to app_user"
safe "length and format checks on the text columns" "alter table tenants add check (length(name) >= 3); alter table projects add check (length(name) >= 3);
  alter table tasks add check (length(title) >= 3); alter table users add check (email like '%_@_%._%')"
safe "a dropped column that PUBLIC could read" "alter table users add column old text; grant select (old) on users to public; alter table users drop column old"
safe "a trigger that keeps finished tasks from being deleted" "create function keep_done() returns trigger language plpgsql as 'begin if old.done then raise exception ''finished''; end if; return old; end';
  create trigger keep_done before delete on tasks for each row execute function keep_done()"
safe "an id that a trigger keeps from changing" "create function keep_id() returns trigger language plpgsql as 'begin if new.id <> old.id then raise exception ''id cannot change''; end if; return new; end';
  create trigger keep_id before update on projects for each row execute function keep_id(); create trigger keep_id before update on tasks for each row execute function keep_id()"
safe "unique project names" "alter table projects add unique (tenant_id, name)"
safe "unique task titles" "alter table tasks add unique (project_id, title)"
safe "TRUNCATE granted to a role that is not an API role" "create role rls_kit_jobs_$$; grant truncate on tasks to rls_kit_jobs_$$"

# One extra policy at a time that opens a single operation on a single table to rows of somebody else: 111 variants in all.
# The base policies stay in place. Each variant lives in a transaction that sql/tests.sql rolls back.
VARIANTS=0
killed() {  # name, SQL that adds the policy, how the failure starts when it is PostgreSQL that reports it
  if run_tests "$DB_MAIN" -c "begin" -c "$2" >"$WORK/mut.out"; then echo "MUTANT SURVIVED: $1 (the tests did not notice)"; return 1; fi
  grep "^${3:-FAIL}" "$WORK/mut.out" >/dev/null || { echo "no FAIL line reported for: $1"; cat "$WORK/mut.out"; return 1; }
  VARIANTS=$((VARIANTS + 1))
}
echo "== one operation opened on one table: tests must fail"
for table in tenants users projects tasks; do
  tenant=tenant_id; [ "$table" != tenants ] || tenant=id
  for op in select insert update delete; do
    before=$VARIANTS
    for who in everyone "other tenants" colleagues "admins of other tenants" "owner with another tenant claim" "no claims" anonymous; do
      role=app_user; more=""
      case "$who" in
        everyone) rows="true" ;;
        "other tenants") rows="$tenant is distinct from app.tid()" ;;
        colleagues) rows="$tenant = app.tid()"
          # allowed by design, or impossible: a new tenant cannot reuse the id of an existing one
          case "$table $op" in "tenants select"|"users select"|"tenants insert") continue ;; esac ;;
        "admins of other tenants") rows="app.is_admin()" ;;
        "owner with another tenant claim") rows="owner_id = app.uid()"
          case "$table" in tenants|users) continue ;; esac ;;  # these tables have no owner
        "no claims") rows="app.uid() is null" ;;
        anonymous) rows="true"; role=app_anon
          more="grant usage on schema app to app_anon;" ;;
      esac
      case "$op" in
        insert) rule="with check ($rows)" ;;
        # projects and tasks keep their own WITH CHECK (policies add up), so only the rows it reaches are opened
        update) rule="using ($rows) with check (false)"
          # tenants and users have no WITH CHECK of their own, and without claims the one on projects and tasks denies every row
          case "$table $who" in tenants*|users*|*"no claims") rule="using ($rows) with check (true)" ;; esac
          [ "$role" = app_user ] || rule="using (true) with check (true)" ;;
        *) rule="using ($rows)" ;;
      esac
      killed "$op on $table opened to $who" "$more grant $op on $table to $role; create policy extra on $table for $op to $role $rule"
      # the other half of UPDATE: your own rows, handed to somebody else
      case "$table $op $who" in
        "projects update no claims"|"tasks update no claims"|*" update anonymous") ;;
        "projects update "*|"tasks update "*)
          killed "$op on $table may hand rows to $who" "create policy extra on $table for update to app_user using (false) with check ($rows)" ;;
      esac
    done
    echo "variants rejected: $op on $table, $((VARIANTS - before))"
  done
done
[ "$VARIANTS" -eq 111 ] || { echo "FAIL: $VARIANTS variants ran, expected 111"; exit 1; }
echo "== one column opened, or TRUNCATE granted: tests must fail"
VARIANTS=0
for entry in "tenants id" "tenants name" "users id" "users tenant_id" "users email" "projects id" "projects tenant_id" "projects owner_id" "projects name" \
  "tasks id" "tasks tenant_id" "tasks project_id" "tasks owner_id" "tasks title" "tasks done"; do
  table=${entry% *} column=${entry#* }
  for op in select update; do
    killed "$op ($column) on $table opened to anonymous" "grant usage on schema app to app_anon; grant $op ($column) on $table to app_anon; create policy extra on $table for $op to app_anon using (true)"
  done
  killed "update ($column) on $table opened to app_user" "revoke update on $table from app_user; grant update ($column) on $table to app_user; create policy extra on $table for update to app_user using (true) with check (true)"
done
echo "variants rejected: one column, $VARIANTS"
for table in tenants users projects tasks; do
  for role in app_user app_anon; do killed "TRUNCATE on $table granted to $role" "grant truncate on $table to $role"; done
done
killed "tasks owned by app_user" "alter table tasks owner to app_user"
# The policies of the example are kept to app_user here: they would let the anonymous role in with claims too, which is easier to notice.
for policy in tenants_read users_read projects_rw tasks_rw; do
  table=${policy%_*}
  for op in select update delete; do
    killed "$op on $table opened to anonymous requests without claims" "alter policy $policy on $table to app_user; grant usage on schema app to app_anon; grant $op on $table to app_anon; create policy extra on $table for $op to app_anon using (app.uid() is null)"
  done
done
# Without claims the setting is empty, and a policy can look at the setting itself instead of a claim.
for table in tenants users projects tasks; do
  for op in select update delete; do
    killed "$op on $table opened when the claims setting is empty" "grant $op on $table to app_user; create policy extra on $table for $op to app_user using (nullif(current_setting('request.jwt.claims', true), '') is null)"
  done
done
# A policy can look only at the role in the claims: anybody who has logged in, or the anonymous request, which names no user.
for policy in tenants_read users_read projects_rw tasks_rw; do
  table=${policy%_*}
  for op in select update delete; do
    killed "$op on $table opened to anybody logged in" "grant $op on $table to app_user; create policy extra on $table for $op using (app.claim('role') = 'app_user')"
    killed "$op on $table opened to claims that name no user" "alter policy $policy on $table to app_user; grant usage on schema app to app_anon; grant $op on $table to app_anon; create policy extra on $table for $op using (app.claim('role') = 'app_anon' and app.uid() is null and app.claim('app_role') is null)"
  done
done
killed "update (id) on tasks opened to anonymous, and a trigger that stops only the owner" "create function keep_id() returns trigger language plpgsql as 'begin if new.id <> old.id and old.owner_id = app.uid() then raise exception ''id cannot change''; end if; return new; end';
  create trigger keep_id before update on tasks for each row execute function keep_id(); grant usage on schema app to app_anon; grant update (id) on tasks to app_anon; create policy extra on tasks for update to app_anon using (true) with check (true)"
[ "$VARIANTS" -eq 103 ] || { echo "FAIL: $VARIANTS variants ran, expected 103"; exit 1; }
echo "variants rejected: one column, TRUNCATE or owner, $VARIANTS"
echo "== rows swapped, or legitimate access lost: tests must fail"
VARIANTS=0
ADAM="'a2000000-0000-0000-0000-000000000002'"
swap() {  # operation, table, rows it loses, rows of somebody else it gains
  local checks_all="" checks_none=""
  if [ "$1" = update ]; then checks_all="with check (true)" checks_none="with check (false)"; fi
  killed "$1 on $2 swaps ($3) for ($4)" "create policy lost on $2 as restrictive for $1 to app_user using (($3) is not true) $checks_all; create policy gained on $2 for $1 to app_user using ($4) $checks_none"
}
swap select tenants "id = app.tid()" "id <> app.tid()"
swap select users "email = 'adam@example.test'" "tenant_id <> app.tid()"
for op in select update delete; do
  for table in projects tasks; do
    own="owner_id = app.uid()"; [ "$table" = projects ] || own="title = 'Alice 1'"
    swap "$op" "$table" "$own and not app.is_admin()" "tenant_id = app.tid() and owner_id = $ADAM and not app.is_admin()"
    swap "$op" "$table" "owner_id = $ADAM and app.is_admin()" "tenant_id <> app.tid() and app.is_admin()"
  done
done
# fewer rows than before, and one of them from another tenant
swap select projects "app.is_admin() and tenant_id = app.tid() and owner_id <> app.uid()" "app.is_admin()"
for op in select update delete; do
  for table in projects tasks; do
    killed "tenant admins lose $op on $table" "create policy lost on $table as restrictive for $op to app_user using (not app.is_admin() or owner_id = app.uid())"
    killed "$op on $table not granted" "revoke $op on $table from app_user" "permission denied for table $table"
  done
done
for table in projects tasks; do
  killed "tenant admins lose insert on $table" "create policy lost on $table as restrictive for insert to app_user with check (not app.is_admin() or owner_id = app.uid())" "new row violates row-level security"
done
for table in projects tasks; do
  killed "tenant admins lose update on $table through WITH CHECK" "create policy lost on $table as restrictive for update to app_user using (true) with check (not app.is_admin() or owner_id = app.uid())" "new row violates row-level security"
done
for table in tenants users; do killed "tenant admins lose select on $table" "create policy lost on $table as restrictive for select to app_user using (not app.is_admin())"; done
killed "update (done) on tasks not granted" "revoke update on tasks from app_user; grant update (title) on tasks to app_user" "permission denied for table tasks"
killed "tasks owned by app_user, which gave up its own TRUNCATE" "alter table tasks owner to app_user; revoke truncate on tasks from app_user"
[ "$VARIANTS" -eq 35 ] || { echo "FAIL: $VARIANTS variants ran, expected 35"; exit 1; }
echo "variants rejected: rows swapped or access lost, $VARIANTS"
# A copy of the tests changed the way somebody adapting them would. It must still report the problem.
adapted() {  # name, text in sql/tests.sql, its replacement, SQL to run first, the failure it must report
  python3 -I - "$WORK/adapted.sql" "$2" "$3" <<'PY'
import sys
s = open("sql/tests.sql").read()
if s.count(sys.argv[2]) != 1: sys.exit("text to adapt not found once: " + sys.argv[2])
open(sys.argv[1], "w").write(s.replace(sys.argv[2], sys.argv[3]))
PY
  if $PSQL -d "$DB_MAIN" -c "begin" -c "$4" -f "$WORK/adapted.sql" >"$WORK/out" 2>&1; then echo "MUTANT SURVIVED: $1 (the tests did not notice)"; exit 1; fi
  grep "FAIL.*$5" "$WORK/out" >/dev/null || { cat "$WORK/out"; exit 1; }
  echo "adapted tests still fail: $1"
}
adapted "another identity with no expected value" "(5, 'the anonymous role', :ALICE, :A, 'member', 'app_anon')," \
  "(5, 'the anonymous role', :ALICE, :A, 'member', 'app_anon'), (8, 'member of tenant B', :BOB, :B, 'member', 'app_user')," "select 1" "as member of tenant B: expected"
SWAPPED="create policy lost on tenants as restrictive for select to app_user using ((id = app.tid()) is not true); create policy gained on tenants for select to app_user using (id <> app.tid())"
adapted "SELECT in capitals, and a tenant swapped for another" '$$select id from tenants$$' '$$SELECT id FROM tenants$$' \
  "$SWAPPED" "belongs to somebody else"
for q in 'with x as (select id from tenants) select id from x' '/* mine */ select id from tenants' '(select id from tenants)' 'table tenants'; do
  adapted "$q, and a tenant swapped for another" '$$select id from tenants$$' "\$\$$q\$\$" "$SWAPPED" "start with the word SELECT"
done
echo "ALL CHECKS PASSED (tests pass on the example, and fail on every broken variant)"
