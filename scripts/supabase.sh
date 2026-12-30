#!/usr/bin/env bash
# Prints the example and its checks as one file for a Supabase database: with its roles, with auth.uid(), and in a single
# transaction that is undone at the end, so nothing stays in the project. See "Using it with Supabase" in the README.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "\\set ON_ERROR_STOP on"
echo "begin;"
# A new table in public starts with privileges for anon and authenticated there. The example takes them back before its own grants.
sed -e 's/app_user/authenticated/g; s/app_anon/anon/g' \
  -e "s/select app\.claim('sub')::uuid/select auth.uid()/" \
  -e 's/^grant usage on schema public, app/revoke all on tenants, users, projects, tasks from anon, authenticated;\
&/' sql/schema.sql
sed -e 's/app_user/authenticated/g; s/app_anon/anon/g' -e '/^begin;$/d' sql/tests.sql
