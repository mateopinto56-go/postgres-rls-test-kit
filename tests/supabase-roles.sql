-- What the example needs and a Supabase database has: its API roles, the privileges they get on every new table in public, and
-- the functions that read the token. tests/run.sh --supabase loads this in its own server when PGHOST is not set.
create role anon nologin noinherit;
create role authenticated nologin noinherit;
create role service_role nologin noinherit bypassrls;
-- The user "postgres" of a Supabase project: it skips RLS, but it is not a superuser.
create role project_owner login createdb createrole bypassrls;
grant anon, authenticated, service_role to project_owner;
alter database postgres owner to project_owner;  -- and with it, of the schema public
grant usage on schema public to anon, authenticated, service_role;
alter default privileges for role project_owner in schema public grant all on tables to anon, authenticated, service_role;
-- With the change in https://supabase.com/changelog/45329 these four are no longer given. The rest are, TRUNCATE among them.
alter default privileges for role project_owner in schema public
  revoke select, insert, update, delete on tables from anon, authenticated, service_role;

create schema auth;
grant usage on schema auth to anon, authenticated, service_role, project_owner;
create function auth.jwt() returns jsonb language sql stable as
  $$ select nullif(current_setting('request.jwt.claims', true), '')::jsonb $$;
create function auth.uid() returns uuid language sql stable as $$ select (auth.jwt() ->> 'sub')::uuid $$;
create function auth.role() returns text language sql stable as $$ select auth.jwt() ->> 'role' $$;
