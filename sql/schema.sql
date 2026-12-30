-- Example multi-tenant schema with row level security (RLS). All data is invented.
-- Model: every row belongs to a tenant; a member sees only their own projects and tasks, plus
-- their tenant and its users; a tenant admin sees every row of their tenant.
-- Identity comes from the JWT claims in the setting request.jwt.claims (the convention used by PostgREST and Supabase):
--   {"sub": "<user uuid>", "tenant_id": "<tenant uuid>", "app_role": "admin"|"member"}
-- For Supabase, scripts/supabase.sh prints this file with auth.uid() and the roles that are there. The claims are trusted here
-- because in a real deployment the API layer verifies the token before it sets them.

create schema app;

create function app.claim(k text) returns text language sql stable as
  $$ select nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> k $$;
create function app.uid() returns uuid language sql stable as $$ select app.claim('sub')::uuid $$;
create function app.tid() returns uuid language sql stable as $$ select app.claim('tenant_id')::uuid $$;
create function app.is_admin() returns boolean language sql stable as $$ select coalesce(app.claim('app_role'), '') = 'admin' $$;

-- Roles used by the API layer. app_anon deliberately gets no privileges at all.
do $$ begin
  if not exists (select 1 from pg_roles where rolname = 'app_user') then create role app_user nologin; end if;
  if not exists (select 1 from pg_roles where rolname = 'app_anon') then create role app_anon nologin; end if;
end $$;

create table tenants (id uuid primary key, name text not null);
create table users (id uuid primary key, tenant_id uuid not null references tenants(id), email text not null unique);
create table projects (
  id uuid primary key, tenant_id uuid not null references tenants(id), owner_id uuid not null references users(id),
  name text not null, unique (tenant_id, id));
create table tasks (
  id uuid primary key, tenant_id uuid not null, project_id uuid not null, owner_id uuid not null references users(id),
  title text not null, done boolean not null default false,
  foreign key (tenant_id, project_id) references projects (tenant_id, id));   -- a task cannot point at another tenant's project

alter table tenants enable row level security;  alter table tenants force row level security;
alter table users enable row level security;    alter table users force row level security;
alter table projects enable row level security; alter table projects force row level security;
alter table tasks enable row level security;    alter table tasks force row level security;

create policy tenants_read on tenants for select using (id = app.tid());
create policy users_read on users for select using (tenant_id = app.tid());
create policy projects_rw on projects for all
  using (tenant_id = app.tid() and (owner_id = app.uid() or app.is_admin()))
  with check (tenant_id = app.tid() and (owner_id = app.uid() or app.is_admin()));
create policy tasks_rw on tasks for all
  using (tenant_id = app.tid() and (owner_id = app.uid() or app.is_admin()))
  with check (tenant_id = app.tid() and (owner_id = app.uid() or app.is_admin()));

grant usage on schema public, app to app_user;
grant execute on all functions in schema app to app_user;
grant select on tenants, users to app_user;
grant select, insert, update, delete on projects, tasks to app_user;
