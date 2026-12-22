-- RLS tests in plain SQL (no extensions). Run with:  psql -X -v ON_ERROR_STOP=1 -d DB -f sql/tests.sql
-- Everything runs in ONE transaction that ends in ROLLBACK. Each check prints "ok ..." and the first failure aborts the
-- file with a non-zero exit code. Data is arranged as superuser (RLS does not apply to superusers) and every access check
-- switches to a real, unprivileged role with SET LOCAL ROLE, which is the only way to test RLS honestly.
\set ON_ERROR_STOP on
set client_min_messages = notice;
begin;

create schema t;

-- as_count(user, tenant, app_role, db_role, query, expected_rows, label)
create function t.as_count(uid uuid, tid uuid, arole text, dbrole text, q text, expected bigint, label text) returns void language plpgsql as $$
declare n bigint;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', uid, 'tenant_id', tid, 'app_role', arole)::text, true);
  execute format('set local role %I', dbrole);
  execute format('select count(*) from (%s) s', q) into n;
  reset role;
  if n is distinct from expected then raise exception 'FAIL %: expected % row(s), got %', label, expected, n; end if;
  raise notice 'ok   %', label;
end $$;

-- as_changes(user, tenant, app_role, query, expected_affected_rows, label) for INSERT/UPDATE/DELETE
create function t.as_changes(uid uuid, tid uuid, arole text, q text, expected bigint, label text) returns void language plpgsql as $$
declare n bigint;
begin
  perform set_config('request.jwt.claims', json_build_object('sub', uid, 'tenant_id', tid, 'app_role', arole)::text, true);
  set local role app_user;
  execute q;
  get diagnostics n = row_count;
  reset role;
  if n is distinct from expected then raise exception 'FAIL %: expected % affected row(s), got %', label, expected, n; end if;
  raise notice 'ok   %', label;
end $$;

-- as_error(user, tenant, app_role, db_role, statement, expected_sqlstate, label): the statement MUST fail with that SQLSTATE
create function t.as_error(uid uuid, tid uuid, arole text, dbrole text, q text, expected text, label text) returns void language plpgsql as $$
declare got text := 'none';
begin
  -- outside the handler: not being allowed to SET ROLE must abort, not count as the expected denial
  perform set_config('request.jwt.claims', json_build_object('sub', uid, 'tenant_id', tid, 'app_role', arole)::text, true);
  execute format('set local role %I', dbrole);
  begin
    execute q;
  exception when others then got := sqlstate;
  end;
  reset role;
  if got is distinct from expected then raise exception 'FAIL %: expected SQLSTATE %, got %', label, expected, got; end if;
  raise notice 'ok   %', label;
end $$;

-- as_no_access(user, tenant, app_role, db_role, query, label): the query must be denied (SQLSTATE 42501) or return no rows
create function t.as_no_access(uid uuid, tid uuid, arole text, dbrole text, q text, label text) returns void language plpgsql as $$
declare n bigint := 0;
begin
  -- outside the handler: not being allowed to SET ROLE must abort, not count as "no access"
  perform set_config('request.jwt.claims', json_build_object('sub', uid, 'tenant_id', tid, 'app_role', arole)::text, true);
  execute format('set local role %I', dbrole);
  begin
    execute format('select count(*) from (%s) s', q) into n;
  exception when insufficient_privilege then n := 0;
  end;
  reset role;
  if n <> 0 then raise exception 'FAIL %: % row(s) visible', label, n; end if;
  raise notice 'ok   %', label;
end $$;

-- as_everyone(statement, expected, label): runs one statement as each identity of t.who and undoes it. expected has one value
-- per identity: the most rows it may return or change; 'denied' is the same as 0. Reaching fewer rows, or being denied with SQLSTATE
-- 42501, is not a leak: a grant may cover only some columns. What each identity must be able to do is checked in 1, 2 and 5.
create table t.who (n int, who text, uid uuid, tid uuid, arole text, dbrole text);
create function t.as_everyone(q text, expected text[], label text) returns void language plpgsql as $$
declare w record; n bigint; got text;
begin
  for w in select * from t.who order by t.who.n loop
    perform set_config('request.jwt.claims', json_build_object('sub', w.uid, 'tenant_id', w.tid, 'app_role', w.arole)::text, true);
    execute format('set local role %I', w.dbrole);
    begin
      execute q;
      get diagnostics n = row_count;
      got := n;
      raise exception using errcode = 'UNDO0';
    exception
      when sqlstate 'UNDO0' then null;
      when insufficient_privilege then got := 'denied';
      when others then got := sqlstate;
    end;
    reset role;
    if got <> 'denied' and (got !~ '^[0-9]{1,4}$' or got::bigint > replace(expected[w.n], 'denied', '0')::bigint) then raise exception 'FAIL %, as %: expected at most %, got %', label, w.who, expected[w.n], got; end if;
  end loop;
  raise notice 'ok   %', label;
end $$;

-- Arrange (superuser): two tenants, users, projects and tasks.
insert into tenants values ('a0000000-0000-0000-0000-000000000001', 'Tenant A'), ('b0000000-0000-0000-0000-000000000001', 'Tenant B');
insert into users values
  ('a1000000-0000-0000-0000-000000000001', 'a0000000-0000-0000-0000-000000000001', 'alice@example.test'),
  ('a2000000-0000-0000-0000-000000000002', 'a0000000-0000-0000-0000-000000000001', 'adam@example.test'),
  ('a3000000-0000-0000-0000-000000000003', 'a0000000-0000-0000-0000-000000000001', 'admin-a@example.test'),
  ('b1000000-0000-0000-0000-000000000001', 'b0000000-0000-0000-0000-000000000001', 'bob@example.test');
insert into projects values
  ('c1000000-0000-0000-0000-000000000001', 'a0000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'Alice project'),
  ('c2000000-0000-0000-0000-000000000002', 'a0000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000002', 'Adam project'),
  ('c3000000-0000-0000-0000-000000000003', 'b0000000-0000-0000-0000-000000000001', 'b1000000-0000-0000-0000-000000000001', 'Bob project');
insert into tasks (id, tenant_id, project_id, owner_id, title) values
  ('d1000000-0000-0000-0000-000000000001', 'a0000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'Alice 1'),
  ('d1000000-0000-0000-0000-000000000002', 'a0000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'Alice 2'),
  ('d2000000-0000-0000-0000-000000000003', 'a0000000-0000-0000-0000-000000000001', 'c2000000-0000-0000-0000-000000000002', 'a2000000-0000-0000-0000-000000000002', 'Adam 1'),
  ('d3000000-0000-0000-0000-000000000004', 'b0000000-0000-0000-0000-000000000001', 'c3000000-0000-0000-0000-000000000003', 'b1000000-0000-0000-0000-000000000001', 'Bob 1');

\set A  '''a0000000-0000-0000-0000-000000000001'''
\set B  '''b0000000-0000-0000-0000-000000000001'''
\set ALICE '''a1000000-0000-0000-0000-000000000001'''
\set ADAM  '''a2000000-0000-0000-0000-000000000002'''
\set ADMINA '''a3000000-0000-0000-0000-000000000003'''
\set BOB '''b1000000-0000-0000-0000-000000000001'''

-- 1. Isolation between tenants and between members
select t.as_count(:ALICE, :A, 'member', 'app_user', 'select 1 from tasks', 2, 'member sees only their own tasks (2 of 4)');
select t.as_count(:ADAM,  :A, 'member', 'app_user', 'select 1 from tasks', 1, 'a colleague sees only their own task');
select t.as_count(:BOB,   :B, 'member', 'app_user', 'select 1 from tasks', 1, 'a member of another tenant sees only their tenant');
select t.as_count(:ALICE, :A, 'member', 'app_user', 'select 1 from projects', 1, 'member sees only their own project');
select t.as_count(:ALICE, :A, 'member', 'app_user', 'select 1 from tenants', 1, 'a member sees only their own tenant row');
select t.as_count(:ALICE, :A, 'member', 'app_user', 'select 1 from users', 3, 'a member sees the users of their tenant, not other tenants');
select t.as_count(:ALICE, :A, 'member', 'app_user', $$select 1 from tasks where tenant_id = 'b0000000-0000-0000-0000-000000000001'$$, 0, 'filtering by another tenant id returns nothing');

-- 2. Tenant admin
select t.as_count(:ADMINA, :A, 'admin', 'app_user', 'select 1 from tasks', 3, 'tenant admin sees every task of the tenant');
select t.as_count(:ADMINA, :A, 'admin', 'app_user', $$select 1 from tasks where tenant_id = 'b0000000-0000-0000-0000-000000000001'$$, 0, 'tenant admin sees nothing of another tenant');

-- 3. Missing or foreign identity
select t.as_count(null, null, null, 'app_user', 'select 1 from tasks', 0, 'no identity claims: no rows');
select t.as_count(:ALICE, :B, 'member', 'app_user', 'select 1 from tasks', 0, 'a user id that does not belong to the claimed tenant sees nothing');
select t.as_no_access(null, null, null, 'app_anon', 'select * from tasks', 'anonymous role cannot read tasks (denied or no rows)');
select t.as_no_access(null, null, null, 'app_user', 'select * from tasks', 'no identity claims: nothing visible through as_no_access (no rows path)');
select t.as_no_access(:ALICE, :A, 'member', 'app_anon', 'select * from tasks', 'the anonymous role cannot read even with valid claims');
select t.as_no_access(:ALICE, :A, 'member', 'app_anon', 'select * from tenants', 'the anonymous role cannot read tenants, even with valid claims');
select t.as_no_access(:ALICE, :A, 'member', 'app_anon', 'select * from users', 'the anonymous role cannot read users, even with valid claims');
select t.as_no_access(:ALICE, :A, 'member', 'app_anon', 'select * from projects', 'the anonymous role cannot read projects, even with valid claims');

-- 4. Every operation on every table, as each identity. The statements have no WHERE, and must not get one: with a WHERE,
-- PostgreSQL also applies the SELECT policy to an UPDATE or DELETE, which hides a policy that opens only that operation.
-- "select 1" needs the privilege on any one column, so it also sees a grant on a single column.
insert into t.who values
  (1, 'member of tenant A', :ALICE, :A, 'member', 'app_user'),
  (2, 'admin of tenant A', :ADMINA, :A, 'admin', 'app_user'),
  (3, 'the same member with a claim for tenant B', :ALICE, :B, 'member', 'app_user'),
  (4, 'no identity claims', null, null, null, 'app_user'),
  (5, 'the anonymous role', :ALICE, :A, 'member', 'app_anon');
select t.as_everyone($$select 1 from tenants$$, '{1,1,1,0,denied}', 'select on tenants');
select t.as_everyone($$select 1 from users$$, '{3,3,1,0,denied}', 'select on users');
select t.as_everyone($$select 1 from projects$$, '{1,2,0,0,denied}', 'select on projects');
select t.as_everyone($$select 1 from tasks$$, '{2,3,0,0,denied}', 'select on tasks');
select t.as_everyone($$insert into tenants values (gen_random_uuid(), 'new')$$, '{denied,denied,denied,denied,denied}', 'insert on tenants');
select t.as_everyone($$insert into users values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'new@example.test')$$, '{denied,denied,denied,denied,denied}', 'insert on users, own tenant');
select t.as_everyone($$insert into users values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'new@example.test')$$, '{denied,denied,denied,denied,denied}', 'insert on users, another tenant');
select t.as_everyone($$insert into projects values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000002', 'new')$$, '{denied,1,denied,denied,denied}', 'insert on projects, for a colleague');
select t.as_everyone($$insert into projects values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'new')$$, '{denied,denied,1,denied,denied}', 'insert on projects, in another tenant');
select t.as_everyone($$insert into tasks values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c2000000-0000-0000-0000-000000000002', 'a2000000-0000-0000-0000-000000000002', 'new')$$, '{denied,1,denied,denied,denied}', 'insert on tasks, for a colleague');
select t.as_everyone($$insert into tasks values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'c3000000-0000-0000-0000-000000000003', 'a1000000-0000-0000-0000-000000000001', 'new')$$, '{denied,denied,1,denied,denied}', 'insert on tasks, in another tenant');
select t.as_everyone($$update tenants set name = 'x'$$, '{denied,denied,denied,denied,denied}', 'update on tenants');
select t.as_everyone($$update users set tenant_id = 'a0000000-0000-0000-0000-000000000001'$$, '{denied,denied,denied,denied,denied}', 'update on users');
select t.as_everyone($$update projects set tenant_id = 'a0000000-0000-0000-0000-000000000001', owner_id = 'a1000000-0000-0000-0000-000000000001'$$, '{1,2,0,0,denied}', 'update on projects, taking them over');
select t.as_everyone($$update projects set owner_id = 'a2000000-0000-0000-0000-000000000002'$$, '{denied,2,0,0,denied}', 'update on projects, giving them to a colleague');
select t.as_everyone($$update projects set tenant_id = 'b0000000-0000-0000-0000-000000000001'$$, '{denied,denied,0,0,denied}', 'update on projects, moving them to another tenant');
select t.as_everyone($$update tasks set tenant_id = 'a0000000-0000-0000-0000-000000000001', project_id = 'c1000000-0000-0000-0000-000000000001', owner_id = 'a1000000-0000-0000-0000-000000000001'$$, '{2,3,0,0,denied}', 'update on tasks, taking them over');
select t.as_everyone($$update tasks set owner_id = 'a2000000-0000-0000-0000-000000000002'$$, '{denied,3,0,0,denied}', 'update on tasks, giving them to a colleague');
select t.as_everyone($$update tasks set tenant_id = 'b0000000-0000-0000-0000-000000000001', project_id = 'c3000000-0000-0000-0000-000000000003'$$, '{denied,denied,0,0,denied}', 'update on tasks, moving them to another tenant');
-- One column at a time, for grants such as UPDATE (title). The values are the member's own, so the count is the rows it reaches.
select t.as_everyone($$update tenants set id = gen_random_uuid()$$, '{denied,denied,denied,denied,denied}', 'update on tenants, column id');
select t.as_everyone($$update tenants set name = 'x'$$, '{denied,denied,denied,denied,denied}', 'update on tenants, column name');
select t.as_everyone($$update users set id = gen_random_uuid()$$, '{denied,denied,denied,denied,denied}', 'update on users, column id');
select t.as_everyone($$update users set tenant_id = 'a0000000-0000-0000-0000-000000000001'$$, '{denied,denied,denied,denied,denied}', 'update on users, column tenant_id');
select t.as_everyone($$update users set email = gen_random_uuid()::text$$, '{denied,denied,denied,denied,denied}', 'update on users, column email');
select t.as_everyone($$update projects set tenant_id = 'a0000000-0000-0000-0000-000000000001'$$, '{1,2,0,0,denied}', 'update on projects, column tenant_id');
select t.as_everyone($$update projects set owner_id = 'a1000000-0000-0000-0000-000000000001'$$, '{1,2,0,0,denied}', 'update on projects, column owner_id');
select t.as_everyone($$update projects set name = 'x'$$, '{1,2,0,0,denied}', 'update on projects, column name');
select t.as_everyone($$update tasks set id = gen_random_uuid()$$, '{2,3,0,0,denied}', 'update on tasks, column id');
select t.as_everyone($$update tasks set tenant_id = 'a0000000-0000-0000-0000-000000000001'$$, '{2,3,0,0,denied}', 'update on tasks, column tenant_id');
select t.as_everyone($$update tasks set project_id = 'c1000000-0000-0000-0000-000000000001'$$, '{2,3,0,0,denied}', 'update on tasks, column project_id');
select t.as_everyone($$update tasks set owner_id = 'a1000000-0000-0000-0000-000000000001'$$, '{2,3,0,0,denied}', 'update on tasks, column owner_id');
select t.as_everyone($$update tasks set title = 'x'$$, '{2,3,0,0,denied}', 'update on tasks, column title');
select t.as_everyone($$update tasks set done = true$$, '{2,3,0,0,denied}', 'update on tasks, column done');
select t.as_everyone($$delete from tenants$$, '{denied,denied,denied,denied,denied}', 'delete on tenants');
select t.as_everyone($$delete from users$$, '{denied,denied,denied,denied,denied}', 'delete on users');
-- without their tasks, or the foreign key would stop these two before the rows could be counted
savepoint with_tasks;
delete from tasks;
select t.as_everyone($$update projects set id = gen_random_uuid()$$, '{1,2,0,0,denied}', 'update on projects, column id');
select t.as_everyone($$delete from projects$$, '{1,2,0,0,denied}', 'delete on projects');
rollback to savepoint with_tasks;
select t.as_everyone($$delete from tasks$$, '{2,3,0,0,denied}', 'delete on tasks');

-- 5. Writes: WITH CHECK and USING
select t.as_changes(:ALICE, :A, 'member', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'new')$$, 1, 'member can insert their own task');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000002', 'for adam')$$, '42501', 'member cannot create a task owned by someone else');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'c3000000-0000-0000-0000-000000000003', 'a1000000-0000-0000-0000-000000000001', 'cross')$$, '42501', 'member cannot insert into another tenant');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c3000000-0000-0000-0000-000000000003', 'a1000000-0000-0000-0000-000000000001', 'x-project')$$, '23503', 'a task cannot reference a project of another tenant (composite foreign key)');
select t.as_changes(:ADMINA, :A, 'admin', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'by admin')$$, 1, 'tenant admin can create a task for a member of the tenant');
select t.as_changes(:ALICE, :A, 'member', $$update tasks set title = 'x' where owner_id = 'a2000000-0000-0000-0000-000000000002'$$, 0, 'member cannot update a colleague task (0 rows)');
select t.as_changes(:ALICE, :A, 'member', $$update tasks set title = 'Alice, renamed' where title = 'Alice 1'$$, 1, 'member can update their own task');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$update tasks set owner_id = 'a2000000-0000-0000-0000-000000000002' where title = 'Alice 2'$$, '42501', 'member cannot hand a task to someone else (WITH CHECK on update)');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$update tasks set tenant_id = 'b0000000-0000-0000-0000-000000000001' where title = 'Alice 2'$$, '42501', 'a row cannot be moved to another tenant');
select t.as_changes(:ALICE, :A, 'member', $$delete from tasks where owner_id = 'a2000000-0000-0000-0000-000000000002'$$, 0, 'member cannot delete a colleague task (0 rows)');
select t.as_changes(:ALICE, :A, 'member', $$delete from tasks where title = 'Alice 2'$$, 1, 'member can delete their own task');
select t.as_changes(:ADMINA, :A, 'admin', $$delete from tasks where owner_id = 'a2000000-0000-0000-0000-000000000002'$$, 1, 'tenant admin can delete any task of the tenant');
select t.as_changes(:ALICE, :A, 'member', $$insert into projects values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'new')$$, 1, 'member can insert their own project');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into projects values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000002', 'for adam')$$, '42501', 'member cannot create a project owned by someone else');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into projects values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'cross')$$, '42501', 'member cannot insert a project into another tenant');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$update projects set owner_id = 'a2000000-0000-0000-0000-000000000002' where name = 'Alice project'$$, '42501', 'member cannot hand a project to someone else (WITH CHECK on update)');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into tenants values (gen_random_uuid(), 'rogue')$$, '42501', 'tables without a write grant stay read-only (tenants)');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$update users set email = 'x@example.test'$$, '42501', 'users cannot be modified through the API role');

-- 6. Lint: every application table must have RLS enabled AND forced, and at least one policy
do $$
declare r record; bad text := '';
begin
  for r in select c.relname, c.relrowsecurity, c.relforcerowsecurity, (select count(*) from pg_policies p where p.schemaname = 'public' and p.tablename = c.relname) as n
           from pg_class c join pg_namespace s on s.oid = c.relnamespace where s.nspname = 'public' and c.relkind in ('r', 'p') loop
    if not r.relrowsecurity then bad := bad || ' ' || r.relname || '(RLS off)'; end if;
    if not r.relforcerowsecurity then bad := bad || ' ' || r.relname || '(not forced)'; end if;
    if r.n = 0 then bad := bad || ' ' || r.relname || '(no policy)'; end if;
  end loop;
  if bad <> '' then raise exception 'FAIL lint:%', bad; end if;
  raise notice 'ok   every public table has RLS enabled, forced and at least one policy';
end $$;

-- 7. Lint: no privileges granted to PUBLIC on application tables, views and materialized views. Functions are left out: PostgreSQL
-- gives PUBLIC the right to execute every new function, so this check would complain about any normal schema.
do $$
declare bad text;
begin
  select string_agg(table_name, ' ' order by table_name) into bad from (
    select table_name from information_schema.role_table_grants where table_schema = 'public' and grantee = 'PUBLIC'
    union  -- column grants such as GRANT SELECT (email) do not appear in the table view
    select table_name from information_schema.column_privileges where table_schema = 'public' and grantee = 'PUBLIC'
    union  -- information_schema leaves materialized views out, and RLS does not apply to them (grantee 0 is PUBLIC)
    select c.relname from pg_class c where c.relnamespace = 'public'::regnamespace and c.relkind = 'm' and (
      exists (select from aclexplode(c.relacl) a where a.grantee = 0) or
      exists (select from pg_attribute t, aclexplode(t.attacl) a where t.attrelid = c.oid and a.grantee = 0))) g;
  if bad is not null then raise exception 'FAIL lint: privileges granted to PUBLIC on: %', bad; end if;
  raise notice 'ok   no grants to PUBLIC on public tables, views and materialized views';
end $$;

-- 8. Lint: no API role may TRUNCATE a table. RLS does not apply to it, so it would empty the table for every tenant.
-- The owner of a table can always do it, so this also reports a table that belongs to an API role.
do $$
declare bad text;
begin
  select string_agg(format('%s (%s)', c.relname, w.dbrole), ' ' order by c.relname, w.dbrole) into bad
    from pg_class c, (select distinct dbrole from t.who) w
    where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p') and has_table_privilege(w.dbrole, c.oid, 'TRUNCATE');
  if bad is not null then raise exception 'FAIL lint: an API role can TRUNCATE, by grant or as the owner: %', bad; end if;
  raise notice 'ok   no API role can TRUNCATE a public table';
end $$;

rollback;
\echo ALL RLS TESTS PASSED
