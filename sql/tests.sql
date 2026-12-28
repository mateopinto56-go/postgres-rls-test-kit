-- RLS tests in plain SQL (no extensions). Run with:  psql -X -v ON_ERROR_STOP=1 -d DB -f sql/tests.sql
-- Everything runs in ONE transaction that ends in ROLLBACK. Each check prints "ok ..." and the first failure aborts the
-- file with a non-zero exit code. Data is arranged as superuser (RLS does not apply to superusers) and every access check
-- switches to a real, unprivileged role with SET LOCAL ROLE, which is the only way to test RLS honestly.
\set ON_ERROR_STOP on
set client_min_messages = notice;
begin;

create schema t;

-- set_claims(user, tenant, app_role, db_role): the claims of the next statement. With the first three null the setting is empty, as
-- on a connection that sends no claims. A policy that tests the setting itself, and not a claim, is only noticed that way. Otherwise the
-- claims carry the role, as PostgREST and Supabase send it: a policy such as auth.role() = 'authenticated' opens only with it.
-- An empty app_role leaves that claim out: PostgREST sends an anonymous request with the role and nothing else.
create function t.set_claims(uid uuid, tid uuid, arole text, dbrole text) returns void language sql as $$
  select set_config('request.jwt.claims', case when coalesce(uid::text, tid::text, arole) is null then ''
    else json_strip_nulls(json_build_object('role', dbrole, 'sub', uid, 'tenant_id', tid, 'app_role', nullif(arole, '')))::text end, true)
$$;

-- as_count(user, tenant, app_role, db_role, query, expected_rows, label)
create function t.as_count(uid uuid, tid uuid, arole text, dbrole text, q text, expected bigint, label text) returns void language plpgsql as $$
declare n bigint;
begin
  perform t.set_claims(uid, tid, arole, dbrole);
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
  perform t.set_claims(uid, tid, arole, 'app_user');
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
  perform t.set_claims(uid, tid, arole, dbrole);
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
  perform t.set_claims(uid, tid, arole, dbrole);
  execute format('set local role %I', dbrole);
  begin
    execute format('select count(*) from (%s) s', q) into n;
  exception when insufficient_privilege then n := 0;
  end;
  reset role;
  if n <> 0 then raise exception 'FAIL %: % row(s) visible', label, n; end if;
  raise notice 'ok   %', label;
end $$;

-- as_everyone(table, statement, expected, label): runs one statement as each identity of t.who and undoes it. expected has one value
-- per identity: the exact number of rows it returns or changes. 'denied' is 0 rows or SQLSTATE 42501. Whatever the number, each row
-- must be one that t.allowed gives to that identity: losing one row and gaining one of somebody else adds up the same. A SELECT must
-- return the column id. Being denied is accepted for any value, since a grant may cover only some columns: 1, 2 and 5 check that the
-- grants are there. refusal is one more SQLSTATE to take as denied. Only the changes of id use it, with P0001: a trigger that keeps
-- id from changing raises it. Anywhere else, and for an identity that must be denied, a trigger that stops at one row could hide
-- that the others are open.
create table t.who (n int, who text, uid uuid, tid uuid, arole text, dbrole text);
create table t.allowed (tbl text, n int, id uuid);
create function t.as_everyone(tbl text, q text, expected text[], label text, refusal text default null) returns void language plpgsql as $$
declare w record; n bigint; got text; ids uuid[]; before text[]; after text[]; place text := format('select array_agg(id || '' '' || ctid) from %I', tbl);
begin
  execute place into before;
  for w in select * from t.who order by t.who.n loop
    perform t.set_claims(w.uid, w.tid, w.arole, w.dbrole);
    execute format('set local role %I', w.dbrole);
    ids := null;
    begin
      if q ~* '^\s*select\M' then
        execute format('select count(*), array_agg(s.id) from (%s) s', q) into n, ids;
      else
        execute q;
        get diagnostics n = row_count;
        reset role;
        execute place into after;  -- a changed row moves to another ctid, a deleted one is gone
        select array_agg(split_part(b, ' ', 1)::uuid) into ids from unnest(before) b where b <> all (coalesce(after, '{}'));
      end if;
      -- a query that starts with WITH, a comment or a parenthesis ran as a write, so nobody looked at whose rows it returns
      got := case when n > 0 and ids is null and after is not distinct from before
        then format('%s row(s) and no change in %s: a query has to start with the word SELECT', n, tbl) else n::text end;
      raise exception using errcode = 'UNDO0';
    exception
      when sqlstate 'UNDO0' then null;
      when insufficient_privilege then got := 'denied';
      when others then got := case when sqlstate = refusal and expected[w.n] <> 'denied' then 'denied' else sqlstate end;
    end;
    reset role;
    if got = 'denied' then continue; end if;
    if got is distinct from replace(expected[w.n], 'denied', '0') then raise exception 'FAIL %, as %: expected %, got %', label, w.who, expected[w.n], got; end if;
    if exists (select from unnest(ids) i where i is not null and i not in (select l.id from t.allowed l where l.tbl = as_everyone.tbl and l.n = w.n)) then
      raise exception 'FAIL %, as %: the number of rows is right, but one of them belongs to somebody else', label, w.who;
    end if;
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
-- A SELECT that names no column needs the privilege on any one of them, so it also sees a grant on a single column.
insert into t.who values
  (1, 'member of tenant A', :ALICE, :A, 'member', 'app_user'),
  (2, 'admin of tenant A', :ADMINA, :A, 'admin', 'app_user'),
  (3, 'the same member with a claim for tenant B', :ALICE, :B, 'member', 'app_user'),
  (4, 'no identity claims', null, null, null, 'app_user'),
  (5, 'the anonymous role', :ALICE, :A, 'member', 'app_anon'),
  (6, 'the anonymous role with no identity claims', null, null, null, 'app_anon'),
  (7, 'the anonymous role with claims that name no user', null, null, '', 'app_anon');
-- The rows each identity may reach, written from the design and not read through the policies. The anonymous role has none.
insert into t.allowed
  select 'tenants', w.n, x.id from t.who w join tenants x on x.id = w.tid where w.dbrole = 'app_user' union all
  select 'users', w.n, x.id from t.who w join users x on x.tenant_id = w.tid where w.dbrole = 'app_user' union all
  select 'projects', w.n, x.id from t.who w join projects x on x.tenant_id = w.tid and (x.owner_id = w.uid or w.arole = 'admin') where w.dbrole = 'app_user' union all
  select 'tasks', w.n, x.id from t.who w join tasks x on x.tenant_id = w.tid and (x.owner_id = w.uid or w.arole = 'admin') where w.dbrole = 'app_user';
select t.as_everyone('tenants', $$select id from tenants$$, '{1,1,1,0,denied,denied,denied}', 'select on tenants');
select t.as_everyone('tenants', $$select null::uuid as id from tenants$$, '{1,1,1,0,denied,denied,denied}', 'select on tenants, any column');
select t.as_everyone('users', $$select id from users$$, '{3,3,1,0,denied,denied,denied}', 'select on users');
select t.as_everyone('users', $$select null::uuid as id from users$$, '{3,3,1,0,denied,denied,denied}', 'select on users, any column');
select t.as_everyone('projects', $$select id from projects$$, '{1,2,0,0,denied,denied,denied}', 'select on projects');
select t.as_everyone('projects', $$select null::uuid as id from projects$$, '{1,2,0,0,denied,denied,denied}', 'select on projects, any column');
select t.as_everyone('tasks', $$select id from tasks$$, '{2,3,0,0,denied,denied,denied}', 'select on tasks');
select t.as_everyone('tasks', $$select null::uuid as id from tasks$$, '{2,3,0,0,denied,denied,denied}', 'select on tasks, any column');
select t.as_everyone('tenants', $$insert into tenants values (gen_random_uuid(), 'New name')$$, '{denied,denied,denied,denied,denied,denied,denied}', 'insert on tenants');
select t.as_everyone('users', $$insert into users values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'new@example.test')$$, '{denied,denied,denied,denied,denied,denied,denied}', 'insert on users, own tenant');
select t.as_everyone('users', $$insert into users values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'new@example.test')$$, '{denied,denied,denied,denied,denied,denied,denied}', 'insert on users, another tenant');
select t.as_everyone('projects', $$insert into projects values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000002', 'New name')$$, '{denied,1,denied,denied,denied,denied,denied}', 'insert on projects, for a colleague');
select t.as_everyone('projects', $$insert into projects values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'New name')$$, '{denied,denied,1,denied,denied,denied,denied}', 'insert on projects, in another tenant');
select t.as_everyone('tasks', $$insert into tasks values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c2000000-0000-0000-0000-000000000002', 'a2000000-0000-0000-0000-000000000002', 'New name')$$, '{denied,1,denied,denied,denied,denied,denied}', 'insert on tasks, for a colleague');
select t.as_everyone('tasks', $$insert into tasks values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'c3000000-0000-0000-0000-000000000003', 'a1000000-0000-0000-0000-000000000001', 'New name')$$, '{denied,denied,1,denied,denied,denied,denied}', 'insert on tasks, in another tenant');
select t.as_everyone('tenants', $$update tenants set name = 'New name'$$, '{denied,denied,denied,denied,denied,denied,denied}', 'update on tenants');
select t.as_everyone('users', $$update users set tenant_id = 'a0000000-0000-0000-0000-000000000001'$$, '{denied,denied,denied,denied,denied,denied,denied}', 'update on users');
select t.as_everyone('projects', $$update projects set tenant_id = 'a0000000-0000-0000-0000-000000000001', owner_id = 'a1000000-0000-0000-0000-000000000001'$$, '{1,2,0,0,denied,denied,denied}', 'update on projects, taking them over');
select t.as_everyone('projects', $$update projects set owner_id = 'a2000000-0000-0000-0000-000000000002'$$, '{denied,2,0,0,denied,denied,denied}', 'update on projects, giving them to a colleague');
select t.as_everyone('projects', $$update projects set tenant_id = 'b0000000-0000-0000-0000-000000000001'$$, '{denied,denied,0,0,denied,denied,denied}', 'update on projects, moving them to another tenant');
select t.as_everyone('tasks', $$update tasks set tenant_id = 'a0000000-0000-0000-0000-000000000001', project_id = 'c1000000-0000-0000-0000-000000000001', owner_id = 'a1000000-0000-0000-0000-000000000001'$$, '{2,3,0,0,denied,denied,denied}', 'update on tasks, taking them over');
select t.as_everyone('tasks', $$update tasks set owner_id = 'a2000000-0000-0000-0000-000000000002'$$, '{denied,3,0,0,denied,denied,denied}', 'update on tasks, giving them to a colleague');
select t.as_everyone('tasks', $$update tasks set tenant_id = 'b0000000-0000-0000-0000-000000000001', project_id = 'c3000000-0000-0000-0000-000000000003'$$, '{denied,denied,0,0,denied,denied,denied}', 'update on tasks, moving them to another tenant');
-- The other columns, one at a time, for grants such as UPDATE (title). The values are the member's own, so the count is the rows it reaches.
select t.as_everyone('tenants', $$update tenants set id = gen_random_uuid()$$, '{denied,denied,denied,denied,denied,denied,denied}', 'update on tenants, column id');
select t.as_everyone('users', $$update users set id = gen_random_uuid()$$, '{denied,denied,denied,denied,denied,denied,denied}', 'update on users, column id');
select t.as_everyone('users', $$update users set email = gen_random_uuid() || '@example.test'$$, '{denied,denied,denied,denied,denied,denied,denied}', 'update on users, column email');
select t.as_everyone('projects', $$update projects set tenant_id = 'a0000000-0000-0000-0000-000000000001'$$, '{1,2,0,0,denied,denied,denied}', 'update on projects, column tenant_id');
select t.as_everyone('projects', $$update projects set owner_id = 'a1000000-0000-0000-0000-000000000001'$$, '{1,2,0,0,denied,denied,denied}', 'update on projects, column owner_id');
select t.as_everyone('projects', $$update projects set name = 'New ' || gen_random_uuid()$$, '{1,2,0,0,denied,denied,denied}', 'update on projects, column name');
select t.as_everyone('tasks', $$update tasks set id = gen_random_uuid()$$, '{2,3,0,0,denied,denied,denied}', 'update on tasks, column id', 'P0001');
select t.as_everyone('tasks', $$update tasks set tenant_id = 'a0000000-0000-0000-0000-000000000001'$$, '{2,3,0,0,denied,denied,denied}', 'update on tasks, column tenant_id');
select t.as_everyone('tasks', $$update tasks set project_id = 'c1000000-0000-0000-0000-000000000001'$$, '{2,3,0,0,denied,denied,denied}', 'update on tasks, column project_id');
select t.as_everyone('tasks', $$update tasks set owner_id = 'a1000000-0000-0000-0000-000000000001'$$, '{2,3,0,0,denied,denied,denied}', 'update on tasks, column owner_id');
select t.as_everyone('tasks', $$update tasks set title = 'New ' || gen_random_uuid()$$, '{2,3,0,0,denied,denied,denied}', 'update on tasks, column title');
select t.as_everyone('tasks', $$update tasks set done = true$$, '{2,3,0,0,denied,denied,denied}', 'update on tasks, column done');
select t.as_everyone('tenants', $$delete from tenants$$, '{denied,denied,denied,denied,denied,denied,denied}', 'delete on tenants');
select t.as_everyone('users', $$delete from users$$, '{denied,denied,denied,denied,denied,denied,denied}', 'delete on users');
-- without their tasks, or the foreign key would stop these two before the rows could be counted
savepoint with_tasks;
delete from tasks;
select t.as_everyone('projects', $$update projects set id = gen_random_uuid()$$, '{1,2,0,0,denied,denied,denied}', 'update on projects, column id', 'P0001');
select t.as_everyone('projects', $$delete from projects$$, '{1,2,0,0,denied,denied,denied}', 'delete on projects');
rollback to savepoint with_tasks;
select t.as_everyone('tasks', $$delete from tasks$$, '{2,3,0,0,denied,denied,denied}', 'delete on tasks');

-- 5. Writes: WITH CHECK and USING
select t.as_changes(:ALICE, :A, 'member', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'New name')$$, 1, 'member can insert their own task');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000002', 'for adam')$$, '42501', 'member cannot create a task owned by someone else');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'c3000000-0000-0000-0000-000000000003', 'a1000000-0000-0000-0000-000000000001', 'cross')$$, '42501', 'member cannot insert into another tenant');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c3000000-0000-0000-0000-000000000003', 'a1000000-0000-0000-0000-000000000001', 'x-project')$$, '23503', 'a task cannot reference a project of another tenant (composite foreign key)');
select t.as_changes(:ADMINA, :A, 'admin', $$insert into tasks (id, tenant_id, project_id, owner_id, title) values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'c1000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'by admin')$$, 1, 'tenant admin can create a task for a member of the tenant');
select t.as_changes(:ALICE, :A, 'member', $$update tasks set done = true where owner_id = 'a2000000-0000-0000-0000-000000000002'$$, 0, 'member cannot update a colleague task (0 rows)');
select t.as_changes(:ALICE, :A, 'member', $$update tasks set done = true where title = 'Alice 1'$$, 1, 'member can update their own task');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$update tasks set owner_id = 'a2000000-0000-0000-0000-000000000002' where title = 'Alice 2'$$, '42501', 'member cannot hand a task to someone else (WITH CHECK on update)');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$update tasks set tenant_id = 'b0000000-0000-0000-0000-000000000001' where title = 'Alice 2'$$, '42501', 'a row cannot be moved to another tenant');
select t.as_changes(:ALICE, :A, 'member', $$delete from tasks where owner_id = 'a2000000-0000-0000-0000-000000000002'$$, 0, 'member cannot delete a colleague task (0 rows)');
select t.as_changes(:ALICE, :A, 'member', $$delete from tasks where title = 'Alice 2'$$, 1, 'member can delete their own task');
select t.as_changes(:ADMINA, :A, 'admin', $$update tasks set done = true where title = 'by admin'$$, 1, 'tenant admin can update any task of the tenant');
select t.as_changes(:ADMINA, :A, 'admin', $$delete from tasks where owner_id = 'a2000000-0000-0000-0000-000000000002'$$, 1, 'tenant admin can delete any task of the tenant');
select t.as_changes(:ALICE, :A, 'member', $$insert into projects values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'New name')$$, 1, 'member can insert their own project');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into projects values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000002', 'for adam')$$, '42501', 'member cannot create a project owned by someone else');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into projects values (gen_random_uuid(), 'b0000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'cross')$$, '42501', 'member cannot insert a project into another tenant');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$update projects set owner_id = 'a2000000-0000-0000-0000-000000000002' where name = 'Alice project'$$, '42501', 'member cannot hand a project to someone else (WITH CHECK on update)');
select t.as_changes(:ADMINA, :A, 'admin', $$insert into projects values (gen_random_uuid(), 'a0000000-0000-0000-0000-000000000001', 'a1000000-0000-0000-0000-000000000001', 'By the admin')$$, 1, 'tenant admin can create a project for a member of the tenant');
select t.as_changes(:ALICE, :A, 'member', $$update projects set name = 'Alice, renamed' where name = 'Alice project'$$, 1, 'member can update their own project');
select t.as_changes(:ADMINA, :A, 'admin', $$update projects set name = 'Adam, renamed' where name = 'Adam project'$$, 1, 'tenant admin can update any project of the tenant');
select t.as_changes(:ALICE, :A, 'member', $$delete from projects where name = 'New name'$$, 1, 'member can delete their own project');
select t.as_changes(:ADMINA, :A, 'admin', $$delete from projects where name = 'Adam, renamed'$$, 1, 'tenant admin can delete any project of the tenant');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$insert into tenants values (gen_random_uuid(), 'rogue')$$, '42501', 'tables without a write grant stay read-only (tenants)');
select t.as_error(:ALICE, :A, 'member', 'app_user', $$update users set email = 'renamed@example.test'$$, '42501', 'users cannot be modified through the API role');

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
  -- read from the catalog: information_schema shows a grant only to the roles involved in it, and leaves materialized views out.
  -- Grantee 0 is PUBLIC. A grant on one column, such as GRANT SELECT (email), is kept with the column.
  select string_agg(c.relname, ' ' order by c.relname) into bad from pg_class c
    where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p', 'v', 'm', 'f') and (
      exists (select from aclexplode(c.relacl) a where a.grantee = 0) or
      exists (select from pg_attribute t, aclexplode(t.attacl) a where t.attrelid = c.oid and not t.attisdropped and a.grantee = 0));
  if bad is not null then raise exception 'FAIL lint: privileges granted to PUBLIC on: %', bad; end if;
  raise notice 'ok   no grants to PUBLIC on public tables, views and materialized views';
end $$;

-- 8. Lint: no API role may TRUNCATE a table. RLS does not apply to it, so it would empty the table for every tenant.
-- The owner of a table can always give itself that right, so this also reports a table that belongs to an API role.
do $$
declare bad text;
begin
  select string_agg(format('%s (%s)', c.relname, w.dbrole), ' ' order by c.relname, w.dbrole) into bad
    from pg_class c, (select distinct dbrole from t.who) w
    where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p')
      and (has_table_privilege(w.dbrole, c.oid, 'TRUNCATE') or pg_has_role(w.dbrole, c.relowner, 'MEMBER'));
  if bad is not null then raise exception 'FAIL lint: an API role can TRUNCATE, by grant or as the owner: %', bad; end if;
  raise notice 'ok   no API role can TRUNCATE a public table';
end $$;

rollback;
\echo ALL RLS TESTS PASSED
