-- Lists the policies and tables where RLS may let in more people than you meant. Run it on your own database: it only reads
-- the catalog, so it changes nothing and reads none of your rows.
--   psql -X -q -d DB -f sql/policies.sql
-- Run it alone: it ends with a commit, so with \i in the middle of a transaction of yours it would commit that too.
-- A line here is something to read, not always a mistake: a table that is public on purpose is on the list too.
--
--   no RLS           row level security is off, and a role that is not the owner has a privilege on the table.
--   skips RLS        a view, a materialized view or a SECURITY DEFINER function that a role that is not the owner can use, and that
--                    reads with the rights of its owner, whom RLS does not stop: the policies of the tables do not count
--                    there. The last column names the table and the owner; for a function only the owner. Read first the functions that
--                    say `does not look at who asks`: neither their code nor the functions that they call use `current_setting`, which
--                    `auth.uid()` does, or `session_user`, so they do the same for everybody who can execute them, unless a view
--                    that they read, a default or a trigger of a table that they write, or a policy that does stop the
--                    owner looks at who asks. A parameter with the user does not count: whoever calls writes it.
--                    The rest is right when it filters the rows itself. If not, `alter view v set (security_invoker = true)` from
--                    PostgreSQL 15 on; a materialized view cannot have that, and a rule that writes does
--                    not obey it: there, revoke the privilege.
--   user metadata    the condition, or a function that it calls, reads `user_metadata` or `raw_user_meta_data`. In Supabase Auth the user
--                    writes them, with `updateUser()`: whoever has signed up decides what they say. Use `app_metadata`, which only
--                    the server writes. A json column of yours with that key counts too.
--   whole role       the condition looks at the role in the claims and at no column of the row: it is met for every row, or for
--                    none. `auth.role() = 'authenticated'` is met by anybody who has signed up. A `role` key in a json
--                    column counts as the role too.
--   every row        the condition is `true`.
--   open anyway      the condition looks at the row, but it is an `or` with a side that does not, or a `coalesce(..., true)`. In
--                    `tenant_id = current_tenant() or current_tenant() is null`, whoever comes without a tenant reaches the rows of
--                    all of them. The same with `or auth.uid() is not null` and with `or true`. The `coalesce` counts only around
--                    `current_setting` or a function without arguments, such as `auth.uid()`. A function on that side is read too, but there
--                    only a `coalesce` like that counts, and only if it compares. A line can be right: `or my_admin_role() is not null`.
--                    To close it, take that side out. A job of yours that needs every row gets a role of its own, with its own policy.
--   all or nothing   the condition looks at no column of the row: whoever meets it reaches every row. Right for
--                    `is_admin()`, wrong for `auth.uid() is not null`.
--   same for all     a policy to write whose condition looks at the row but not at who asks, such as `for delete using (bucket_id = 'avatars')`:
--                    everybody in the column `roles` can write the same rows, whoever they belong to. Right for a form that anybody
--                    can send. To read is left out, because public rows are usual: `for select using (published)`.
--   reads the role   it looks at the role and at some column. Tests whose claims carry no role do not try it.
--   nobody           RLS is on and there is no policy: only roles that skip RLS reach its rows. TRUNCATE skips RLS for everybody.
--
-- USING and WITH CHECK are read apart. An open WITH CHECK lets people write rows in somebody else's name.
-- It misses a side of an `or` that is not `true`, `... is null` or `... is not null`, such as `owner_id = auth.uid() or is_member()`: it may be right.
-- It misses these too: `or not (auth.uid() is null)`, `or (select auth.uid() is not null)`, a side that reads a table, such as
-- `or (select tenant_id from profiles where id = auth.uid()) is null`, and an open `or` next to an `and`, such as
-- `deleted_at is null and (tenant_id = current_tenant() or current_tenant() is null)`.
-- Left out: roles that skip RLS, conditions that mention service_role (not when they read the user metadata or one side of an `or` is open),
-- privileges on single columns, trigger functions, functions that extensions create, some of what a view reads through a function: one that does not
-- return rows of the table, one whose columns it does not name (`to_jsonb(f)`, `count(*)`), or one next to the table or to another function that reads
-- it; what a function reads only through another one, and views on a table without RLS. A subquery, `concat` or a function of yours that is not
-- immutable counts as looking at who asks, even if it does not: such a policy is not listed as `same for all`.
-- Restrictive policies are not listed or subtracted, so one of yours may already close a line of this list.
-- Built-in functions only: somebody may have created one in `public` with the same name. It ends with the transaction.
begin read only;
set local search_path = pg_catalog;
with recursive conditions as (
  select n.nspname, c.relname, p.polname, part, expr::text as tree,
         regexp_replace(pg_get_expr(expr, p.polrelid), '\s+', ' ', 'g') as cond,
         case p.polcmd when 'r' then 'select' when 'a' then 'insert' when 'w' then 'update' when 'd' then 'delete' else 'all' end as command,
         case when p.polroles = '{0}' then 'public' else (select string_agg(r.rolname, ', ' order by r.rolname) from pg_roles r
           where r.oid = any (p.polroles) and not (r.rolsuper or r.rolbypassrls)) end as roles
  from pg_policy p join pg_class c on c.oid = p.polrelid join pg_namespace n on n.oid = c.relnamespace
       cross join lateral (values ('using', p.polqual), ('with check', p.polwithcheck)) half(part, expr)
  where p.polpermissive and expr is not null
), judged as materialized (
  -- PostgreSQL keeps a condition as a tree of {NODES}. A column is a VAR, and it is one of the policy's own table when it climbs
  -- (varlevelsup) out of every subquery (QUERY) that it is in.
  select c.*,
         exists (with node as (
             select i, m[1] as text, m[2]::int as climbs, sum(case m[1] when '}' then -1 else 1 end) over (order by i) as depth
             from regexp_matches(tree, '(?<!\\)(\{VAR [^{}]*:varlevelsup (\d+)|\{QUERY|\{|\})', 'g') with ordinality as x(m, i)
           ), query as materialized (
             select i, (select min(o.i) from node o where o.i > q.i and o.depth < q.depth) as closes from node q where q.text = '{QUERY')
           select from node v where climbs = (select count(*) from query q where v.i between q.i and coalesce(q.closes, v.i))) as reads_column,
         -- Each side of an OR opens the row on its own: one that compares with null and looks at no table, or a plain `true`.
         case when cond ~ ' OR ' or code ~* 'coalesce' then exists (with recursive node as materialized (
             select i, m[1] as text, m[2]::int as climbs, m[3]::oid as calls, sum(case m[1] when '}' then -1 else 1 end) over (order by i) as depth
             from regexp_matches(tree, '(?<!\\)(\{VAR [^{}]*:varlevelsup (\d+)|\{FUNCEXPR :funcid (\d+)|\{QUERY|\{BOOLEXPR :boolop or|\{NULLTEST|\{COALESCE|\{CONST :consttype 16 [^{}]*:constvalue \d+ \[[0 ]*1[0 ]*\]|\{|\})', 'g')
                  with ordinality as x(m, i)
           ), side as (
             select n.*, coalesce((select min(o.i) from node o where o.i > n.i and o.depth < n.depth), n.i) as closes from node n where i = 1
             union all
             select n.*, coalesce((select min(o.i) from node o where o.i > n.i and o.depth < n.depth), n.i)
             from side s join node n on n.i > s.i and n.i < s.closes and n.depth = s.depth + 1 and n.text <> '}' where s.text = '{BOOLEXPR :boolop or'
           ) select from side s where i > 1 and (text like '{CONST %' or text = '{NULLTEST' and not exists (select from node v where v.i between s.i and s.closes and climbs is not null))
             or text = '{COALESCE' and (select n.text like '{CONST %' from node n where n.i > s.i and n.i < s.closes and n.depth = s.depth + 1 and n.text <> '}' order by n.i desc limit 1)
             and exists (select from node n join pg_proc p on p.oid = n.calls where n.i between s.i and s.closes and p.provolatile <> 'i' and (p.pronamespace <> 'pg_catalog'::regnamespace and p.pronargs = 0 or p.proname = 'current_setting'))
             -- A function on that side: its `coalesce(..., true)` compares who asks with something that is not a constant, and no `and` or `not` is next to it.
             or exists (select from regexp_matches(regexp_replace(regexp_replace(pg_get_functiondef(s.calls), '--[^\n]*', '', 'g'),
               '\mcurrent_setting\s*\([^()]*\)|[\w.]+(?<!now|timestamp|random|random_uuid)\(\)', 'who_asks', 'gi'), '(\m(?:and|not)[\s(]*)?\mcoalesce\s*\(((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*),\s*true\s*\)(?![\s)]*and\M)', 'gi') m
               where m[1] is null and m[2] ~ 'who_asks' and m[2] ~* '=(?!>)|distinct from' and m[2] !~* '(=|<>)\s*(''|true\M|false\M)')
           ) end as open_side,
         code ~* '\mrole\(\)|request\.jwt\.claim\.role|->>?\s*''role''' as reads_role,
         -- It can know who asks only through a subquery, a CURRENT_USER or a function that is not immutable. Dates and the clock do not know.
         tree ~ '\{SUBLINK |\{SQLVALUEFUNCTION :op (9|1\d) ' or exists (select from regexp_matches(tree, ':(?:op)?funcid (\d+)', 'g') m join pg_proc p on p.oid = m[1]::oid
           where p.provolatile <> 'i' and not (p.pronamespace = 'pg_catalog'::regnamespace
             and p.proargtypes::oid[] || p.prorettype && '{date,time,timetz,timestamp,timestamptz,interval}'::regtype[]::oid[])) as knows_who,
         code ~* '''user_metadata''|"user_metadata"|[$][.]user_metadata\M|''\{([^'']*,)?\s*user_metadata\s*[,}]|\mraw_user_meta_data\M' as reads_meta
  from conditions c cross join lateral (  -- what the condition says, and the functions that it calls
    select concat_ws(' ', cond, string_agg(distinct pg_get_functiondef(m[1]::oid), ' ')) from regexp_matches(tree, ':(?:op)?funcid (\d+)', 'g') m) called(code)
), reach as (
  -- From each view, down to the tables. A view reads as its owner, or with security_invoker as whoever asks, also from inside another view.
  -- Whoever asks is null, or the owner of the materialized view that is being filled. A rule that writes always runs as the owner of its view.
  -- A function in its FROM runs as whoever asks, or as its owner if it is SECURITY DEFINER.
  select c.oid as view, c.oid as rel, null::oid as reads_as, null::oid as asks from pg_class c where c.relkind in ('v', 'm')
  union
  select reach.view, d.refobjid,
         case when position(':rtekind 0 :relid ' || d.refobjid || ' ' in w.ev_action::text) = 0 then  -- not in its FROM: a function that returns rows of the table
                coalesce((select p.proowner from pg_depend f join pg_proc p on p.oid = f.refobjid join pg_class t on t.reltype = p.prorettype
                  where f.classid = 'pg_rewrite'::regclass and f.objid = w.oid and f.refclassid = 'pg_proc'::regclass and p.prosecdef and t.oid = d.refobjid
                  order by exists (select from skips s where s.role = p.proowner and s.tbl = t.oid) desc limit 1), asker)
              when lower(c.reloptions::text) ~ 'security_invoker=(t(r|ru|rue)?|y(e|es)?|on|1)\M' and w.ev_type = '1' then asks else c.relowner end, asker
  from reach join pg_class c on c.oid = rel and c.relkind in ('v', 'm') join pg_rewrite w on w.ev_class = c.oid
       join pg_depend d on d.classid = 'pg_rewrite'::regclass and d.objid = w.oid and d.refclassid = 'pg_class'::regclass and d.refobjid <> c.oid
       cross join lateral (select case c.relkind when 'm' then c.relowner else asks end) who(asker)
), skips as (
  -- RLS does not stop a superuser, a role with BYPASSRLS, or the owner of the table if it is not forced.
  select r.oid as role, r.rolname, c.oid as tbl, format('%I.%I', n.nspname, c.relname) as tblname
  from pg_roles r cross join pg_class c join pg_namespace n on n.oid = c.relnamespace
  where c.relrowsecurity and (r.rolsuper or r.rolbypassrls or not c.relforcerowsecurity and pg_has_role(r.oid, c.relowner, 'usage'))
), code as materialized (
  select oid, lower(proname) as name, prosecdef, case prosrc when '' then regexp_replace(pg_get_functiondef(oid), '^.*?\n(?=BEGIN ATOMIC|RETURN )', '') else prosrc end as src from pg_proc
  where prokind in ('f', 'p') and pronamespace not in ('pg_catalog'::regnamespace, 'information_schema'::regnamespace)
), calls as materialized (
  select distinct oid, name, lower(coalesce(m[1], m[2])::name::text) as calls
  from code cross join lateral regexp_matches(src, '(?:"([^"]+)"|([^][[:space:]"''().,;:=<>+*/|!%^&~@#?`{}-]+))\s*\(', 'g') m
), knows as (
  -- Functions that read who asks, or that call one that does. CURRENT_USER is no help: in a SECURITY DEFINER function it is the owner.
  select oid, name from code where src ~* '\m(current_setting|session_user)\M'
  union
  select c.oid, c.name from knows k join calls c on c.calls = k.name
), findings as (
  select case when reads_meta then 3 when reads_role and not reads_column then 4 when cond = 'true' then 5 when not reads_column then 7
           when open_side then 6 when reads_role then 9 when command <> 'select' and not knows_who then 8 end as n,
         nspname, relname::text, polname::text, command, roles, part || ' ' || case when cond like '(%' then cond else '(' || cond || ')' end as condition
  from judged where roles is not null and cond <> 'false' and (reads_meta or open_side or cond !~* 'service_role')
  union all
  select case when c.relrowsecurity then 10 else 1 end, n.nspname, c.relname, null,
         string_agg(distinct lower(a.privilege_type), ', '), string_agg(distinct coalesce(r.rolname, 'public'), ', '), null
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
       cross join lateral aclexplode(c.relacl) a left join pg_roles r on r.oid = a.grantee
  where c.relkind in ('r', 'p', 'f') and n.nspname not in ('pg_catalog', 'information_schema')
    and a.grantee <> c.relowner and (r.oid is null or not (r.rolsuper or r.rolbypassrls))
    and (not c.relrowsecurity or not exists (select from pg_policy p where p.polrelid = c.oid))
  group by c.oid, c.relrowsecurity, n.nspname, c.relname
  union all
  select 2, n.nspname, c.relname, null, string_agg(distinct lower(a.privilege_type), ', '), string_agg(distinct coalesce(r.rolname, 'public'), ', '),
         (select string_agg(distinct 'reads ' || tblname || ' as ' || rolname, ', ') from reach join skips on role = reads_as and tbl = rel where view = c.oid)
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
       cross join lateral aclexplode(c.relacl) a left join pg_roles r on r.oid = a.grantee
  where a.grantee <> c.relowner and (r.oid is null or not (r.rolsuper or r.rolbypassrls)) and a.privilege_type in ('SELECT', 'INSERT', 'UPDATE', 'DELETE')
    and c.oid in (select view from reach join skips on role = reads_as and tbl = rel)
  group by c.oid, n.nspname, c.relname
  union all
  select 2, n.nspname, p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', null, 'execute',
         string_agg(distinct coalesce(r.rolname, 'public'), ', '), 'runs as ' || pg_get_userbyid(p.proowner) || case when p.oid in (select oid from knows) then '' else ', does not look at who asks' end
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
       cross join lateral aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a left join pg_roles r on r.oid = a.grantee
  where p.prosecdef and p.prorettype not in ('trigger'::regtype, 'event_trigger'::regtype) and p.proowner in (select role from skips)
    and a.grantee <> p.proowner and (r.oid is null or not (r.rolsuper or r.rolbypassrls))
    and not exists (select from pg_depend d where d.classid = 'pg_proc'::regclass and d.objid = p.oid and d.deptype = 'e')
    -- PUBLIC may execute every new function: it counts only if somebody can use its schema.
    and exists (select from pg_roles u where not (u.rolsuper or u.rolbypassrls) and u.oid <> p.proowner and u.rolname !~ '^pg_'
      and has_schema_privilege(u.oid, n.oid, 'usage') and case when a.grantee = 0 then true else pg_has_role(u.oid, a.grantee, 'usage') end)
  group by p.oid, n.nspname, p.proname, p.proowner
)
select (array['no RLS', 'skips RLS', 'user metadata', 'whole role', 'every row', 'open anyway', 'all or nothing', 'same for all', 'reads the role', 'nobody'])[n] as finding,
       nspname as schema, relname as "name", polname as policy, command, roles, condition
from findings where n is not null order by n, condition !~ 'who asks$', nspname, relname collate "C", polname collate "C", condition collate "C"; -- the same order in every database
commit;
