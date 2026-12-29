-- Lists the policies and tables where RLS may let in more people than you meant. Run it on your own database: it only reads
-- the catalog, so it changes nothing and reads none of your rows.
--   psql -X -q -d DB -f sql/policies.sql
-- Run it alone: it ends with a commit, so with \i in the middle of a transaction of yours it would commit that too.
-- A line here is something to read, not always a mistake: a table that is public on purpose is on the list too.
--
--   no RLS           row level security is off, and a role that is not the owner has a privilege on the table.
--   whole role       the condition looks at the role in the claims and at no column of the row: it is met for every row, or for
--                    none. `auth.role() = 'authenticated'` is met by anybody who has signed up. A `role` key in a json
--                    column counts as the role too.
--   every row        the condition is `true`.
--   all or nothing   the condition looks at no column of the row: whoever meets it reaches every row. Right for
--                    `is_admin()`, wrong for `auth.uid() is not null`.
--   reads the role   it looks at the role and at some column. Tests whose claims carry no role do not try it.
--   nobody           RLS is on and there is no policy: only roles that skip RLS reach its rows. TRUNCATE skips RLS for everybody.
--
-- USING and WITH CHECK are read apart. An open WITH CHECK lets people write rows in somebody else's name.
-- It misses a condition that looks at a column and is open anyway, such as `owner_id = auth.uid() or auth.uid() is not null`.
-- Left out: roles that skip RLS, conditions that mention service_role, privileges on single columns, views and functions.
-- Restrictive policies are not listed or subtracted, so one of yours may already close a line of this list.
-- Built-in functions only: somebody may have created one in `public` with the same name. It ends with the transaction.
begin read only;
set local search_path = pg_catalog;
with conditions as (
  select n.nspname, c.relname, p.polname, part, expr::text as tree,
         regexp_replace(pg_get_expr(expr, p.polrelid), '\s+', ' ', 'g') as cond,
         case p.polcmd when 'r' then 'select' when 'a' then 'insert' when 'w' then 'update' when 'd' then 'delete' else 'all' end as command,
         case when p.polroles = '{0}' then 'public' else (select string_agg(r.rolname, ', ' order by r.rolname) from pg_roles r
           where r.oid = any (p.polroles) and not (r.rolsuper or r.rolbypassrls)) end as roles
  from pg_policy p join pg_class c on c.oid = p.polrelid join pg_namespace n on n.oid = c.relnamespace
       cross join lateral (values ('using', p.polqual), ('with check', p.polwithcheck)) half(part, expr)
  where p.polpermissive and expr is not null
), judged as (
  -- PostgreSQL keeps a condition as a tree of {NODES}. A column is a VAR, and it is one of the policy's own table when it climbs
  -- (varlevelsup) out of every subquery (QUERY) that it is in.
  select c.*,
         exists (with node as (
             select i, m[1] as text, m[2]::int as climbs, sum(case m[1] when '}' then -1 else 1 end) over (order by i) as depth
             from regexp_matches(tree, '(?<!\\)(\{VAR [^{}]*:varlevelsup (\d+)|\{QUERY|\{|\})', 'g') with ordinality as x(m, i)
           ), query as materialized (
             select i, (select min(o.i) from node o where o.i > q.i and o.depth < q.depth) as closes from node q where q.text = '{QUERY')
           select from node v where climbs = (select count(*) from query q where v.i between q.i and coalesce(q.closes, v.i))) as reads_column,
         cond ~* re or exists (select from regexp_matches(tree, ':(?:op)?funcid (\d+)', 'g') m
           where pg_get_functiondef(m[1]::oid) ~* re) as reads_role
  from conditions c cross join (values ('\mrole\(\)|request\.jwt\.claim\.role|->>?\s*''role''')) claim(re)
), findings as (
  select case when reads_role and not reads_column then 2 when reads_role then 5 when cond = 'true' then 3 when not reads_column then 4 end as n,
         nspname, relname, polname::text, command, roles, part || ' ' || case when cond like '(%' then cond else '(' || cond || ')' end as condition
  from judged where roles is not null and cond <> 'false' and cond !~* 'service_role'
  union all
  select case when c.relrowsecurity then 6 else 1 end, n.nspname, c.relname, null,
         string_agg(distinct lower(a.privilege_type), ', '), string_agg(distinct coalesce(r.rolname, 'public'), ', '), null
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
       cross join lateral aclexplode(c.relacl) a left join pg_roles r on r.oid = a.grantee
  where c.relkind in ('r', 'p', 'f') and n.nspname not in ('pg_catalog', 'information_schema')
    and a.grantee <> c.relowner and (r.oid is null or not (r.rolsuper or r.rolbypassrls))
    and (not c.relrowsecurity or not exists (select from pg_policy p where p.polrelid = c.oid))
  group by c.oid, c.relrowsecurity, n.nspname, c.relname
)
select (array['no RLS', 'whole role', 'every row', 'all or nothing', 'reads the role', 'nobody'])[n] as finding,
       nspname as schema, relname as "table", polname as policy, command, roles, condition
from findings where n is not null order by n, 2, 3, 4, condition;
commit;
