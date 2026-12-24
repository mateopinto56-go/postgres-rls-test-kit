English | [Español](README.es.md)

# postgres-rls-test-kit

A pure-SQL kit to **test PostgreSQL row level security (RLS) honestly**: a small multi-tenant example schema (tenants, users, projects, tasks; all data invented) and a test file that exercises it through real unprivileged roles. No extensions needed (no pgTAP).

![A terminal: bash tests/run.sh prints ALL RLS TESTS PASSED, then breaks each policy on purpose and lists how many broken variants were rejected, and ends with ALL CHECKS PASSED.](docs/demo.svg)

- `sql/schema.sql`: tenant isolation + per-owner isolation + tenant admin, `FORCE ROW LEVEL SECURITY`, a composite foreign key so a task cannot point at another tenant's project, and an `app_anon` role with no privileges. Identity comes from the JWT claims setting `request.jwt.claims` (the PostgREST/Supabase convention).
- `sql/tests.sql`: 86 checks in one transaction that ends in `ROLLBACK`. Helpers switch to a real role with `SET LOCAL ROLE` (superusers bypass RLS, so testing as a superuser proves nothing): `as_count` (rows visible), `as_changes` (rows affected by a write), `as_error` (a statement must fail with a given SQLSTATE), `as_no_access`, `as_everyone` (one statement as every identity). Reading, inserting, updating and deleting are checked on each of the four tables as a member, a tenant admin, a member with a claim for another tenant, a request with no claims and the anonymous role with and without claims, and updates also one column at a time; what counts is which rows are reached, not only how many. It also lints that every public table has RLS enabled **and forced** and at least one policy, and that no table, view, materialized view or column in `public` is granted to `PUBLIC`, and that no API role can `TRUNCATE` a table.
- `tests/run.sh`: runs the tests on the example (must pass) and on **thirteen deliberately broken variants** (a policy opened to everyone, a missing owner check, a weak `WITH CHECK` on tasks and on projects, RLS not forced, anonymous read access on tasks and on projects, writes allowed on a read-only table, a table without RLS, a partitioned table without RLS, a column, a materialized view and one of its columns readable by `PUBLIC`) that the tests must reject. It then adds one policy at a time that opens a single operation on a single table to somebody who should not have it, **111 variants** over the 16 pairs of operation and table, and the tests must reject those too. **79 more** open a single column, open a table to requests without claims, grant `TRUNCATE` or make an API role the owner of a table, and **35 more** swap a row for one of somebody else or take away access that should be there. If a mutant survives, the tests have a hole.

When you add your own tables, test `UPDATE` and `DELETE` without a `WHERE`, as `as_everyone` does (it undoes each statement). With a `WHERE`, PostgreSQL applies the `SELECT` policy too, and a policy that opens only `DELETE` to every row looks safe.

## Install and run

```sh
git clone https://github.com/mateopinto56-go/postgres-rls-test-kit.git && cd postgres-rls-test-kit && bash tests/run.sh
```

CI runs the tests against PostgreSQL 16, and once against the version that comes with GitHub's Ubuntu image (`.github/workflows/ci.yml`).

Needs PostgreSQL (`psql`, `initdb` and `pg_ctl`, on the PATH or where Debian, Ubuntu and Homebrew install them), plus `python3` (`tests/run.sh` uses it to build the broken variants): with no `PGHOST` set it starts a throwaway local cluster in a temporary folder and removes it. To use an existing server instead, set the standard `PG*` variables (see `examples/pg-connection.example.conf`; CI uses a service container). On that server the script drops the databases it creates, but the roles `app_user` and `app_anon` stay: `sql/schema.sql` creates them if they do not exist, and roles belong to the whole server. Before you drop them, make sure nothing of yours uses them.

Run only the tests against your own schema: load it into a database (use a copy, not a live one: the tests change and delete rows, and although everything is undone, they lock the tables and fire their triggers), adapt the arrange section of `sql/tests.sql` and the rows each identity may reach (`t.allowed`), then `psql -X -v ON_ERROR_STOP=1 -d DB -f sql/tests.sql`. Connect as a superuser, or as a role with `BYPASSRLS` that can write to those tables, create a schema in the database and `SET ROLE` to both API roles; with less, the run stops with an error.

## The problem it is for

[CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) describes sites generated with Lovable whose tables could be read or written without logging in, because their row level security was not enough. The supplier disputes it: it says each customer is responsible for protecting the data of their application. Whoever is responsible, the mistake is one that a test can find. `tests/run.sh` breaks the example in that way on purpose (a table without RLS, a policy that lets anonymous requests read) and checks that the tests fail each time.

## Using it with Supabase

Replace the body of `app.uid()` with `auth.uid()` (and keep the tenant and role claims from `auth.jwt()`), use the `authenticated` role instead of `app_user`, and `SET LOCAL ROLE authenticated` in the helpers. Most assertions in `sql/tests.sql` also name the role as an argument: change `'app_user'` to `'authenticated'` and `'app_anon'` to `'anon'` there. Supabase projects can grant every privilege on new `public` tables to `anon` and `authenticated` ([default privileges](https://supabase.com/docs/guides/api/securing-your-api#default-privileges)), and then the check that `users` cannot be modified fails. In `sql/schema.sql`, after the `create table` statements and before the `grant` ones, add `revoke all on table tenants, users, projects, tasks from anon, authenticated;`. We have not run these steps on a Supabase project.

## Limits

It tests the policies and grants you write; it cannot find a policy you forgot to think about. The RLS lint covers ordinary and partitioned tables in `public`; views and foreign tables are not linted. Claims are trusted as given (a real API verifies the token first). Views, `SECURITY DEFINER` functions and storage buckets need their own tests; add them with the same helpers. Functions that `PUBLIC` may execute are not reported: PostgreSQL grants that on every new function, so a normal schema would always fail. The dangerous ones are `SECURITY DEFINER`, which skip RLS when their owner does; `select oid::regprocedure from pg_proc where prosecdef and pronamespace = 'public'::regnamespace;` lists the ones in `public`.

The checks work on the example data. They do not notice: a foreign key with `ON DELETE CASCADE`, which deletes rows RLS would protect; an API role that belongs to a role with `BYPASSRLS`; or a policy that depends on a value the example does not have, such as `using (done)` or another `app_role`. They also do not try a request whose claims have a role and no user, as PostgREST sends for an anonymous one. A view or materialized view granted to an API role, instead of to `PUBLIC`, is not reported either.

## License

MIT, see [LICENSE](LICENSE).

---

Want it set up for you? → [We install it for you](https://github.com/mateopinto56-go/agent-ops-toolkit/blob/main/docs/lo-instalamos.md?utm_source=github&utm_medium=readme&utm_campaign=postgres-rls-test-kit)
