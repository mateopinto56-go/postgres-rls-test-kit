English | [Español](README.es.md)

# postgres-rls-test-kit

**Can the wrong person read your rows?** SQL tests for PostgreSQL row level security (RLS). No extensions needed (no pgTAP).

![Terminal: a wrong policy is added on purpose. Alice, in tenant A, asks for her tasks and gets Alice 1, Alice 2 and Bob 1; Bob is in tenant B. The tests notice: FAIL member sees only their own tasks (2 of 4): expected 2 row(s), got 3](docs/demo.gif)

See it on your machine (it needs PostgreSQL installed, and uses a throwaway database; with `PGHOST` set, [it uses that server](#run-all-the-tests)):

```sh
git clone https://github.com/mateopinto56-go/postgres-rls-test-kit.git && cd postgres-rls-test-kit && bash tests/run.sh --demo
```

That runs on an example with invented data, not on your database. For yours there are two steps: [look at your policies](#look-at-your-own-policies), which takes one command, and [rewrite the checks](#test-your-own-schema) for your tables.

## Look at your own policies

```sh
psql -X -q -d DB -f sql/policies.sql
```

In Supabase you need nothing else: paste [the file](sql/policies.sql) into the [SQL Editor](https://supabase.com/dashboard/project/_/sql/new) of your project and run it.

It lists the tables without RLS that somebody else can reach; the views and `SECURITY DEFINER` functions that skip the policies because they read as their owner, first the functions that do not even look at who asks; the policies that trust `user_metadata`, which users of Supabase Auth [can change](https://supabase.com/docs/guides/database/postgres/row-level-security#authjwt); the policies to write that do not look at who asks; the ones that open every row to whoever comes without an identity, such as `tenant_id = current_tenant() or current_tenant() is null`; and the policies whose condition looks at no column of the row, so whoever meets it reaches every row. On a database with four mistakes:

```text
    finding     | schema |   name   |  policy   | command | roles  |                  condition
----------------+--------+----------+-----------+---------+--------+---------------------------------------------
 no RLS         | public | coupons  |           | select  | anon   |
 skips RLS      | public | report   |           | select  | anon   | reads public.invoices as postgres
 whole role     | public | invoices | signed in | select  | public | using (auth.role() = 'authenticated'::text)
 all or nothing | public | profiles | edit      | update  | public | with check (auth.uid() IS NOT NULL)
```

Here anybody can read the coupons, and every invoice through the view `report`. Anybody who has signed up can read every invoice in its table too, and a user can hand their profile over to somebody else.

It only reads the catalog: it changes nothing and reads none of your rows. A line is something to read, not always a mistake, and an empty list does not mean that your policies are right. The top of [`sql/policies.sql`](sql/policies.sql) says what each finding means and what is left out.

We tried it on 328 public projects. We loaded into an empty database what we could of the migrations of each one, put made-up rows in its tables, and tried to see, change, delete and add them as a visitor and as somebody who had just signed up. 9,746 of those attempts worked, and the list names the table and the command of 9,523, 98%. Most of the rest are rows that a column of theirs makes public, such as `is_published = true`, and views that read with the rights of whoever asks, on a table that is on the list. It said `open anyway` 869 times, in 7 of the projects. We tried each of those conditions by itself, as a visitor, on a row that belongs to nobody: all 869 let it through.

### Keep a new one out

Save the list once, and let every pull request compare with it. In a project with the [Supabase CLI](https://supabase.com/docs/guides/local-development):

```sh
curl -fsSL -o supabase/policies.sql https://raw.githubusercontent.com/mateopinto56-go/postgres-rls-test-kit/v0.5.0/sql/policies.sql
supabase db start
supabase db reset # empties your local database and applies every migration, as the check does
psql -X -q -At -v ON_ERROR_STOP=1 -f supabase/policies.sql postgresql://postgres:postgres@127.0.0.1:54322/postgres | sed '/^no RLS|realtime|messages_20/d' > supabase/policies.txt
```

Read `policies.txt`: those are the lines you accept from now on. Commit both files, and this one as `.github/workflows/policies.yml`:

```yaml
name: policies
on: pull_request
permissions:
  contents: read
jobs:
  policies:
    runs-on: ubuntu-latest
    defaults: { run: { shell: bash } } # a psql that fails, fails the job
    steps:
      - uses: actions/checkout@v7
      - uses: supabase/setup-cli@v3
        with: { version: 3.8.0 } # yours: supabase --version
      - run: supabase db start
      - run: psql -X -q -At -v ON_ERROR_STOP=1 -f supabase/policies.sql postgresql://postgres:postgres@127.0.0.1:54322/postgres | sed '/^no RLS|realtime|messages_20/d' | diff supabase/policies.txt -
```

The `sed` leaves out the tables that Supabase itself adds every day, one for each day of its Realtime messages. A migration that opens a table then fails the check, and the line that starts with `>` says what it opens. If it is on purpose, run `supabase db reset`, save the list again and commit it: whoever reviews the change sees the new line. When you close something, a line with `<` asks for the same. Without Supabase, load your migrations into a PostgreSQL [service container](https://docs.github.com/actions/tutorials/use-containerized-services/create-postgresql-service-containers) instead of the second and third steps.

## What is inside

- `sql/schema.sql`: the example, with four tables (tenants, users, projects, tasks). Members see their own projects and tasks, plus their tenant and all its users; admins see every row of their tenant; `app_anon` sees nothing. Identity comes from the JWT claims setting `request.jwt.claims` (the PostgREST/Supabase convention).
- `sql/tests.sql`: 84 checks in one transaction that ends in `ROLLBACK`. 81 of them switch to a limited role, because superusers bypass RLS; the other three read the catalog. Read, insert, update and delete are tried on all four tables as each kind of user, checking which rows are reached. It also fails on a `public` table without forced RLS or without a policy, on a table, view or column granted to `PUBLIC`, and on an API role that can `TRUNCATE`.
- `sql/policies.sql`: the query that lists open policies, tables without RLS, and views and functions that skip it.
- `tests/run.sh`: runs the checks on the example, which must pass, and then breaks the example in 255 ways, such as letting the wrong person in. The checks must reject every one.

## Run all the tests

```sh
bash tests/run.sh
```

![A terminal: bash tests/run.sh prints ALL RLS TESTS PASSED, then adds deliberate flaws, counts those rejected, and ends with ALL CHECKS PASSED.](docs/demo.svg)

CI runs the tests against PostgreSQL 16, and once against the version that comes with GitHub's Ubuntu image (`.github/workflows/ci.yml`).

- Needs PostgreSQL (`psql`, `initdb` and `pg_ctl`, on the PATH or where Debian, Ubuntu and Homebrew install them), plus `python3` (`tests/run.sh` uses it to build the broken variants): with no `PGHOST` set it starts a throwaway local cluster in a temporary folder and removes it.
- To use an existing server instead, set the standard `PG*` variables (see `examples/pg-connection.example.conf`; CI uses a service container). On that server the script drops the databases it creates, but the roles `app_user` and `app_anon` stay: `sql/schema.sql` creates them if they do not exist, and roles belong to the whole server. Before you drop them, make sure nothing of yours uses them.
- If you stop the script halfway (Ctrl-C, or closing the terminal), it can leave its temporary folder and PostgreSQL behind or, on your server, databases and roles named `rls_kit_…`.

## Test your own schema

- Load your schema into a database (use a copy, not a live one: the tests change and delete rows, and although everything is undone, they lock the tables and fire their triggers), rewrite in `sql/tests.sql` the data, the rows each identity may reach (`t.allowed`) and the 81 checks that name tables of the example, plus the `delete from tasks;` between them (if your ids are not `uuid`, change that type in `t.allowed`, `uuid[]` and `::uuid` in `t.as_everyone`, and `uid` and `tid` in the five functions before it and in `t.who`), then run `psql -X -v ON_ERROR_STOP=1 -d DB -f sql/tests.sql`.
- Connect as a superuser, or as a role with `BYPASSRLS` that can write to the tables of your schema, create a schema in the database and `SET ROLE` to both API roles; with less, the run stops with an error.

Test `UPDATE` and `DELETE` without a `WHERE`, as `as_everyone` does (it undoes each statement). With a `WHERE`, PostgreSQL applies the `SELECT` policy too, and a policy that opens only `DELETE` to every row looks safe.

## The problem it is for

[CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757) describes sites generated with Lovable whose tables could be read or written without logging in, because their row level security was not enough. The supplier disputes it, saying that each customer must protect the data of their application. A test can catch this if it covers that table and that operation. `tests/run.sh` breaks the example in that way on purpose (a table without RLS, a policy that lets anonymous requests read) and checks that the tests fail each time.

## Using it with Supabase

On a local project (`supabase start`) or any other that is not live:

```sh
bash scripts/supabase.sh | psql -X -q -o /dev/null postgresql://postgres:postgres@127.0.0.1:54322/postgres
```

That runs the example and its 84 checks with Supabase's roles and `auth.uid()`, and ends with `ALL RLS TESTS PASSED`. It is one transaction that is undone, so nothing stays in the project. Use a project without tables of yours: one called `tenants`, `users`, `projects` or `tasks`, or a schema called `app` or `t`, stops it, and the checks look at every table in `public`.

For your own schema, save the file (`bash scripts/supabase.sh > supabase-tests.sql`), put your tables and policies where the example has its own, and follow [Test your own schema](#test-your-own-schema). `t.set_claims` writes the token: if yours keeps the tenant somewhere else, such as in `app_metadata`, change it there.

**New tables come with `TRUNCATE`.** Supabase is [changing](https://supabase.com/changelog/45329) what `anon` and `authenticated` may do with a new table in `public`: before, read and write it; after, neither until you grant it. In both cases they [keep `truncate`](https://supabase.com/docs/guides/api/securing-your-api#default-privileges), and RLS does not apply to it. The Data API does not use it; a database function that runs as one of them can. The last check fails on it, and the example takes it back with `revoke all`.

## Limits

- The checks test the policies and grants you write; they cannot find a policy you forgot to think about, and `sql/policies.sql` finds only the kinds listed at its top.
- The RLS lint covers ordinary and partitioned tables in `public`; views and foreign tables are not linted. Claims are trusted as given (a real API verifies the token first).
- Views, `SECURITY DEFINER` functions and storage buckets need their own tests; add them with the same helpers.
- Functions that `PUBLIC` may execute are not reported: PostgreSQL grants that on every new function, so a normal schema would always fail. The dangerous ones are `SECURITY DEFINER`, which skip RLS when their owner does; `sql/policies.sql` lists them and says which do not look at who asks.

The checks work on the example data. They do not notice: a foreign key with `ON DELETE CASCADE`, which deletes rows RLS would protect; an API role that belongs to a role with `BYPASSRLS`; or a policy that depends on a value the example does not have, such as `using (done)` or another `app_role`. They also do not try a request of `app_user` whose claims name no user. A view or materialized view granted to an API role, instead of to `PUBLIC`, is not reported by the checks either; `sql/policies.sql` lists it if it skips RLS.

## License

MIT, see [LICENSE](LICENSE).

---

Want it set up for you? → [We install it for you](https://github.com/mateopinto56-go/agent-ops-toolkit/blob/main/docs/lo-instalamos.md?utm_source=github&utm_medium=readme&utm_campaign=postgres-rls-test-kit)
