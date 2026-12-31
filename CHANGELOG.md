# Changelog

What changed in each release, newest first. Versions follow [Semantic Versioning](https://semver.org).

## [v0.5.0](https://github.com/mateopinto56-go/postgres-rls-test-kit/releases/tag/v0.5.0) - 2026-12-31

`sql/policies.sql` finds policies that look right and are open anyway. **v0.4.0 and the versions before it did not list them:** if you ran one of those, run this one too. If a program of yours reads the list, `finding` has a new value, `open anyway`.

- `open anyway`: the condition looks at the row, but one side of an `or` does not. `tenant_id = current_tenant() or current_tenant() is null` gives every tenant's rows to a request that comes without a tenant. So do `or auth.uid() is not null`, to anybody who has signed up, and `or true`. A `coalesce(..., true)` around who asks does the same, also inside a function that the policy calls there.
- To close one, take that side out: without a tenant, `tenant_id = current_tenant()` returns no rows. If a job of yours needs every row, give it a role of its own, with its own policy.
- A policy that also looks at the role moves from `reads the role` to `open anyway`: if you saved the list to compare with it, save it again.
- A condition that mentions `service_role` is read too when a side of its `or` is open: `auth.role() = 'service_role' or auth.uid() is not null` was not on the list.
- We ran both versions on 328 public projects, loaded into an empty database of ours with made-up rows. A visitor, or somebody who had just signed up, managed to do 9,746 things that way: v0.4.0 named 7,219 of them, 74%, and v0.5.0 names 9,523, 98%. `open anyway` came up 869 times, and all 869 were open.

## [v0.4.0](https://github.com/mateopinto56-go/postgres-rls-test-kit/releases/tag/v0.4.0) - 2026-12-31

`sql/policies.sql` finds three more kinds of hole, and the README has a workflow that stops a pull request that opens a new one. If a program of yours reads the list: the column `table` is called `name` now, and `finding` has three new values, `skips RLS`, `user metadata` and `same for all`.

- `skips RLS`: the views, materialized views and `SECURITY DEFINER` functions that somebody else can use and that skip RLS, because they read with the rights of their owner. It says which of the functions do not look at who asks, not even through another function, and lists them first.
- `user metadata`: the policies that trust `user_metadata`, also when a function that the policy calls reads it. In Supabase Auth, users change that data themselves.
- `same for all`: the policies to write that look at the row but not at who asks, such as `for delete using (bucket_id = 'avatars')`.
- The README has a workflow to copy that compares the list with the one you accepted, so a pull request that opens a table fails.
- New: `scripts/supabase.sh` prints the example and its checks ready for a Supabase database. CI runs it on a local Supabase project. Before, the README listed the changes to make by hand and said that we had not run them.
- `sql/policies.sql` could take many seconds on a policy with dozens of subqueries. Now it takes less than one.
- Its header says to run it alone: it ends with a commit, which would also commit a transaction of yours that was open.
- When `tests/run.sh` ends, it stops its own server before doing anything else. Before, a run cut short by a time limit could leave that server running.

## [v0.3.0](https://github.com/mateopinto56-go/postgres-rls-test-kit/releases/tag/v0.3.0) - 2026-12-28

New: `sql/policies.sql`, a query to run on your own database before you write any test. It lists the tables without RLS that somebody else can reach, and the policies whose condition looks at no column of the row, such as `using (auth.role() = 'authenticated')`, which lets every user read the rows of every other. It only reads the catalog: it changes nothing and reads none of your rows.

Nothing to change if you already use the tests.

## [v0.2.1](https://github.com/mateopinto56-go/postgres-rls-test-kit/releases/tag/v0.2.1) - 2026-12-28

Fixes a hole in `sql/tests.sql` that is present in every version before this one: the tests could pass on a schema that leaks. If you use them on your own schema, update and run them again.

**What was wrong.** PostgREST and Supabase put the database role in the claims of every request. The tests did not, so they printed `ALL RLS TESTS PASSED` with policies that look at that role:

- One that lets in anybody who has logged in, such as `using (auth.role() = 'authenticated')`. Every user could read the rows of every tenant.
- One that lets in requests that have a role and no user, which is how an anonymous one arrives.

**What to change in your copy.**

- Copy `t.set_claims`, which now takes the role as a fourth argument, and the five functions that call it. If your roles have other names, change both mentions of `app_user` inside `t.as_changes`.
- Add identity 7 to `t.who` (its `app_role` is `''`, not null) and a seventh value to each `t.as_everyone` check: `denied` if an anonymous request must reach nothing. If it may read some rows, add them to `t.allowed` too.

Also new: `bash tests/run.sh --demo` adds a wrong policy to the example, shows the row that leaks and the check that notices.

## [v0.2.0](https://github.com/mateopinto56-go/postgres-rls-test-kit/releases/tag/v0.2.0) - 2026-12-24

Fixes a hole in `sql/tests.sql` that is present in v0.1.2: the tests could pass on a schema that leaks. If you use them on your own schema, update and run them again. **You have to adapt the new file again: it has a new part to fill in, `t.allowed`.**

**What was wrong.** The tests printed `ALL RLS TESTS PASSED` in these cases:

- An extra policy opened only `DELETE` or only `UPDATE` to every row, for example `for delete using (true)`. A member could then delete the tasks of every tenant. The checks used a `WHERE`, so PostgreSQL also applied the `SELECT` policy, and that hid the open one.
- `TRUNCATE` was granted to an API role. RLS does not apply to it.
- A single column, such as `SELECT (email)`, was granted to an API role and a policy let it reach other people's rows.
- A policy opened a table only to anonymous requests without claims. Reading `tasks` was the one thing tried that way.
- A policy opened a table when the setting `request.jwt.claims` is empty. The requests without claims were run with a setting full of nulls, so such a policy stayed closed.
- A materialized view was granted to `PUBLIC`. RLS does not apply to those either.

**What changes**

- Every operation now runs on every table without a `WHERE`, as six identities, and is undone. Two of them are the anonymous role, with claims and without. Without claims, the setting is now empty.
- The tests check which rows each identity reaches, not only how many.
- A new check reports `TRUNCATE` for an API role, or a table owned by one.
- The check for grants to `PUBLIC` now covers materialized views, and no longer needs a superuser to see every grant.
- The tests also fail if members cannot change or delete their own projects, or the admin of a tenant those of the tenant. They also fail if that admin cannot update a task, or create a project for a member, or read the projects, the users and the row of the tenant. If your design does not allow that, adapt those checks.
- `tests/run.sh` finds `initdb` where Debian, Ubuntu and Homebrew put it when it is not on the PATH. If it is nowhere, it says what to install and exits with 2.
- `tests/run.sh` also works when PostgreSQL answers in another language, if it connects as a superuser. v0.1.2 looked for a message in English and stopped with 1.

**What you need to do**

- Use the new `sql/tests.sql` and adapt it to your schema again. It has a new part to fill in: `t.allowed`, the rows each identity may reach.
- If you add your own `SELECT` to `t.as_everyone`, start it with the word `SELECT`: with anything else in front, such as `WITH` or a comment, it fails as soon as it returns a row, and says so.
- If a function of yours turns `request.jwt.claims` into JSON, allow for an empty setting, as `app.claim()` does with `nullif(…, '')`. Without that, the tests stop with `invalid input syntax for type json`.
- Run it on a copy of your database, not on a live one: the statements change and delete rows before they are undone, and they lock the tables.

The gaps we know of are under "Limits" in the README.

## [v0.1.2](https://github.com/mateopinto56-go/postgres-rls-test-kit/releases/tag/v0.1.2) - 2026-12-22

### Fix: the test scripts could run on another server instead of their throwaway cluster

**Affected.** v0.1.0, v0.1.1 and `main` before this release. **Please update.**

**When it happened.** Only without `PGHOST` and with `PGSERVICE` or `PGHOSTADDR` set in your environment. `tests/run.sh` starts its own local cluster in that case, but `psql` gives those two variables priority over `PGHOST`, so the run went to the server they name. There it created and dropped its own databases (in v0.1.1, also a role), and created the roles `app_user` and `app_anon` if they did not exist. It never drops those two. In v0.1.1, `tests/leftover.sh` had the same problem.

**What changed.** When they start their own cluster, both scripts now ignore `PGSERVICE` and `PGHOSTADDR`. If you set `PGHOST`, nothing changes.

**If you cannot update yet,** run `unset PGSERVICE PGHOSTADDR` first. If you may have been affected, look on that server for databases and roles whose names start with `rls_kit_`, and for the roles `app_user` and `app_anon`. Before dropping those two, make sure nothing of yours uses them.

## [v0.1.1](https://github.com/mateopinto56-go/postgres-rls-test-kit/releases/tag/v0.1.1) - 2026-12-22

### Fix: `tests/run.sh` could drop a database it did not create

**Affected.** v0.1.0 and `main` before this release. **Please update.**

**When it happened.** Only if the `DB_MAIN` environment variable was already set and the script stopped before choosing its own database name: it then tried to drop the database named in `DB_MAIN`, silently. Without that variable, a failed start deleted nothing. Separately, a database already named `rls_kit_<pid>` or `rls_kit_mut_<pid>` on your server, with the same process ID as the run, was replaced.

**If you ran it with `DB_MAIN` set** and a run stopped early, check that the database it names still exists on your default server.

**What changed.** The script now drops only the databases and roles that the same run created. If a name it needs already exists, the run stops and leaves it alone.

## [v0.1.0](https://github.com/mateopinto56-go/postgres-rls-test-kit/releases/tag/v0.1.0) - 2026-12-11

### What's Changed
- Enable Dependabot for GitHub Actions ([#1](https://github.com/mateopinto56-go/postgres-rls-test-kit/pull/1))
- Add CONTRIBUTING guide ([#3](https://github.com/mateopinto56-go/postgres-rls-test-kit/pull/3))
- chore(deps): bump actions/checkout from 4 to 7 by dependabot[bot] ([#2](https://github.com/mateopinto56-go/postgres-rls-test-kit/pull/2))
- docs: add FUNDING.yml and an install-for-you link ([#9](https://github.com/mateopinto56-go/postgres-rls-test-kit/pull/9))
