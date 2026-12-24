# Changelog

What changed in each release, newest first. Versions follow [Semantic Versioning](https://semver.org).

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
