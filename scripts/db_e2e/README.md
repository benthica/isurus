# Local DB E2E Harness (Phase A Item 3)

Local Docker Compose stack and bash runner for live database end-to-end tests matching `.github/workflows/ci.yml` (`db-integration` job).

## Files

- `docker-compose.db.yml` — `postgres:16-alpine` (CI creds/DB/healthcheck) and `redis:7-alpine` (local parity), both bound strictly to `127.0.0.1`.
- `run_db_e2e.sh` — `set -euo pipefail` runner that checks `isurus`, `libsqlite3`, `libpq`, `sqlite3`, `psql`, and optional `redis-cli`, prints clear `INFO`/`RUN`/`PASS`/`SKIP`/`FAIL` statuses, and compiles & executes `test_sqlite_e2e.isr` and `test_postgres_e2e.isr`.

## CI Credentials & Versions

Extracted from `/tmp/isurus_320/.github/workflows/ci.yml` (`db-integration` job):

| Variable / Setting | Value |
| --- | --- |
| Postgres image | `postgres:16-alpine` |
| `POSTGRES_USER` | `isurus` |
| `POSTGRES_PASSWORD` / `PGPASSWORD` | `isurus_ci_password` |
| `POSTGRES_DB` | `isurus_ci` |
| Host / Port | `127.0.0.1:5432` (localhost-only) |
| Healthcheck | `pg_isready -U isurus -d isurus_ci` (`5s` interval, `5s` timeout, `10` retries) |
| `DATABASE_URL` | `postgresql://isurus:isurus_ci_password@127.0.0.1:5432/isurus_ci?sslmode=disable` |
| CI apt packages | `libsqlite3-dev libpq-dev postgresql-client sqlite3` |
| Redis image (local addition) | `redis:7-alpine` on `127.0.0.1:6379`, healthcheck `redis-cli ping` |

> Note: `ci.yml` `db-integration` does not currently include a Redis service; Redis 7 is provided here for local E2E parity.

## Usage

Start the local services:

```bash
docker compose -f /tmp/phase_a_agents/a19/docker-compose.db.yml up -d --wait
```

Run the E2E script (skips cleanly if deps/services are missing):

```bash
bash /tmp/phase_a_agents/a19/run_db_e2e.sh
```

Run in strict mode (exits non-zero if any check is skipped or fails):

```bash
bash /tmp/phase_a_agents/a19/run_db_e2e.sh --strict
```

Stop and clean up containers:

```bash
docker compose -f /tmp/phase_a_agents/a19/docker-compose.db.yml down -v
```

## Environment Overrides

- `ISURUS_REPO` (default: `/tmp/isurus_320`)
- `ISURUS_BIN` (default: `$ISURUS_REPO/target/release/isurus`, or `isurus` on `PATH`)
- `SQLITE_E2E_TEST` (default: `/tmp/phase_a_agents/a07/test_sqlite_e2e.isr`)
- `POSTGRES_E2E_TEST` (default: `/tmp/phase_a_agents/a08/test_postgres_e2e.isr`)
- `PGHOST` / `PGPORT` / `PGUSER` / `PGPASSWORD` / `PGDATABASE` / `DATABASE_URL`
- `REDIS_HOST` / `REDIS_PORT`
