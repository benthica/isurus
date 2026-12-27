# Production Service Template & 24h Soak Harness

A production-ready REST/HTTP JSON service template in Isurus combining:

- **Concurrent HTTP Server** (`import http_server`): multi-worker keep-alive server with bounded connections, request body caps, and graceful shutdown (`SIGINT`/`SIGTERM`).
- **PostgreSQL Pool & Transactions** (`pg_pool`, `pg_exec`, `pg_begin`, `pg_commit`, `pg_acquire`, `pg_release`): parameterized SQL (`$1..$4`) with `SELECT ... FOR UPDATE` transactions on `PATCH /tasks/:id`. Automatically falls back to a thread-safe in-memory channel store when `PGHOST` is unset so the soak harness runs anywhere without external dependencies.
- **Kernel-Enforced Sandbox (`--os-sandbox-strict`)**: `main()` declares only `uses [Net, Net.Listen, IO, Env]` — no `Proc`, no `FS`. Compiling with `--os-sandbox-strict` installs a kernel `seccomp-bpf` filter on Linux (and Seatbelt / Job Object enforcement on macOS / Windows) allowing network I/O while blocking `execve`/`execveat` (`EPERM`).
- **Derived Traits (`#[derive(Json, Row, Default, Ord, Eq, Hash)]`)**:
  - `Json` — wire JSON serialization/deserialization (`WorkItem_to_json` / `WorkItem_from_json`)
  - `Row` — PostgreSQL row hydration (`WorkItem_from_row`)
  - `Default` — zero-default struct constructors (`WorkItem_default`, `MemoryStore_default`)
  - `Ord` — deterministic priority ordering (`WorkItem_cmp` + `tasks.sort_by(task_lt)`)
  - `Eq` — no-op write elision inside PostgreSQL `PATCH` transactions (`WorkItem_eq`)
  - `Hash` — deterministic `X-Content-Hash` response header (`WorkItem_hash`)
- **Compile-Time Declarative Macros**: fixed-parameter macros (`api_error_helper!`, `define_list_envelope!`) and variadic repetition macros (`route_table!($($entry),*)`).
- **Design-by-Contract & Unit Tests**: `pre`/`post` contracts verified by `isurus fuzz` and unit tests run via `isurus test`.

## Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /healthz` | Liveness probe (`{"status":"ok","mode":"postgres"\|"memory"}`) |
| `GET /readyz` | Readiness probe (`SELECT 1` against PostgreSQL in `postgres` mode; returns `503` if DB is unreachable) |
| `GET /tasks` | List tasks sorted deterministically by derived `Ord` (`priority ASC, id ASC`), with `X-Content-Hash` header |
| `POST /tasks` | Create a task (`{"priority":1..5,"title":"...","notes":null\|"..."}`) |
| `GET /tasks/:id` | Fetch a single task by positive integer ID |
| `PATCH /tasks/:id` | Update `priority`, `status` (`open` \| `in_progress` \| `done`), or `notes` (`SELECT ... FOR UPDATE` transaction in PostgreSQL mode) |
| `DELETE /tasks/:id` | Delete a task by ID |

## Quick Start

### 1. Check, Test, Fuzz & Build (`--os-sandbox-strict`)

```bash
isurus check examples/production_service/server.isr
isurus test examples/production_service/server.isr
isurus fuzz examples/production_service/server.isr
isurus build --release --os-sandbox-strict examples/production_service/server.isr -o prod_service
```

### 2. Run in In-Memory Mode (Zero External Dependencies)

```bash
PORT=8080 WORKERS=4 ./prod_service
```

### 3. Run Against PostgreSQL 16

```bash
docker compose -f examples/production_service/docker-compose.yml up -d
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=isurus PGDATABASE=prod_service PGPASSWORD=isurus_dev_password \
  PORT=8080 WORKERS=4 DB_POOL_SIZE=16 ./prod_service
```

## 24h Soak Test Harness

`soak.py` (zero external Python dependencies) drives continuous concurrent mixed CRUD traffic (`healthz`, `readyz`, `POST`, `GET`, `PATCH`, `LIST` with `Ord` sort verification, and `DELETE` to keep storage bounded) while sampling process **RSS (`VmRSS`)**, **open file descriptors (`/proc/<pid>/fd`)**, **Linux `Seccomp` mode**, **throughput**, **error rate**, and **p50/p95/p99/max latency** using O(1)-memory reservoir sampling.

### Quick Verification Soak (20s)

```bash
examples/production_service/run_soak.sh --duration 20 --warmup 4 --sample-interval 2 --concurrency 8
```

### Full 24-Hour Soak (86,400s) with CSV & JSON Reports

```bash
# In-memory mode:
examples/production_service/run_soak.sh \
  --duration 86400 --warmup 60 --sample-interval 60 --concurrency 16 \
  --max-error-rate 0.0001 --max-p99-ms 25 --max-rss-growth-kib 32768 --max-fd-growth 16 \
  --report-csv soak_24h.csv --report-json soak_24h.json

# Against PostgreSQL 16:
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=isurus PGDATABASE=prod_service PGPASSWORD=isurus_dev_password \
  examples/production_service/run_soak.sh \
  --duration 86400 --warmup 60 --sample-interval 60 --concurrency 16 \
  --report-csv soak_pg_24h.csv --report-json soak_pg_24h.json
```

### Kubernetes staging soak (24h)

Deploy the compiled `server.isr` in its application image by digest. Set `BIND_HOST=0.0.0.0` and configure PostgreSQL with `schema.sql` in a dedicated staging database. The workload creates, updates, and deletes tasks. Keep the staging Service on a fixed set of replicas for the run and configure its readiness probe to use `/readyz`.

Run from a host with network access to the Service over HTTP, the staging Prometheus API, and `kubectl` access to list pods in the namespace. Prometheus must scrape cAdvisor `container_memory_rss` with `namespace`, `pod`, and `container` labels for this cluster. Use the Service's pod selector and the digest and full source commit from the application image build.

```bash
python3 examples/production_service/staging_soak.py \
  --context staging --namespace isurus-staging --selector app=prod-service \
  --container prod-service --replicas 3 \
  --image "$STAGING_IMAGE_REF" --commit "$STAGING_BUILD_COMMIT" \
  --host prod-service.isurus-staging.svc.cluster.local --port 8080 \
  --prometheus http://prometheus.monitoring.svc.cluster.local:9090 \
  --report-dir soak-staging-24h
```

The default run uses 16 clients for 86,400 seconds with a 60-second warmup and 60-second samples. It requires PostgreSQL readiness before sending traffic and checks for the expected ready replicas, stable pod UIDs, stable application container restart counts and image IDs, and fresh application-container RSS for every selected pod. The default thresholds are an error rate of 0.01%, p99 latency of 25 ms, and up to 32 MiB of per-pod application RSS growth from the first post-warmup sample. Interruptions, missing telemetry, and pod changes fail the run. Use `--duration 20 --warmup 4 --sample-interval 2 --concurrency 8` for a staging preflight.

The new report directory contains `staging.json` (target, expected image and source commit, replica count, and thresholds), `soak.json` (verdict, failure reasons, latency, and throughput), `soak.csv` (request time series), and `pods.csv` (sampled pod UIDs, runtime image IDs, restart counts, and RSS in KiB). Review `soak.json` together with `pods.csv` when recording the 24-hour result.

### Measured Smoke Soak Baseline

Measured on Linux x86_64 (kernel 6.12, `--release --os-sandbox-strict`, 4 server workers, 8 concurrent keep-alive clients, 20s mixed CRUD):

| Metric | Measured Result |
| --- | --- |
| Binary size | `180 KiB` (standalone native C99 binary) |
| Kernel sandbox | `Seccomp: 2` (`SECCOMP_MODE_FILTER`, `ISURUS_SANDBOX_ALLOW_NET`, strict) |
| Total requests / throughput | `116,216` requests (`5,806.6 req/s`) |
| Errors | `0` (`0.0000%`) |
| Latency (`p50` / `p95` / `p99` / `max`) | `0.967 ms` / `3.747 ms` / `6.256 ms` / `23.732 ms` |
| Resident memory (RSS) | `840 KiB` (warmup) -> `984 KiB` (end, plateaued at `976–984 KiB`) |
| Open file descriptors | `14` -> `14` (`delta = 0`, zero FD leak) |
| Derived `Ord` sort checks | `5,278 / 5,278` passed (`0` failures) |
