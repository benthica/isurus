# Package Tiers

> **Authoritative Source:** The machine-checked tier index lives in [`packages/TIERS.toml`](../packages/TIERS.toml) (`102 stable, 13 experimental; 18 runtime/product surfaces`), verified by `python3 scripts/check_package_tiers.py` and rendered in [`STABILITY.md`](../STABILITY.md).: Stable vs Experimental

> **Status:** Scope-reduction policy aligned with `isurus 3.5.0` (`main`).
> Anchors: [`STABILITY.md`](../STABILITY.md) (Tier 1/2/3 definitions),
> [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (package CI loops).
>
> **Repository baseline:** 115 manifests under `packages/` + 24 under `examples/` = 139.
> `raft`, `kafka`, and `quic` are **not** in-tree yet; they are pre-registered
> as **Experimental (Tier 3)** so future additions cannot silently inherit Stable status.

## 1. Scope reduction rule

The compiler ships a **small Stable pure core** and keeps every other surface
explicitly tiered. Adding a package does **not** make it Stable.

| Tier | Meaning | Default for new packages |
| :--- | :--- | :--- |
| **Stable** | Zero-capability pure packages and pure tested kits with CI coverage and SemVer 2.0.0 manifests. Breaking changes require a per-package major bump. | No |
| **Evolving** | Capability-bearing packages, FFI shims, and untested demos whose APIs or cross-OS support are still maturing (`0.x`). | Only with explicit approval |
| **Experimental** | Opt-in, no compatibility guarantee, may change or be removed in any release. Includes **Raft, Kafka, QUIC** until real external adoption exists. | **Yes** |

### Raft, Kafka, QUIC (explicitly Experimental)

`raft`, `kafka`, and `quic` are classified **Experimental (Tier 3)** from the
outset. They MUST NOT be listed in Stable docs, marked stable in a registry,
or added to default dependency sets until **all** of the following hold:

1. At least one real downstream consumer outside this repository (documented
   `isurus.toml` + link or issue).
2. `isurus check --manifest`, `isurus audit --manifest`, and `isurus test` green
   on Linux, macOS, and Windows in CI.
3. Capability set reviewed with `isurus cap-diff` and bounded by `[dep_caps]`.
4. `README.md`, `STABILITY.md`, and this inventory updated in the same PR.

## 2. Promotion gates (Stable)

- `isurus check --manifest`, `isurus audit --manifest`, `isurus test` in CI on
  Linux, macOS, and Windows (`ci.yml` `build-and-test` matrix).
- Capability footprint is `allow = []` (pure) or explicitly documented and
  pinned via `[dep_caps]` in dependent manifests.
- SemVer 2.0.0 manifest with checksums verified by `isurus lock`.
- Boundary/negative tests where the package handles untrusted input.

## 3. Stable inventory (95 pure packages)

These packages declare `allow = []`:

`api_key_policy`, `audit_event`, `auth_claims`, `circuit_breaker`
`content_negotiation`, `cookie_policy`, `cors_policy`, `csp_headers`
`csrf_policy`, `daemon_lifecycle`, `db_async`, `db_health`
`db_migrate`, `db_pool`, `db_retry`, `db_tx`
`diff`, `email_header_guard`, `env_config`, `feature_flags`
`graphql_guard`, `health_probe`, `html_safe`, `http_basic_auth`
`http_cache_control`, `http_client`, `http_date`, `http_etag`
`http_forwarded`, `http_guard`, `http_method_override`, `http_problem`
`http_range`, `http_redirect_guard`, `http_security_headers`, `http_server`
`idempotency_store`, `ip_cidr`, `isurus_async_std`, `isurus_async_structured`
`isurus_concurrency`, `isurus_config_12factor`, `isurus_errors`, `isurus_grpc`
`isurus_h2_tls`, `isurus_http_resilient`, `isurus_iter`, `isurus_net_server`
`isurus_oauth2_oidc`, `isurus_observability`, `isurus_orm`, `isurus_otel_otlp`
`isurus_pqc_fips`, `isurus_protobuf`, `isurus_sql_migrate`, `isurus_sql_query`
`isurus_stack_auth`, `isurus_stack_kv`, `isurus_stack_web`, `isurus_std_stack`
`json_codec`, `json_patch_guard`, `jsonrpc`, `jwt_policy`
`log_redaction`, `md`, `mime_sniff`, `multipart`
`oauth_scope`, `obs_log`, `openapi`, `openapi_spec`
`otel_trace`, `pagination`, `password_policy`, `path_traversal_guard`
`rate_limit`, `rate_limit_key`, `redis_cache`, `redis_client`
`redis_resp3`, `retry_budget`, `sbom_manifest`, `secrets_env_guard`
`sql_builder`, `sql_guard`, `sse`, `structured_log`
`tenant_isolation`, `url_query`, `url_ssrf_guard`, `webhook_hmac_policy`
`webhook_sig`, `worker_scheduler`, `yaml`

Stable pure tested kits (7 examples):

`api_gateway_kit`, `api_web_edge_kit`, `appsec_pipeline_kit`, `defense_in_depth_kit`
`http_conditional_kit`, `security_gateway_kit`, `zero_trust_edge_kit`

## 4. Evolving inventory (capability-bearing / untested demos, 34)

| Path | Capabilities | Test file |
| :--- | :--- | :---: |
| `packages/ffi_postgres` | `FFI(\"pq\")` | yes |
| `packages/ffi_sqlite` | `FFI(\"sqlite3\"), FS.Read, FS.Write` | yes |
| `packages/ffi_tls` | `FFI(\"tls\"), Net.Https` | no |
| `packages/ffi_zstd` | `FFI(\"zstd\")` | no |
| `packages/http_router` | `Deception.Tarpit` | yes |
| `packages/isurus_ffi` | `FFI(\"c\"), FFI(\"dl\")` | no |
| `packages/isurus_libsodium` | `FFI(\"sodium\")` | no |
| `packages/isurus_sqlite3` | `FFI(\"sqlite3\"), FS.Read, FS.Write` | no |
| `packages/isurus_zlib` | `FFI(\"z\")` | no |
| `packages/json_snapshot` | `FS.Read, FS.Write` | yes |
| `packages/kv_wal` | `FS.Read, FS.Write` | no |
| `packages/micro_mind` | `AI.Infer, FS.Read, FS.Write` | yes |
| `packages/ops_telemetry` | `IO` | no |
| `packages/otel_exporter` | `Net.Http` | yes |
| `packages/session_manage` | `Crypto.Rng` | yes |
| `packages/stream_guard` | `IO` | no |
| `packages/web_health` | `IO, Net.Listen` | no |
| `examples/agent_tools` | `CLI, FS.Read, IO` | yes |
| `examples/api_service_kit` | `Deception.Tarpit, IO, Net.Listen` | yes |
| `examples/backend_stack_kit` | `Deception.Tarpit, IO, Net.Listen` | no |
| `examples/isurus_c10k_prod_server` | `IO` | no |
| `examples/isurus_c_interop_kit` | `Env, IO` | no |
| `examples/isurus_concurrent_api` | `Clock, IO` | no |
| `examples/isurus_fullstack_app` | `Clock, Env, IO, Net.Listen` | no |
| `examples/isurus_live_api_server` | `IO, Net` | no |
| `examples/isurus_live_drivers_demo` | `none` | no |
| `examples/isurus_modular_app` | `IO` | no |
| `examples/isurus_project` | `IO` | no |
| `examples/isurus_saas_api` | `Env, IO` | no |
| `examples/isurus_wave15_showcase` | `IO` | no |
| `examples/isurus_wave16_ffi_showcase` | `FFI(\"sodium\"), FFI(\"sqlite3\"), FFI(\"z\"), IO` | no |
| `examples/mcp_firewall` | `Crypto.HardwareKey, IO, Proc` | no |
| `examples/pq_vault` | `none` | no |
| `examples/prod_mcp_gateway` | `Clock, Env, FS.Read, FS.Write, IO, Net.Listen` | no |

## 5. Experimental registry (pre-registered, no compatibility guarantee)

| Name | Status | Promotion blocker |
| :--- | :--- | :--- |
| `raft` | Experimental (Tier 3) | Not implemented; no external consumer |
| `kafka` | Experimental (Tier 3) | Not implemented; no external consumer |
| `quic` | Experimental (Tier 3) | Not implemented; no external consumer |
| `--target wgsl` backend | Experimental (Tier 3) | See `STABILITY.md` §1 |
| Cranelift / YDIR v1 backend | Experimental (Tier 3) | See [`docs/backend-promotion.md`](backend-promotion.md) |

## 6. CI guard

`ci.yml` runs `check`/`audit`/`test` for the Stable inventory and explicitly
gated Evolving packages. Experimental names (`raft`, `kafka`, `quic`) are never
added to the Stable loop by default; a PR adding one of them must also add it
to this document's Experimental registry and keep it out of Stable claims in
`README.md` and `STABILITY.md`.
