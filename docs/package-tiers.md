# Package Tiers: Stable vs Experimental

> **Status:** Scope-reduction policy for the `v3.3.1` release line.
> Anchors: [`STABILITY.md`](../STABILITY.md) (Tier 1/2/3 definitions),
> [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (package CI loop).
>
> **Repository baseline:** 82 manifests under `packages/` + 13 manifests under
> `examples/` = 95 in-tree packages/examples. No `raft`, `kafka`, or `quic`
> package exists in-tree yet; they are pre-registered as **Experimental** so
> future additions cannot silently inherit Stable status.

## 1. Scope reduction rule

The compiler ships a **small Stable core** and keeps everything else explicitly
tiered. Adding a package does **not** make it Stable. A package is Stable only
when it appears in the Stable inventory below and passes all promotion gates.

| Tier | Meaning | Default for new packages |
| :--- | :--- | :--- |
| **Stable** | Zero-capability pure packages and documented pure kits with full CI coverage and SemVer 2.0.0 manifests. Breaking changes require a per-package major bump. | No |
| **Evolving** | Capability-bearing packages and FFI shims whose API or cross-OS support is still maturing (`0.x`). | Only with explicit approval |
| **Experimental** | Opt-in, no compatibility guarantee, may change or be removed in any release. Includes **Raft, Kafka, QUIC** until real external adoption exists. | **Yes** |

### Raft, Kafka, QUIC (explicitly Experimental)

`raft`, `kafka`, and `quic` are classified **Experimental (Tier 3)** from the
outset. They MUST NOT be listed in Stable docs, package registries marked
stable, or default dependency sets until **all** of the following hold:

1. At least one real downstream consumer outside this repository (documented
   `isurus.toml` + link or issue).
2. `isurus check --manifest`, `isurus audit --manifest`, and `isurus test` green
   on Linux, macOS, and Windows in CI.
3. Capability set reviewed with `isurus cap-diff` and bounded by `[dep_caps]`.
4. README + `STABILITY.md` entry updated in the same PR that promotes the tier.

## 2. Promotion gates (Stable)

A package promotes from Experimental/Evolving to **Stable** when all gates pass:

- `isurus check --manifest`, `isurus audit --manifest`, `isurus test` in CI on
  Linux, macOS, and Windows (`ci.yml` `build-and-test` matrix).
- Capability footprint is either `allow = []` (pure) or explicitly documented
  and pinned via `[dep_caps]` in dependent manifests.
- SemVer 2.0.0 manifest with checksums verified by `isurus lock`.
- Negative diagnostic / boundary tests where the package handles untrusted input.

## 3. Stable inventory (0-cap pure packages)

These 69 packages declare `allow = []` and are covered by the CI package loop:

`api_key_policy`, `audit_event`, `auth_claims`, `circuit_breaker`,
`content_negotiation`, `cookie_policy`, `cors_policy`, `csp_headers`,
`csrf_policy`, `db_async`, `db_health`, `db_migrate`, `db_pool`, `db_retry`,
`db_tx`, `diff`, `email_header_guard`, `env_config`, `feature_flags`,
`graphql_guard`, `health_probe`, `html_safe`, `http_basic_auth`,
`http_cache_control`, `http_client`, `http_date`, `http_etag`,
`http_forwarded`, `http_guard`, `http_method_override`, `http_problem`,
`http_range`, `http_redirect_guard`, `http_security_headers`,
`idempotency_store`, `ip_cidr`, `json_codec`, `json_patch_guard`, `jsonrpc`,
`jwt_policy`, `log_redaction`, `md`, `mime_sniff`, `multipart`, `oauth_scope`,
`obs_log`, `openapi`, `otel_trace`, `pagination`, `password_policy`,
`path_traversal_guard`, `rate_limit`, `rate_limit_key`, `redis_cache`,
`redis_client`, `redis_resp3`, `retry_budget`, `sbom_manifest`,
`secrets_env_guard`, `sql_builder`, `sql_guard`, `sse`, `structured_log`,
`tenant_isolation`, `url_query`, `url_ssrf_guard`, `webhook_hmac_policy`,
`webhook_sig`, `yaml`.

Stable pure example kits: `api_gateway_kit`, `api_web_edge_kit`,
`appsec_pipeline_kit`, `defense_in_depth_kit`, `http_conditional_kit`,
`pq_vault`, `security_gateway_kit`, `zero_trust_edge_kit`.

## 4. Evolving inventory (capability-bearing / FFI)

| Package / Example | Capabilities | Reason |
| :--- | :--- | :--- |
| `packages/ffi_postgres` | `FFI("pq")` | Native libpq shim; OS-dependent parity |
| `packages/ffi_sqlite` | `FFI("sqlite3")`, `FS.Read`, `FS.Write` | Native sqlite3 shim; OS-dependent parity |
| `packages/ffi_tls` | `FFI("tls")`, `Net.Https` | Native TLS shim; not in CI package loop |
| `packages/ffi_zstd` | `FFI("zstd")` | Native zstd shim; not in CI package loop |
| `packages/http_router` | `Deception.Tarpit` | Tarpit capability; capability-gated |
| `packages/json_snapshot` | `FS.Read`, `FS.Write` | Filesystem side effects |
| `packages/kv_wal` | `FS.Read`, `FS.Write` | Write-ahead log; not in CI package loop |
| `packages/micro_mind` | `AI.Infer`, `FS.Read`, `FS.Write` | ML/AI inference; recently wired into CI |
| `packages/ops_telemetry` | `IO` | No test file; not in CI package loop |
| `packages/session_manage` | `Crypto.Rng` | CSPRNG session tokens |
| `packages/stream_guard` | `IO` | No test file; not in CI package loop |
| `packages/web_health` | `IO`, `Net.Listen` | No test file; not in CI package loop |
| `packages/daemon_lifecycle` | `none` | No test file or CI coverage yet |
| `examples/agent_tools` | `CLI`, `FS.Read`, `IO` | Poisoned-document demo |
| `examples/api_service_kit` | `Deception.Tarpit`, `IO`, `Net.Listen` | Service demo |
| `examples/backend_stack_kit` | `Deception.Tarpit`, `IO`, `Net.Listen` | Service demo |
| `examples/isurus_project` | `IO` | Project template |
| `examples/mcp_firewall` | `Crypto.HardwareKey`, `IO`, `Proc` | Hardware-key firewall demo |
| `examples/mcp_gateway` | `FS.Read`, `IO` | Deployable stdio MCP gateway; `deny` policy + `untrusted[T]` + audit |

## 5. Experimental registry (pre-registered, no compatibility guarantee)

| Name | Status | Promotion blocker |
| :--- | :--- | :--- |
| `raft` | Experimental (Tier 3) | Not implemented; no external consumer |
| `kafka` | Experimental (Tier 3) | Not implemented; no external consumer |
| `quic` | Experimental (Tier 3) | Not implemented; no external consumer |
| `--target wgsl` backend | Experimental (Tier 3) | See `STABILITY.md` §1 |
| Cranelift / YDIR v1 backend | Experimental (Tier 3) | See `STABILITY.md` §1 |

## 6. CI guard

`ci.yml` runs `check`/`audit`/`test` for the Stable inventory and explicitly
gated Evolving packages. Experimental names (`raft`, `kafka`, `quic`) are never
added to the Stable loop by default; a PR adding one of them must also add it to
this document's Experimental registry and keep it out of Stable claims in
`README.md` and `STABILITY.md`.
