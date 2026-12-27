# health_probe

Zero-capability (`allow = []`, no capabilities/FFI) Kubernetes-style `/healthz` (liveness) and `/readyz` (readiness) probe aggregator for Isurus services.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Policy Semantics

| Condition | `/healthz` (Liveness) | `/readyz` (Readiness) |
| --- | --- | --- |
| `alive = false` | `unhealthy` (`503`) | `unhealthy` (`503`) |
| `alive = true, shutting_down = true` | `healthy` (`200`) | `unhealthy` (`503`) |
| Critical dependency `Unhealthy` | `degraded` (`200`) | `unhealthy` (`503`) |
| Critical dependency `Degraded` | `degraded` (`200`) | `degraded` (`200`), or `unhealthy` (`503`) if `fail_on_degraded_critical = true` |
| Optional dependency `Degraded` / `Unhealthy` | `degraded` (`200`) | `degraded` (`200`) |
| Unknown status code | Fail-closed to `Unhealthy` | Fail-closed to `Unhealthy` (`503` if critical) |

## API

### Types
- `HealthStatus`: `Healthy` (`0`), `Degraded` (`1`), `Unhealthy` (`2`)
- `ProbeKind`: `Liveness` (`0`, `/healthz`), `Readiness` (`1`, `/readyz`)
- `ComponentCheck`: `{ name, status: i64, critical, reason, latency_ms }`
- `ProbePolicy`: `{ alive, shutting_down, fail_on_degraded_critical }`
- `ProbeReport`: aggregated probe state, HTTP status (`200`/`503`), counters, primary reason, and JSON-escaped component array

### Functions
- Status/probe helpers: `health_status_code`, `health_status_from_code`, `health_status_name`, `health_status_code_name`, `probe_kind_code`, `probe_kind_name`, `probe_kind_code_name`, `probe_kind_path`, `probe_kind_code_path`, `probe_http_status`, `probe_http_reason`, `is_probe_ok`
- Component constructors: `component_check_new`, `component_healthy`, `component_degraded`, `component_unhealthy` (clamps negative `latency_ms` to `0`)
- Policy builders: `probe_policy_default`, `probe_policy_new`, `with_shutting_down`, `with_alive`, `with_fail_on_degraded_critical`
- Aggregation: `probe_report_new`, `evaluate_liveness`, `evaluate_readiness`, `probe_add_check`
- JSON formatting: `escape_json`, `format_component_json`, `probe_to_json` (escapes component names and reasons via `json_escape`)

## Verification

```sh
isurus check
isurus audit
isurus test
```
