# db_health

Zero-capability (`allow = []`, no capabilities/FFI) deterministic database circuit breaker and Prometheus text exposition metrics formatter for Isurus services.

## API

### Types
- `CircuitState`: `Closed` (`0`), `Open` (`1`), `HalfOpen` (`2`)
- `DbCircuitConfig`: `failure_threshold`, `cooldown_ms`, `half_open_max_probes`, `half_open_success_threshold`
- `DbCircuitBreaker`: immutable state struct with `state: i64` (`0`=closed, `1`=open, `2`=half_open; stored as `i64` because the Isurus C backend currently emits struct typedefs before enum typedefs) and overflow-safe counters
- `DbAllowDecision`: `{ breaker: DbCircuitBreaker, allowed: bool }`

### Circuit Breaker
- `db_circuit_config_new(failure_threshold, cooldown_ms, half_open_max_probes, half_open_success_threshold) -> DbCircuitConfig`
  (clamps thresholds and probe budget to `>= 1`, `cooldown_ms` to `>= 0`).
- `db_circuit_new(config: DbCircuitConfig) -> DbCircuitBreaker`
- `db_circuit_allow(cb: DbCircuitBreaker, now_ms: i64) -> DbAllowDecision`
  (overflow-safe cooldown check; fails closed if clock moves backwards; transitions `Open` -> `HalfOpen` when cooldown elapses; enforces `half_open_max_probes`).
- `db_circuit_record_success(cb: DbCircuitBreaker) -> DbCircuitBreaker`
  (resets consecutive failures in `Closed`; closes from `HalfOpen` after `half_open_success_threshold` consecutive successes; ignores stale successes in `Open`).
- `db_circuit_record_failure(cb: DbCircuitBreaker, now_ms: i64) -> DbCircuitBreaker`
  (trips `Closed` -> `Open` at `failure_threshold`; immediately re-trips `HalfOpen` -> `Open`; preserves `opened_at_ms` while already `Open`).
- `circuit_state_code(state: CircuitState) -> i64`
- `circuit_state_from_code(code: i64) -> CircuitState`
- `circuit_state_name(state: CircuitState) -> str`
- `circuit_state_code_name(code: i64) -> str`

### Overflow-Safe Counters
- `saturating_inc(value: i64) -> i64`
- `saturating_add(a: i64, b: i64) -> i64`

### Prometheus Metrics
- `format_db_health_metrics(cb: DbCircuitBreaker, pool_active: i64, pool_idle: i64, db_name: str) -> str`
  Emits `db_circuit_state`, `db_pool_active`, `db_pool_idle`, and `db_query_errors_total` with label escaping (`\`, `\n`, `"`). Omits `{}` when `db_name` is empty and clamps negative pool gauges to `0`.

## Verification

```sh
isurus check
isurus audit
isurus test
```

## Capabilities

None (`allow = []`). Pure circuit-breaker, health-probe, and Prometheus formatter.
