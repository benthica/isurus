# `circuit_breaker`

Pure 0-cap resilience circuit breaker state machine (`Closed`, `Open`, `HalfOpen`) for Isurus.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in `circuit_breaker` are **pure** (`uses []`) and require zero capabilities.

## Features

1. **State machine (`Closed`, `Open`, `HalfOpen`)**:
   - `Closed -> Open` after `failure_threshold` consecutive failures; any success resets `consecutive_failures`.
   - `Open -> HalfOpen` after `cooldown_ms` elapses; requests are rejected fail-closed while open.
   - `HalfOpen` enforces a bounded probe quota (`half_open_max_probes`); `success_threshold` successes transition to `Closed`, while any failure immediately re-opens the circuit.
2. **Late-outcome safety**: In `Open`, late successes are ignored (do not close the circuit) and late failures do not reset `opened_at_ms` (preventing recovery starvation).
3. **Clock-regression safety**: Backward clock jumps are clamped to `last_now_ms` so cooldown timers cannot regress or break.
4. **Overflow-safe counters & fail-closed config**: All counters and elapsed-time math use saturating non-negative `i64` arithmetic; invalid configs (any parameter `<= 0`) fail closed in `breaker_allow`.

## API Reference

| Function | Description |
| --- | --- |
| `breaker_config_new(failure_threshold, success_threshold, cooldown_ms, half_open_max_probes)` | Constructs a bounded `BreakerConfig` (negatives clamped to `0`, failing closed). |
| `default_breaker_config()` | Default config: `failure_threshold=5`, `success_threshold=2`, `cooldown_ms=30000`, `half_open_max_probes=2`. |
| `is_valid_config(cfg)` | Returns `true` iff all config thresholds and durations are `> 0`. |
| `breaker_new(now_ms)` / `breaker_reset(now_ms)` | Creates a fresh `Closed` `BreakerSnapshot` anchored at `now_ms`. |
| `breaker_force_open(snap, now_ms)` | Transitions any snapshot immediately to `Open` at monotonic `now_ms`. |
| `breaker_allow(cfg, snap, now_ms)` | Evaluates admission, handles `Open -> HalfOpen` cooldown expiry and `HalfOpen` probe quota. |
| `breaker_record_success(cfg, snap, now_ms)` | Records a success outcome and handles `HalfOpen -> Closed` recovery. |
| `breaker_record_failure(cfg, snap, now_ms)` | Records a failure outcome and handles `Closed -> Open` / `HalfOpen -> Open` tripping. |
| `breaker_remaining_cooldown_ms(cfg, snap, now_ms)` | Returns remaining cooldown in ms (`0` when not `Open` or expired). |
| `breaker_can_transition_half_open(cfg, snap, now_ms)` | Returns `true` when `Open`, config is valid, and cooldown has elapsed. |
| `state_name(s)` / `is_closed(snap)` / `is_open(snap)` / `is_half_open(snap)` | State inspection helpers. |

## Verification

```sh
cd /tmp/phase_h_agents/h05/circuit_breaker
/tmp/isurus_320/target/release/isurus check --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus audit --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus test
```
