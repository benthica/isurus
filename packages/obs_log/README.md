# obs_log

Zero-capability (`allow = []`) structured JSON logging and Prometheus text exposition helpers for Isurus backend services.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## API

### Structured JSON Logging
- `log_entry(ts_ms: i64, level: str, service: str, msg: str) -> str`
- `log_info(ts_ms: i64, service: str, msg: str) -> str`
- `log_warn(ts_ms: i64, service: str, msg: str) -> str`
- `log_error(ts_ms: i64, service: str, msg: str) -> str`
- `log_http_request(ts_ms: i64, service: str, method: str, path: str, status: i64, latency_ms: i64) -> str`
  (derives `level` from `status`: `>= 500` -> `"ERROR"`, `>= 400` -> `"WARN"`, else `"INFO"`).

All string fields are escaped via the Isurus `json_escape` builtin.

### Prometheus Text Exposition
- `prom_help_type(name: str, help_text: str, metric_type: str) -> str`
  (escapes `\` and `\n` in `help_text`).
- `prom_label(key: str, value: str) -> str`
  (escapes `\`, `\n`, and `"` in `value`).
- `prom_counter_line(name: str, labels: str, value: i64) -> str`
- `prom_gauge_line(name: str, labels: str, value: i64) -> str`

If `labels` is empty, sample lines omit `{}`.

## Verification

```sh
isurus check
isurus audit
isurus test
```
