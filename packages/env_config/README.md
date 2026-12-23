# `env_config`

Pure zero-capability startup configuration validation and redacted summary formatting for Isurus services.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in `env_config` are **pure** and require zero capabilities (`IO`, `Env`, `FS`, `Net`, etc. are intentionally not requested). Callers read raw environment values at the edge and pass them in for fail-closed validation.

## Types

- `ServiceConfig { host: str, port: i64, database_url: str, api_token: str, log_level: str }`

## API Reference

| Function | Description |
| --- | --- |
| `parse_port(raw: str) -> res[i64, str]` | Strictly parses ASCII digits `0-9` into `1..=65535`. Rejects empty strings, whitespace, signs, decimals, non-digits, and out-of-range values without `i64` overflow. |
| `validate_log_level(raw: str) -> res[str, str]` | Trims and validates `debug`, `info`, `warn`, or `error` (ASCII case-insensitive), returning canonical lowercase. |
| `validate_config(host: str, port_raw: str, database_url: str, api_token: str, log_level: str) -> res[ServiceConfig, str]` | Fail-closed startup validator. Rejects empty/whitespace-only `host`, `database_url`, or `api_token`, whitespace inside `host`, invalid ports, and unknown log levels. |
| `config_summary_redacted(cfg: ServiceConfig) -> str` | Formats a loggable summary string that never exposes `api_token`, `database_url` passwords/userinfo tokens, or URL query strings. |

## Usage

```isurus
import env_config

match validate_config(raw_host, raw_port, raw_db_url, raw_token, raw_log_level) {
    Ok(cfg) => {
        let summary = config_summary_redacted(cfg)
        // Safe to log `summary` at startup.
    }
    Err(reason) => {
        // Abort startup immediately (fail-closed).
    }
}
```

## Fail-Closed Safety Guarantees

- **No silent defaults**: Missing or empty `host`, `database_url`, `api_token`, `port`, or `log_level` always returns `Err(...)` instead of falling back to insecure defaults.
- **Strict port parsing**: Rejects trailing junk (`"80a"`), signs (`"+8080"`, `"-1"`), whitespace (`" 8080 "`), decimals (`"80.0"`), `0`, and values `> 65535`. The accumulator stops immediately once `acc > 65535`, preventing `i64` overflow on arbitrarily long digit strings.
- **Secret redaction in logs**:
  - `api_token` is always rendered as `[REDACTED]`.
  - `database_url` passwords are redacted up to the **last** `@` in the authority section, so passwords containing `@` cannot leak a suffix.
  - Userinfo without `:` (e.g. `redis://token@host:6379/0`) is redacted in full.
  - URL query strings (`?...`) are replaced with `?[REDACTED]` in case credentials are passed as query parameters.
  - Opaque non-URI `database_url` strings (without `://`) are redacted entirely to `[REDACTED]`.

## Verification

```sh
/tmp/isurus_320/target/release/isurus check --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus audit --manifest isurus.toml lib.isr
/tmp/isurus_320/target/release/isurus test --manifest isurus.toml test_env_config.isr
```
