# api_web_edge_kit

Zero-capability (`[policy] allow = []`) integration example composing the 4 Wave F packages (`url_query`, `cookie_policy`, `pagination`, `retry_budget`) plus `http_problem`.

## Pipeline

`handle_edge_request(cfg, req, retry_state)` executes a pure (`uses []`) web-edge API request guard:

1. **Query parsing & HPP guard (`url_query` + `http_problem`)**: validates length/param caps, CRLF injection (literal or percent-encoded), empty keys, invalid percent-encoding, and duplicate parameter keys (HPP). Any failure returns `400` `application/problem+json`.
2. **Session cookie extraction (`cookie_policy`)**: parses incoming `Cookie` header (fail-closed on CRLF) and looks up the configured session cookie.
3. **Safe pagination & RFC 8288 `Link` header (`pagination` + `http_problem`)**: validates positive integer `page`/`limit`, clamps `limit` to `[min_limit, max_limit]`, computes overflow-safe offset metadata, and builds the `Link` response header.
4. **Strict `__Host-` session cookie (`cookie_policy` + `http_problem`)**: builds a `Set-Cookie` header with `__Host-` prefix, `Path=/`, no `Domain`, `HttpOnly`, `Secure`, and `SameSite=Strict`.
5. **Outbound retry budget guard (`retry_budget`)**: evaluates `evaluate_retry` on upstream status (`429`/`503` vs `400`), method idempotency (`POST` requires a valid `Idempotency-Key`), deadline propagation, and sliding-window retry budget without consuming tokens on denied retries.

## Verification

Run from a repo mirror where `../../packages/<pkg>/lib.isr` resolves (e.g. `examples/api_web_edge_kit`):

```sh
/tmp/isurus_320/target/release/isurus lock
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
