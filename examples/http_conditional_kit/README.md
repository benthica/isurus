# http_conditional_kit

Zero-capability (`[policy] allow = []`) integration example composing the 5 Wave G packages (`http_etag`, `content_negotiation`, `http_cache_control`, `http_range`, `health_probe`) plus `http_problem`.

## Pipeline

`handle_conditional_request(cfg, readiness, req)` executes a pure (`uses []`) HTTP conditional, caching, and readiness request pipeline:

1. **Readiness gate (`health_probe` + `http_problem`)**: checks `/readyz` readiness via `is_probe_ok`. Unhealthy or shutting-down services fail closed with `503 Service Unavailable` (`application/problem+json`) and include the serialized `probe_json`.
2. **Content negotiation (`content_negotiation` + `http_problem`)**: negotiates the best offered media type from `Accept` via `negotiate_media`. Malformed or CRLF-injected headers return `400 Bad Request`; no match returns `406 Not Acceptable`.
3. **Cache & representation headers (`http_cache_control`, `http_etag`, `content_negotiation`)**: validates and formats the resource `ETag`, builds `Cache-Control` from strict presets (`public_revalidate`, `immutable`, `no_store_private`), and deduplicates `Vary` via `vary_merge`.
4. **Conditional preconditions (`http_etag` + `http_problem`)**: evaluates `If-Match` (strong comparison, `412 Precondition Failed` on mismatch or weak tag) and method-aware `If-None-Match` (`304 Not Modified` with `ETag`, `Cache-Control`, and `Vary` for `GET`/`HEAD`; `412 Precondition Failed` otherwise).
5. **Byte-range handling (`http_range` + `http_problem`)**: parses and resolves `Range` against `body_len`, returning `206 Partial Content` with `Content-Range: bytes <start>-<end>/<total>` or `416 Range Not Satisfiable` with `Content-Range: bytes */<total>`.
6. **Full response (`200 OK`)**: emits `Content-Type`, `ETag`, `Cache-Control`, and `Vary`.

## Verification

Run from a scratch mirror where `../../packages/<pkg>/lib.isr` resolves (linking `packages -> /tmp/isurus_320/packages`):

```sh
/tmp/isurus_320/target/release/isurus lock
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
