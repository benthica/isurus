# csrf_policy

Zero-capability (`allow = []`) strict CSRF protection policy for Isurus.

## Types

- `CsrfPolicy { expected_origin: str, min_token_len: i64, max_token_len: i64, require_sec_fetch_site: bool, allow_referer_fallback: bool, require_token: bool }`
- `CsrfDecision { allowed: bool, status: i64, reason: str, method_safe: bool, origin_source: str, token_checked: bool }`

## API

- Policy construction & validation:
  - `csrf_policy_new(expected_origin, min_token_len, max_token_len, require_sec_fetch_site, allow_referer_fallback, require_token)`
  - `csrf_policy_default(expected_origin)` (32–256 char token, `Sec-Fetch-Site` enforced when present, `Referer` fallback enabled, token required)
  - `is_policy_valid(policy)`
- Method & token checks:
  - `is_safe_token(s)` (non-empty, rejects CR/LF/space/tab)
  - `is_safe_method(method)` (exact uppercase `GET`, `HEAD`, `OPTIONS`)
  - `is_valid_token_char(ch)` (URL-safe unreserved ASCII `[A-Za-z0-9._~-]`)
  - `is_valid_csrf_token(token, min_len, max_len)`
  - `tokens_match_ct(cookie_token, header_token, min_len, max_len)` (always invokes built-in `ct_eq`)
- Origin / Referer & `Sec-Fetch-Site` checks:
  - `is_valid_origin(origin)` (requires `http://` or `https://`, valid host/port, rejects `*`, `null`, userinfo, paths, trailing `/`, CR/LF/whitespace)
  - `extract_origin_from_referer(referer)`
  - `origins_match_exact(expected_origin, candidate_origin)` (exact scheme + host + explicit port)
  - `check_sec_fetch_site(sec_fetch_site, require_present)` (`same-origin` allowed; `cross-site`, `same-site`, `none`, and unknown values denied)
  - `check_origin_or_referer(policy, origin, referer)`
- Full request pipeline:
  - `validate_csrf_request(policy, method, sec_fetch_site, origin, referer, cookie_token, header_token) -> CsrfDecision`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
