# oauth_scope

Zero-capability (`allow = []`) OAuth 2.0 scope string parser, RFC 6749 `scope-token` validator, deduplicator, and hierarchical authorization checker for Isurus. Pure policy evaluation only — no I/O, network, or ambient state.

## Types

- `ScopePolicy`: `max_tokens: i64`, `max_token_len: i64`, `allow_admin_wildcard: bool`, `allow_prefix_wildcard: bool`
- `ScopeParseResult`: `ok: bool`, `scopes: vec[str]`, `err: str`, `duplicate_count: i64`
- `ScopeDecision`: `allowed: bool`, `err: str`, `matched_count: i64`

## API

- Constructors:
  - `policy_new(max_tokens, max_token_len, allow_admin_wildcard, allow_prefix_wildcard) -> ScopePolicy`
  - `policy_default() -> ScopePolicy` (`max_tokens = 32`, `max_token_len = 128`, wildcards enabled)
  - `policy_exact_only(max_tokens, max_token_len) -> ScopePolicy` (wildcards disabled)
- Validation:
  - `has_crlf(s) -> bool`
  - `validate_scope_token(token, max_token_len) -> ScopeDecision` — enforces RFC 6749 `NQCHAR` (`%x21 / %x23-5B / %x5D-7E`), rejecting quotes (`"`), backslashes (`\`), CRLF, tabs/control chars, spaces, non-ASCII, empty tokens, and tokens exceeding `max_token_len`.
  - `is_valid_scope_token(token, max_token_len) -> bool`
- Parsing & deduplication:
  - `dedup_scopes(scopes) -> vec[str]` — preserves first-seen order.
  - `format_scopes(scopes) -> str` — joins tokens with a single ASCII space.
  - `parse_scopes(raw, policy) -> ScopeParseResult` — parses space-delimited scope strings, enforces `max_tokens` (counted on raw tokens before dedup) and `max_token_len`, rejects quotes/backslashes/control chars/CRLF/empty input, and deduplicates output.
  - `parse_scopes_default(raw) -> ScopeParseResult`
- Matching:
  - `scope_matches_with_policy(granted, required, policy) -> bool` — supports exact match, global `admin`/`*` wildcard (when `allow_admin_wildcard`), and hierarchical `<prefix>:*` wildcard (when `allow_prefix_wildcard`, matching `<prefix>:<non-empty>` on `required` only).
  - `scope_matches(granted, required) -> bool`
- Authorization (fail-closed on empty `required` with `empty_required_scopes`):
  - `authorize_all_scopes(granted, required, policy) -> ScopeDecision`
  - `authorize_any_scope(granted, required, policy) -> ScopeDecision`
  - `has_all_scopes(granted, required) -> bool`
  - `has_any_scope(granted, required) -> bool`
  - `has_all_scopes_str(granted_raw, required_raw) -> bool`
  - `has_any_scope_str(granted_raw, required_raw) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

Pure package (`allow = []`, zero runtime capabilities required). All public functions are deterministic and perform no filesystem, network, process, or FFI I/O.
