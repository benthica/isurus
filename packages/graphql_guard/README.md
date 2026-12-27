# graphql_guard

Zero-capability (`allow = []`) GraphQL query safety guard for Isurus. Protects against oversized payloads, excessive selection-set nesting, alias amplification, field-count abuse, malformed braces/strings, and disallowed introspection queries.

## Safety Guarantees

- **Zero capabilities**: manifest declares `[policy] allow = []` and every function has `uses []`.
- **Comment & string-aware scanning**: skips `#...` line comments, `"..."` quoted strings (handling escapes and rejecting raw newlines), and `"""..."""` block strings (handling `\"""` escapes) so embedded braces, colons, or keywords do not skew metrics or bypass checks.
- **Length cap**: rejects empty queries (`empty_query`) and queries exceeding `max_len` (`query_too_long`).
- **Selection-set depth**: tracks `{...}` selection-set nesting separately from input object literals inside `(...)` arguments and enforces `max_depth` (`depth_exceeded`).
- **Alias & field caps**: counts `alias:` entries (outside arguments) and selection fields (skipping directives `@name`, spreads `...Frag`, and keywords `on`/`true`/`false`/`null`), enforcing `max_aliases` (`alias_limit_exceeded`) and `max_fields` (`field_limit_exceeded`).
- **Balanced syntax rejection**: fails closed on unclosed/unmatched strings (`unclosed_string`), braces (`unclosed_brace`, `unmatched_brace`), and parentheses (`unclosed_paren`, `unmatched_paren`).
- **Introspection toggle**: when `allow_introspection` is `false`, rejects exact `__schema` and `__type` identifier tokens outside comments and strings (`introspection_disallowed`).

## API

- **Types**:
  - `GuardPolicy { max_len, max_depth, max_aliases, max_fields, allow_introspection }`
  - `GuardResult { ok, length, depth, aliases, fields, err }`
- **Functions**:
  - `default_policy() -> GuardPolicy` (`max_len=4096`, `max_depth=8`, `max_aliases=10`, `max_fields=100`, `allow_introspection=false`)
  - `make_policy(max_len, max_depth, max_aliases, max_fields, allow_introspection) -> GuardPolicy`
  - `validate_query(query, policy) -> GuardResult`
  - `validate_query_with_limits(query, max_len, max_depth, max_aliases, max_fields, allow_introspection) -> GuardResult`
  - `is_query_safe(query, policy) -> bool`
  - `has_introspection(query) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```

## Capabilities

None (`allow = []`). All functions declare `uses []`.
