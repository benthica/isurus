# sql_guard

Zero-capability (`allow = []`) defense-in-depth SQL query safety guard for Isurus. Complements parameterized queries by rejecting oversized payloads, multi-statement semicolons, SQL comments, unclosed strings/comments, and mutating statements in read-only mode.

## Capabilities (`isurus.toml`)

```toml
[policy]
allow = []
```

All functions in this package are **pure** (`uses []`) and require zero capabilities.

## Safety Guarantees

- **Zero capabilities**: manifest declares `[policy] allow = []` and every function has `uses []`.
- **Single-quoted string-aware scanning**: skips ANSI SQL `'...'` literals with doubled-quote (`''`) escaping so embedded `;`, `--`, `/*`, `*/`, and mutating keywords inside string literals do not trigger false positives.
- **Length cap**: rejects empty/whitespace-only queries (`empty_query`) and queries exceeding `max_len` (`query_too_long`).
- **Multi-statement rejection**: rejects unquoted `;` (`multi_statement`). By default `allow_trailing_semicolon` is `false` (strict); when set to `true`, a single trailing `;` followed only by whitespace is allowed while additional statements or double semicolons remain rejected.
- **Comment rejection**: rejects unquoted `--` line comments, `/* ... */` block comments, and stray `*/` (`comment_disallowed`).
- **Unclosed delimiter rejection**: fails closed on unclosed single-quoted strings (`unclosed_string`) and unclosed `/*` block comments (`unclosed_comment`).
- **Read-only mode**: when `read_only` is `true`, rejects unquoted identifier tokens matching `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRUNCATE`, `GRANT`, or `REVOKE` case-insensitively (`write_keyword_disallowed`), including inside CTEs, without falsely flagging identifiers like `updated_at` or `is_deleted`.

## API

- **Types**:
  - `GuardPolicy { max_len, read_only, allow_trailing_semicolon }`
  - `GuardResult { ok, length, semicolons, has_comment, read_only_violation, err }`
- **Functions**:
  - `default_policy() -> GuardPolicy` (`max_len=4096`, `read_only=true`, `allow_trailing_semicolon=false`)
  - `make_policy(max_len, read_only, allow_trailing_semicolon) -> GuardPolicy`
  - `validate_query(query, policy) -> GuardResult`
  - `validate_query_with_limits(query, max_len, read_only, allow_trailing_semicolon) -> GuardResult`
  - `is_query_safe(query, policy) -> bool`
  - `has_sql_comment(query) -> bool`
  - `has_unquoted_semicolon(query) -> bool`
  - `has_mutating_keyword(query) -> bool`

## Verification

```sh
/tmp/isurus_320/target/release/isurus check
/tmp/isurus_320/target/release/isurus audit
/tmp/isurus_320/target/release/isurus test
```
