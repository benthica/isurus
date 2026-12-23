# Text & Serialization Stdlib — Design Spec

Date: 2026-12-21
Status: Proposed
Stream: 1 of 4 (Text & serialization)
Related: `2026-12-21-async-tcp-design.md`, `2026-12-21-http-websocket-design.md`

## Goal

Close the remaining gaps in `ROADMAP.md` item 22 for text and serialization:
make the shipped regex primitive correct and fully documented, and add CSV row
and TOML string encoders that round-trip with the existing parsers. No grammar
changes, no external Rust dependencies, strict ISO C99.

## Current state (verified)

| Builtin | Signature | Capability | Location |
| --- | --- | --- | --- |
| `regex_match` | `(str, str) -> bool` | none | `runtime/isurus_rt.h:3044,3110`, `src/checker.rs:381` |
| `csv_parse_field` | `(str, i64) -> opt[str]` | none | `runtime/isurus_rt.h:3680`, `src/checker.rs:469` |
| `toml_get` | `(str, str, str) -> opt[str]` | none | `runtime/isurus_rt.h:3741`, `src/checker.rs:477` |
| `json_escape` | `(str) -> str` | none | `runtime/isurus_rt.h:2821` |

Regex is a Thompson NFA (no backtracking, `O(m*n)`), with caps
`ISURUS_REGEX_MAX_PAT_LEN=512`, `ISURUS_REGEX_MAX_STATES=1024`,
`ISURUS_REGEX_MAX_DEPTH=32`. Supported syntax: literals, escapes
(`\d \w \s \n \r \t`), `.`, `^`, `$`, groups/alternation, `* + ?`, and nesting up
to 32. `[` and `{` are literal today. There is **no** CSV or TOML encoder.

### Known correctness defects in `regex_match`

1. **Wrong anchor shortcut.** `anchored_start` is set when `^` appears at token
   index 0 (`runtime/isurus_rt.h:3238`), and the simulation then skips new
   start positions for the whole pattern (`:3432`). For `^a|b`, the pattern is
   the alternation of `^a` and `b`, but the shortcut suppresses the `b` branch
   at subsequent positions, so `regex_match("^a|b", "xb")` wrongly returns
   `false`.
2. **Silent patch-list truncation.** Fragments store at most 64 patch slots
   (`isurus_re_frag_t.patch[64]`, `:3144`); an alternation with more than 64
   pending exits is silently truncated instead of failing to compile.

## Design A — Regex correctness (no grammar expansion)

**Rule: existing accepted patterns must keep their meaning.** The fixes below
only change results that are currently wrong or ambiguous.

- **A1 — Remove the global `anchored_start` optimization.** The BOL state
  (`ISURUS_RE_BOL`) is already evaluated against the current position, so the
  simulation must always add the start state at each position. The existing
  linear bound (`O(states * text)`) is preserved; we only lose a constant
  factor. Any future start-anchor optimization must be exact: it may apply only
  when the top-level form has no alternation and the pattern's first atom is
  `^`.
- **A2 — Fail closed on patch overflow.** Every patch insertion checks
  `n_patch < 64`; exceeding it makes `regex_match` return `false` (same as the
  other compile-limit failures). It must never return a truncated matcher.
  Document the 64-exit alternation limit alongside the 512-byte / 32-depth
  limits.
- **A3 — Pin documented semantics with tests.**
  - `.` matches any byte except `\n` (verify the NFA does this; fix if not).
  - `^` and `$` match at absolute text start/end only (no multiline mode).
  - `\d`, `\w`, `\s` are ASCII ranges, byte-oriented.
  - `[` and `{` remain literal (no character classes, no counted repetition).
  - Non-UTF-8 bytes are matched as raw bytes; `regex_match` never validates
    UTF-8 (it is a byte matcher).

**Non-goals for A:** captures, search/find, replace, Unicode classes renders,
multiline mode, `[]`/`{}` grammar. Those would be new builtins or an opt-in
mode and are explicitly out of scope.

## Design B — CSV row encoder

New builtin:

```isurus
csv_encode_row(fields: vec[str]) -> opt[str]
```

- Capability: none.
- Zero fields returns `None` (no record). A single empty field returns `""`
  (one quoted empty field), distinct from `None`.
- Fields are joined by `,` with no trailing newline.
- RFC 4180 quoting: a field is quoted when it contains `,`, `"`, `\r`, or
  `\n`; embedded `"` becomes `""`. Fields not requiring quotes are emitted
  verbatim (no leading/trailing-space quoting in v1; documented).
- Terminators (`\r\n` vs `\n`) are the caller's job; the encoder emits one
  record only.
- Round-trip contract: for every encoded column index `i`,
  `csv_parse_field(row, i)` equals the original field.

`csv_parse_field` stays as shipped; no strictness changes in this spec.

## Design C — TOML encoder

Staged, because the existing `toml_get` is a line-oriented lookup, not a full
TOML parser: it strips quotes but does **not** decode escapes
(`runtime/isurus_rt.h:3778`). A general TOML serializer would therefore not
round-trip through `toml_get` yet.

### Stage 1 (this spec): single string entry

```isurus
toml_encode_string_entry(key: str, value: str) -> opt[str]
```

- Capability: none.
- `key` must be a non-empty ASCII bare key `[A-Za-z0-9_-]+`; otherwise
  `None`. No dots, spaces, control characters, or quoted keys in v1.
- `value` is emitted as a TOML basic string:
  - `\` → `\\`, `"` → `\"`, backspace/tab/newline/formfeed/CR → `\b \t \n \f \r`
  - other control bytes `< 0x20` → `\u00XX` (lowercase hex)
  - valid UTF-8 passes through as bytes.
- Returns one line: `key = "escaped"` with no trailing newline.
- Round-trip guarantee is with respect to TOML syntax (a conforming TOML
  parser), not `toml_get`; test exact strings and parse selected cases with
  `toml_get` for simple values.

### Stage 2 (follow-up, not this spec)

- Decode escapes in `toml_get` so simple round-trips work (behavior change to
  document; currently inconsistent, so treat as a compatibility note, not a
  silent change).
- Tables/arrays of tables, dotted keys, integers/floats/booleans, arrays, and
  inline tables, each as separate opt-in builtins.

## Testing

Next to the existing `v24_json_csv_toml_stdlib` / `v24_utf8_regex_nfa_and_iso8601_time`
tests in `tests/integration.rs`:

- Regex: `^a|b` matches `xb` and `a`; `(^a)|b`; `^` alone; nested alternation
  with >64 exits returns `false` without crashing; dot vs newline; `$` at end;
  literal `[` and `{`; pattern at 512/513 bytes; depth 32/33.
- CSV: zero fields → `None`; `[""]` → `""`; comma/quote/CR/LF fields; embedded
  newline preserved with explicit escapes inside Isurus source; per-column
  round-trip through `csv_parse_field`.
- TOML: valid bare keys; empty/invalid keys → `None`; all escapes above;
  control byte escaping; UTF-8 passthrough; simple `toml_get` lookup after
  encoding; round-trip of `""` and backslash-heavy strings.
- Keep `cargo test --release --locked` green on Linux/macOS/Windows; check
  schema and `isurus fmt --check` on examples touched.

## Files touched (implementation)

- `runtime/isurus_rt.h` — regex fixes, `isurus_raw_csv_encode_row`,
  `isurus_raw_toml_encode_string_entry`, generated wrappers near the existing
  JSON/CSV/TOML wrappers (`src/codegen_c.rs:248–305`).
- `src/checker.rs` — signatures beside `csv_parse_field` / `toml_get`.
- `src/codegen_c.rs` — call mapping in the builtin dispatch (`:1713`).
- `SPEC.md` — document regex semantics/limits and the new builtins.
- `ROADMAP.md` — mark regex shipped and encoders shipped when done.
- `tests/integration.rs` — tests above.

## Milestones

1. M1 — Regex defects A1/A2 + semantics tests.
2. M2 — `csv_encode_row` + tests.
3. M3 — `toml_encode_string_entry` + tests + docs.
4. M4 — Stage 2 TOML decode/types (separate spec).

## Risks

- Removing the anchor shortcut could slow anchor-heavy patterns; the linear
  bound still holds and practical sizes are tiny.
- Returning `false` for over-limit alternations changes results that were
  previously silently wrong; no correct program depends on them.
