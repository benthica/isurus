# Changelog

## [Unreleased]

## 3.5.0

- Sync extension with Isurus `v3.5.0` (LSP `signatureHelp`, `references`, `rename`, `workspace/symbol`, `semanticTokens/full`, UTF-16 safety, DAP breakpoint/stepping fixes, and `102` stable stdlib packages).

## 3.4.0

- Sync lockfile metadata (`isurus` `3.4.0`) and Tree-sitter grammar version (`3.4.0`).
- Highlight `async`, `await`, `const`, `macro`, `test`, `mock`, and block comments (`/* ... */`).
- Gate fallback CLI document formatter so it only runs when the Isurus LSP server is disabled, avoiding duplicate formatting edits.

## 3.3.1

- Sync extension version with Isurus `v3.3.1`.
- Fix `package.json` grammar `scopeName` mismatch (`source.isr` → `source.isurus`) and duplicate keyword.
- Fix `test/smoke.js` extension ID (`Bitx.isr-lang` → `Bitx.isurus`).
- Highlight `f"..."` interpolated strings, attribute arguments (`#[derive(Json)]`), range operators (`..`, `..=`), and `GPU.Compute` capability.

## 3.2.0

- Sync extension version with Isurus `v3.2.0`.
- Add `invariant` contract keyword highlighting.

## 1.3.1

Initial release with Isurus syntax highlighting, snippets, language server support and commands for checking and auditing files.
