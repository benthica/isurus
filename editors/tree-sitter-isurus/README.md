# tree-sitter-isurus

Starter [Tree-sitter](https://tree-sitter.github.io/) grammar for the **Isurus** programming language (`.isr`), grounded strictly in:

- `src/lexer.rs`
- `src/parser.rs`
- `SPEC.md`
- Examples under `examples/` (including `v03_opt_res_vec.isr`, `v32_verified_daemon.isr`, `loop_invariant_proof.isr`, and `contracts.isr`)

## Files

- `grammar.js` — Tree-sitter grammar covering Isurus modules, imports, attributes (`#[...]`, `@...`), `pub`, `linear struct`, `enum`, `trait`, `impl`, `extern fn`, generics with trait bounds, `uses [...]` capabilities (including sub-capabilities and string scopes), `pre`/`post` contracts, `while`/`for` `invariant`, `scope`/`spawn`, `match` statements and expressions, `opt`/`res`/`vec`/`map`/`bytes`/`tensor`/`secret`/`untrusted`/`canary`/`uncertain` types, closures, and full operator precedence.
- `package.json` — Node package metadata with `generate`, `test`, and `check:js` scripts.
- `corpus/basics.txt` — Realistic Isurus grammar test cases.
- `queries/highlights.scm` — Syntax highlighting queries.

## Usage (with `tree-sitter` CLI)

```bash
npm install
npx tree-sitter generate
npx tree-sitter test
```

To syntax-check the JavaScript grammar definition without `tree-sitter-cli`:

```bash
node -c grammar.js
```

## Known Scope / Starter Notes

- `tree-sitter` CLI is not installed in the VM where this starter was authored, so `tree-sitter generate` / `tree-sitter test` were **not** run here. Only `node -c grammar.js` was executed.
- `src/parser.rs` uses `no_struct_lit` and uppercase-initial checks to disambiguate struct/enum literals from blocks and field accesses; `grammar.js` models this via `_expression_no_struct` and explicit `conflicts` entries. When running `tree-sitter generate` for the first time, adjust `conflicts` or `prec` if `tree-sitter` reports any remaining GLR shift/reduce conflicts.
- `corpus/basics.txt` uses handwritten S-expression expectations matching the rule names in `grammar.js` and should be confirmed/updated against actual `tree-sitter test` output once `tree-sitter-cli` is available.
- No block comments are included because `src/lexer.rs` only lexes `//` line comments.
