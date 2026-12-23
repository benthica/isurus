# Browser playground

Build from the repository root. Regenerate the checked-in WebAssembly asset after
changes to the compiler front end or the interpreter. GitHub Pages serves it
directly from `docs/assets`.

```sh
rustup target add wasm32-unknown-unknown
CARGO_PKG_VERSION=2.7.0 rustc --edition 2021 --crate-type cdylib --target wasm32-unknown-unknown -C opt-level=z -C panic=abort -C strip=symbols -C link-arg=--max-memory=33554432 playground/check.rs -o docs/assets/check.wasm
node playground/test.cjs
```

Check and Run both use Isurus's lexer, parser, monomorphizer and checker.
Run interprets a subset of the checked AST in a fresh worker. Only console
output is available. No host imports are linked. Limits are 16 KiB each for
source and output, 32 MiB of WebAssembly memory, 50,000 expression evaluations,
64 call frames and a 10 second worker timeout. Use the CLI for native C99 builds.
