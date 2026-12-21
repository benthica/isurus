Build the single-file checker from the repository root with a Rust toolchain
that includes wasm32-unknown-unknown. The static Pages site serves the compiled
file directly. Regenerate it when the lexer, parser or checker changes.

```sh
rustup target add wasm32-unknown-unknown
rustc --edition 2021 --crate-type cdylib --target wasm32-unknown-unknown -C opt-level=z -C panic=abort -C strip=symbols playground/check.rs -o docs/assets/check.wasm
node playground/test.cjs
```
