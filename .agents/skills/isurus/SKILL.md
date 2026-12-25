---
name: isurus
description: Author, verify, audit, fuzz, and build Isurus (.isr) programs using the Isurus compiler CLI and 16-tool MCP server. Use when writing or reviewing .isr code, checking capability policies, or running verifiable C99 native builds.
---

# Isurus AI Agent Skill

**Isurus** (`github.com/benthica/isurus`) is an AI-native (90/10) systems programming language compiling to strict ISO C99 across Linux, macOS, and Windows.

## Fast Agent Loop

Always prefer Isurus's machine-readable flags and canonical formatter:

```sh
# 1. Pack minimal exact context for a target function
isurus context path/to/file.isr target_fn

# 2. Check types, transitive/scoped capabilities, taint, and policy (JSON output)
isurus check --ai path/to/file.isr

# 3. Format canonically
isurus fmt path/to/file.isr

# 4. Run built-in unit tests and contract fuzzer
isurus test --ai path/to/file.isr
isurus fuzz --ai --iters 500 path/to/file.isr

# 5. Verify capability safety before merging (exit 0 = auto-approve, exit 2 = escalate)
isurus audit --diff --autonomy-gate old.isr new.isr

# 6. Record a signed, reproducible attestation (source digest + capability/contract surface)
isurus attest path/to/file.isr --out app.attest --key signing-key.toml
isurus attest --verify app.attest path/to/file.isr

# 7. Build native binaries
isurus build --release path/to/file.isr -o app
isurus build --hardened path/to/file.isr -o app_hardened
isurus build --debug path/to/file.isr -o app_debug
```

## Security & Language Invariants

- **Capabilities (`uses [...]`)**: Every side effect is statically gated (`IO`, `FS.Read`, `FS.Write`, `Net.Http`, `Net.Https`, `Net.Listen`, `Env`, `Clock`, `Proc`, `FFI`, `Crypto.Rng`, `Crypto.KeyStore`, `Crypto.HardwareKey`, `Deception.Alert`, `Deception.Tarpit`, `AI.Infer`, `AI.Embed`, `AI.Tool`, `Human.Approve`). Use static scopes like `Net.Https("api.service.internal")` or `FS.Read("./public/*")` whenever possible.
- **Secrets & Taint**: Wrap sensitive values in `secret(x)` (constant-time `ct_eq`, auto `zeroize`, no print/log leaks `E216`, no secret-dependent branching `E217`). Wrap external/AI outputs in `untrusted(x)` and validate before `trust(x)` (`E223`).
- **Built-in Crypto** (not independently audited): Prefer built-in `csprng_bytes()`, `crypto_blake2b`, `crypto_blake2b_keyed`, `crypto_kdf`, `crypto_aead_encrypt`/`crypto_aead_decrypt` (XChaCha20-Poly1305), and `honey_encrypt`/`honey_decrypt`.
- **MCP Server**: Run `isurus mcp` for stdio JSON-RPC 2.0 access to all 16 tools (`isurus_check`, `isurus_audit`, `isurus_audit_diff`, `isurus_fuzz`, `isurus_test`, `isurus_attest`, `isurus_fmt`, `isurus_emit_c`, `isurus_run`, `isurus_context_pack`, `isurus_prove`, `isurus_replay`, `isurus_trace_diff`, `isurus_bindgen_preview`, `isurus_audit_capabilities`, `isurus_wgsl_preview`).
