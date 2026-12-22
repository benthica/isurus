---
name: yant
description: Author, verify, audit, fuzz, and build Yant (.yant) programs using the Yant compiler CLI and 12-tool MCP server. Use when writing or reviewing .yant code, checking capability policies, or running verifiable C99 native builds.
---

# Yant AI Agent Skill

**Yant** (`github.com/yantna/yant`) is an AI-native (90/10) systems programming language compiling to strict ISO C99 across Linux, macOS, and Windows.

## Fast Agent Loop

Always prefer Yant's machine-readable flags and canonical formatter:

```sh
# 1. Pack minimal exact context for a target function
yant context path/to/file.yant target_fn

# 2. Check types, transitive/scoped capabilities, taint, and policy (JSON output)
yant check --ai path/to/file.yant

# 3. Format canonically
yant fmt path/to/file.yant

# 4. Run built-in unit tests and contract fuzzer
yant test --ai path/to/file.yant
yant fuzz --ai --iters 500 path/to/file.yant

# 5. Verify capability safety before merging (exit 0 = auto-approve, exit 2 = escalate)
yant audit --diff --autonomy-gate old.yant new.yant

# 6. Build native binaries
yant build --release path/to/file.yant -o app
yant build --hardened path/to/file.yant -o app_hardened
yant build --debug path/to/file.yant -o app_debug
```

## Security & Language Invariants

- **Capabilities (`uses [...]`)**: Every side effect is statically gated (`IO`, `FS.Read`, `FS.Write`, `Net.Http`, `Net.Https`, `Net.Listen`, `Env`, `Clock`, `Proc`, `FFI`, `Crypto.Rng`, `Crypto.KeyStore`, `Crypto.HardwareKey`, `Deception.Alert`, `Deception.Tarpit`, `AI.Infer`, `AI.Embed`, `AI.Tool`, `Human.Approve`). Use static scopes like `Net.Https("api.service.internal")` or `FS.Read("./public/*")` whenever possible.
- **Secrets & Taint**: Wrap sensitive values in `secret(x)` (constant-time `ct_eq`, auto `zeroize`, no print/log leaks `E216`, no secret-dependent branching `E217`). Wrap external/AI outputs in `untrusted(x)` and validate before `trust(x)` (`E223`).
- **Audited Crypto**: Prefer built-in `csprng_bytes()`, `crypto_blake2b`, `crypto_blake2b_keyed`, `crypto_kdf`, `crypto_aead_encrypt`/`crypto_aead_decrypt` (XChaCha20-Poly1305), and `honey_encrypt`/`honey_decrypt`.
- **MCP Server**: Run `yant mcp` for stdio JSON-RPC 2.0 access to all 12 tools (`yant_check`, `yant_audit`, `yant_audit_diff`, `yant_fuzz`, `yant_test`, `yant_fmt`, `yant_emit_c`, `yant_run`, `yant_context_pack`).
