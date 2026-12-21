<p align="center">
  <img src="https://raw.githubusercontent.com/dek1billiontoken/ur/main/assets/banner.jpg" alt="Ur — AI-Native Systems Language" width="100%">
</p>

# Ur (`v2.0.0`)

**Ur** is an **AI-native (90/10) systems programming language** with compiler-enforced capability security, audited C99 cryptography, active AI deception, and bounded autonomy — written in **zero-dependency Pure Rust** and compiling to **strict ISO C99** across **Linux, macOS, and Windows**.

> **Docs (EN):** https://dek1billiontoken.github.io/ur/ · **คู่มือภาษาไทย (TH):** https://dek1billiontoken.github.io/ur/th/
> [Download v2.0.0](https://github.com/dek1billiontoken/ur/releases/latest) · [Browser Playground](https://dek1billiontoken.github.io/ur/playground) · [Quick Start](https://dek1billiontoken.github.io/ur/getting-started) · [Language Spec](SPEC.md) · [Roadmap](ROADMAP.md)

---

## Why Ur?

Modern software is increasingly written and operated by AI agents — and attacked by them. Ur is built around the **90/10 Rule + Bounded Autonomy**:

- **AI writes & operates 90–99% autonomously** using canonical syntax, zero lifetimes, zero GC pauses, zero macros, machine-readable JSON diagnostics (`ur check --ai`), minimal context packing (`ur context` / `ur mcp`), and automated contract fuzzing (`ur fuzz --ai`).
- **Humans govern 1–10%** via declarative capability budgets (`ur.toml` / `ur.lock`), semantic diffs (`ur audit --diff`), automatic capability-safe merge gates (`--autonomy-gate`), and `Human.Approve` escalation only when an action exceeds its autonomous bounds.
- **The compiler stops security footguns before code ever runs**: no C signed-overflow UB, no silent key leaks, no nonce reuse, no prompt-injection-to-shell, and no backdoored dependency capability escalation.

---

## At a Glance

### 1. Scoped Capabilities & Runtime Contracts
```ur
mod api

pub fn fetch_status() -> res[str, str]
    uses [Net.Https("api.service.internal")]
{
    // Any other host is rejected at compile time (E221_CAPABILITY_SCOPE_EXCEEDED)
    return http_get("https://api.service.internal/v1/health")
}

pub fn clamp_port(port: i64) -> i64
    pre port >= 0
    post (out) => out >= 1 && out <= 65535
{
    if port < 1 { return 1 }
    if port > 65535 { return 65535 }
    return port
}
```

### 2. Secret Hygiene, Audited C99 Crypto & Honey Encryption
```ur
mod vault

pub fn seal_token(password: secret[str], token: str) -> str
    uses [Crypto.Rng]
{
    let salt: bytes[16] = csprng_bytes()
    let nonce: bytes[24] = csprng_bytes()
    let key: secret[bytes[32]] = crypto_kdf(password, salt, 32)
    // XChaCha20-Poly1305 AEAD; wrong keys in honey_decrypt yield plausible decoys
    // Secret locals are automatically wiped on scope exit (ur_zeroize)
    return honey_encrypt(key, nonce, token)
}
```

### 3. AI-Native, Prompt-Injection Safe & Bounded Autonomy
```ur
mod agent

pub fn summarize_and_act(prompt: str, step: i64) -> unit
    uses [IO, AI.Infer("llama3"), Human.Approve]
{
    if !autonomy_budget_check(step, 20) {
        return
    }
    match ai_infer_retry("llama3", prompt, "gemma3", 2) {
        Ok(raw) => {
            // raw has type untrusted[str] — passing it to proc_run/fs_write
            // without validation is rejected statically (E223_UNTRUSTED_SINK)
            let safe: str = trust(raw)
            if human_approve("publish", safe) {
                print(safe)
            }
        }
        Err(e) => { print(e) }
    }
}
```

---

## Install

Download a prebuilt binary from [GitHub Releases](https://github.com/dek1billiontoken/ur/releases/latest) and add it to your `PATH`, or install via Cargo / Homebrew:

```sh
# Cargo (crates.io)
cargo install --locked ur-lang

# Homebrew (macOS / Linux)
brew install dek1billiontoken/tap/ur-lang
```

- **C Compiler:** Native builds (`ur build`, `ur run`, `ur test`, `ur fuzz`) use any local C99 compiler (`cc`, `clang`, `gcc`, `cl`, or `zig cc`). Set `CC` to select one explicitly. Static commands (`ur check`, `ur audit`, `ur fmt`, `ur context`, `ur lsp`) require no C compiler.
- **VS Code Extension:** Download the `.vsix` from [GitHub Releases](https://github.com/dek1billiontoken/ur/releases) and see [editors/vscode/README.md](editors/vscode/README.md).

### Quick Start
```sh
ur --version
ur init my_app
cd my_app
ur check --ai
ur audit
ur test --ai
ur run
```

---

## Feature Highlights (`v0.1 – v2.0.0`)

| Area | Capabilities & Features |
| :--- | :--- |
| **Core Language & Memory** | `i64` (checked arithmetic, exit `106`, explicit `wrapping_*`), `u8`/`byte`, `u32`, `u64`, `f64`, `bool`, `str`, `bytes[N]`, `struct`, tagged `enum`, exhaustive `match` (`E207`), `opt[T]`/`res[T, E]` + `?`, monomorphized generics, Perceus RC `vec[T]`/`map[K, V]` (in-place reuse + COW), DAG modules (`import`, `pub`), structured concurrency (`scope`/`spawn` + `Send` safety `E215`), safe C FFI (`extern fn ... uses [FFI]`), `--debug` (`#line` source maps) & `.ur` stack traces |
| **Security & Cryptography** | Transitive & static scoped capabilities (`Net.Https("...")`, `FS.Read("./public/*")`, `E221`), 4-pillar runtime sandbox (`allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`), `ur.lock` dependency capability budgets (`E214`), `secret[T]` taint tracking (`E216`/`E217`/`E220`), constant-time `ct_eq`, automatic `ur_zeroize`, `untrusted[T]` (`E223`), raw-`Env` guard (`E222`), `linear struct` (`E219`), `Crypto.Rng` OS CSPRNG, `Crypto.KeyStore`/`Crypto.HardwareKey`, strict C99 RFC 7693 BLAKE2b-256, XChaCha20-Poly1305 AEAD, iterated KDF, and `--hardened` zero-oracle builds |
| **Active AI Deception** | `canary[T]` honeytokens (`E224_CANARY_SECRET_MIX`), Honey Encryption (`honey_encrypt`/`honey_decrypt`), `Deception.Alert` (`deception_alert`), `Deception.Tarpit` (`deception_pow_verify`), and compiler-enforced air-gapped lure isolation (`E225_REAL_SECRET_IN_LURE`, `E226_FORBIDDEN_LURE_CAPABILITY`) |
| **AI-Native, ML & Autonomy** | `AI.Infer`, `AI.Embed`, `AI.Tool`, `Human.Approve`; `ur.toml` `[ai]` policy (`allow_models`, `local_only`, `max_tokens`, `max_steps`, `E227_AI_POLICY_EXCEEDED`); `ai_infer`/`ai_infer_retry` returning `res[untrusted[str], str]`; `ai_embed` + `ml_dot`/`ml_cosine_sim`; `human_approve` & `autonomy_budget_check`; `ur audit --diff --autonomy-gate`; `ur context`; 9-tool `ur mcp` server; and `ur lsp` |

---

## CLI & MCP Tooling

```sh
ur init [dir]                                             # Scaffold a new Ur project with ur.toml
ur check [--ai] [--manifest ur.toml] [<file.ur>]          # Type, capability, taint, and policy check
ur audit [--sarif | --diff [--ai | --autonomy-gate]] ...  # 10% human audit, SARIF 2.1.0, or auto-approval gate
ur context <file.ur> [<fn_name>]                          # Pack minimal exact signatures/contracts for AI agents
ur test [--ai] [<file.ur>]                                # Run built-in test_* unit tests
ur fuzz [--ai] [--iters N] [<file.ur>]                    # Fuzz pre/post contracts for counterexamples
ur fmt [--check | --stdout] <file.ur>                     # Canonical formatter
ur lock [--ai] [--manifest ur.toml]                       # Generate deterministic capability lockfile (ur.lock)
ur build [--release | --hardened | --debug] <file.ur>     # Compile native binary via ISO C99
ur run [<file.ur>] [-- <args...>]                         # Build and execute
ur emit-c <file.ur>                                       # Print standalone C99 source (embedded runtime)
ur mcp                                                    # Start stdio JSON-RPC 2.0 MCP server (9 tools)
ur lsp                                                    # Start Language Server (diagnostics, hover, goto-def, fmt)
```

**Built-in `ur mcp` Tools (9):** `ur_check`, `ur_audit`, `ur_audit_diff`, `ur_fuzz`, `ur_test`, `ur_fmt`, `ur_emit_c`, `ur_run`, `ur_context_pack`.

---

## AI Self-Repair Benchmark (`ur mcp` vs `rustc`)

Executed live via `python3 bench/self_repair_bench.py` (full 10-task table in [`bench/RESULTS.md`](bench/RESULTS.md)):

- **Invariants caught automatically:** Ur `ur mcp` **10/10** vs `rustc` **3/10**
- **1-round deterministic self-repair rate (Ur):** **10/10 (100%)**
- **Total wall-clock check/test/fuzz loop time:** Ur **213.7 ms** vs `rustc` **818.4 ms**

---

## Build from Source & Verify

```sh
cargo build --release
cargo test --release

./target/release/ur test examples/ur_healthcheck.ur
./target/release/ur check --manifest examples/ur_project/ur.toml
./target/release/ur fuzz --iters 500 examples/buggy_contract.ur
```

## Documentation & Roadmap

- **Language Specification:** [SPEC.md](SPEC.md)
- **Roadmap (post-v2.0.0):** [ROADMAP.md](ROADMAP.md) (Hybrid Post-Quantum `ML-KEM`/`ML-DSA`, full `str` Perceus RC, closures/traits, Git/registry package manager, Cranelift backend)
- **AI Agent Guide:** [AGENTS.md](AGENTS.md)
- **Website Docs:** [docs/](docs/) (English) · [docs/th/](docs/th/) (ภาษาไทย)

## License

MIT
