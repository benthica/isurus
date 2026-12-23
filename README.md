<p align="center">
  <img src="__ASSET_ISURUS__banner.jpg" alt="Isurus — AI-Native Systems Language" width="100%">
</p>

# Isurus (`v2.8.0`)

**Isurus** is an **AI-native (90/10) systems programming language** with compiler-enforced capability security, audited C99 cryptography, active AI deception, and bounded autonomy — written in **zero-dependency Pure Rust** and compiling to **strict ISO C99** across **Linux, macOS, and Windows**.

**[▶ Run Isurus in your browser](https://__ORG_ISURUSNA__.github.io/isurus/playground) · [ทดลองรัน Isurus (ภาษาไทย)](https://__ORG_ISURUSNA__.github.io/isurus/th/playground)**

Change `7` to `12` and press **Run** to see the square change from `49` to `144`. Try **Missing IO permission** to see the compiler catch a capability error. The playground checks code locally and interprets a single-file subset in WebAssembly. No installation required.

> **Docs (EN):** https://__ORG_ISURUSNA__.github.io/isurus/ · **คู่มือภาษาไทย (TH):** https://__ORG_ISURUSNA__.github.io/isurus/th/ · **中文文档 (ZH):** https://__ORG_ISURUSNA__.github.io/isurus/zh/
> [Download v2.8.0](https://github.com/__ORG_ISURUSNA__/isurus/releases/latest) · [Quick Start](https://__ORG_ISURUSNA__.github.io/isurus/getting-started) · [Language Spec](SPEC.md) · [Roadmap](ROADMAP.md) · [AI Agent Skill](.agents/skills/isurus/SKILL.md)

---

## Architecture & 4-Layer Security

<p align="center">
  <img src="assets/diagrams/architecture_pipeline.svg" alt="Isurus v2.8.0 Compiler & Dual-Backend Architecture" width="100%">
</p>

<p align="center">
  <img src="assets/diagrams/security_stack.svg" alt="Isurus Four-Layer Provable Security Stack" width="100%">
</p>

---

## At a Glance

### 1. Scoped Capabilities & Runtime Contracts
```isurus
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

Isurus also includes [ML-KEM-768](SPEC.md#v16-crypto-capabilities) key encapsulation
with OS entropy, secret-typed private keys and shared secrets, and NIST
known-answer tests. The [X-Wing hybrid KEM](SPEC.md#v16-crypto-capabilities)
combines X25519 and ML-KEM-768 using the pinned IETF draft revision `-11`.
Both portable backends are embedded in the compiler.
```isurus
mod vault

pub fn seal_token(password: secret[str], token: str) -> str
    uses [Crypto.Rng]
{
    let salt: bytes[16] = csprng_bytes()
    let nonce: bytes[24] = csprng_bytes()
    let key: secret[bytes[32]] = crypto_kdf(password, salt, 32)
    // XChaCha20-Poly1305 AEAD; wrong keys in honey_decrypt yield plausible decoys
    // Secret locals are automatically wiped on scope exit (isurus_zeroize)
    return honey_encrypt(key, nonce, token)
}
```

### 3. AI-Native, Prompt-Injection Safe & Bounded Autonomy
```isurus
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

Download a prebuilt binary from [GitHub Releases](https://github.com/__ORG_ISURUSNA__/isurus/releases/latest) and add it to your `PATH`, or install via one-line installer, Cargo, Homebrew, or Scoop:

```sh
# One-line installer (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/__ORG_ISURUSNA__/setup-isurus/main/install.sh | sh

# One-line installer (Windows PowerShell)
irm https://raw.githubusercontent.com/__ORG_ISURUSNA__/setup-isurus/main/install.ps1 | iex

# Homebrew (macOS / Linux)
brew install __ORG_ISURUSNA__/tap/isurus

# Scoop (Windows)
scoop bucket add isurus https://github.com/__ORG_ISURUSNA__/scoop-bucket
scoop install isurus/isurus

# Cargo (crates.io)
cargo install --locked isurus
```

- **GitHub Actions CI:** Use [`__ORG_ISURUSNA__/setup-isurus@v1`](https://github.com/__ORG_ISURUSNA__/setup-isurus) to install Isurus with SHA-256 verification and run `isurus check`, `isurus audit --sarif`, or `isurus audit --diff --autonomy-gate`.
- **WinGet (Windows):** Manifest `2.7.0` is available under `packaging/winget/2.7.0/` and verified via CI.
- **C Compiler:** Native builds (`isurus build`, `isurus run`, `isurus test`, `isurus fuzz`) use any local C99 compiler (`cc`, `clang`, `gcc`, `cl`, or `zig cc`). Set `CC` to select one explicitly. Static commands (`isurus check`, `isurus audit`, `isurus fmt`, `isurus context`, `isurus lsp`) require no C compiler.
- **VS Code Extension:** Download the `.vsix` from [GitHub Releases](https://github.com/__ORG_ISURUSNA__/isurus/releases) and see [editors/vscode/README.md](editors/vscode/README.md).

### Quick Start
```sh
isurus --version
isurus init my_app
cd my_app
isurus check --ai
isurus audit
isurus test --ai
isurus run
```

---

## Feature Highlights (`v0.1 – v2.8`)

| Area | Capabilities & Features |
| :--- | :--- |
| **Core Language & Memory** | `i64` (checked arithmetic, exit `106`, explicit `wrapping_*`), `u8`/`byte`, `u32`, `u64`, `f32`, `f64`, shaped `tensor[T, D0, ...]` (static shape checks, matmul/matvec, exit `102` bounds), `bool`, `str`, `bytes[N]`, `struct`, tagged `enum`, exhaustive `match` (`E207`), `opt[T]`/`res[T, E]` + `?`, monomorphized generics, Perceus RC `vec[T]`/`map[K, V]` (in-place reuse + COW), DAG modules (`import`, `pub`), structured concurrency (`scope`/`spawn` + `Send` safety `E215`), living-systems clock (`sleep_ms` via `Clock`), safe C FFI (`extern fn ... uses [FFI]`), `--debug` (`#line` source maps) & `.isr` stack traces |
| **Security & Cryptography** | Transitive & static scoped capabilities (`Net.Https("...")`, `FS.Read("./public/*")`, `E221`), 4-pillar runtime sandbox (`allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`), `isurus.lock` dependency capability budgets (`E214`), `secret[T]` taint tracking (`E216`/`E217`/`E220`), constant-time `ct_eq`, automatic `isurus_zeroize`, `untrusted[T]` (`E223`), raw-`Env` guard (`E222`), `linear struct` (`E219`), `Crypto.Rng` OS CSPRNG, `Crypto.KeyStore`/`Crypto.HardwareKey`, strict C99 RFC 7693 BLAKE2b-256, XChaCha20-Poly1305 AEAD, iterated KDF, hybrid PQC (`crypto_mlkem768_*`, `crypto_xwing_*`, `crypto_mldsa65_*`, `pqc_kem_*`, `pqc_sign`, `pqc_verify`), and `--hardened` zero-oracle builds |
| **Active AI Deception** | `canary[T]` honeytokens (`E224_CANARY_SECRET_MIX`), Honey Encryption (`honey_encrypt`/`honey_decrypt`), `Deception.Alert` (`deception_alert`), `Deception.Tarpit` (`deception_pow_verify`), and compiler-enforced air-gapped lure isolation (`E225_REAL_SECRET_IN_LURE`, `E226_FORBIDDEN_LURE_CAPABILITY`) |
| **Practical Stdlib** | Strict RFC 8259 JSON validation & typed accessors (`json_is_valid`, `json_has_key`, `json_get_str`/`json_get_i64`/`json_get_bool` with full escape/UTF-16 surrogate decoding, `json_array_len`/`json_array_at`), JSON encoders (`json_quote`, `json_encode_bool`, `json_array_build`, `json_object_build`, control-char-safe `json_escape`), `Env`-gated CLI flag parsing (`cli_flag`, `cli_has_flag`), and pure UTC datetime format/parse (`time_format_utc`, `time_parse_utc`) plus `Clock`-gated `clock_now_s`/`clock_now_ns` |
| **AI-Native, ML & Autonomy** | `AI.Infer`, `AI.Embed`, `AI.Tool`, `Human.Approve`; `isurus.toml` `[ai]` policy (`allow_models`, `local_only`, `max_tokens`, `max_steps`, `E227_AI_POLICY_EXCEEDED`); `ai_infer`/`ai_infer_retry` returning `res[untrusted[str], str]`; probabilistic `uncertain[T]` (`uncertain`/`confidence_of`/`settle`, `E248_UNCERTAIN_UNHANDLED`); Capability Ratchet (`E247_CAPABILITY_RATCHET`); deterministic capability-boundary record & replay (`isurus run --record` / `isurus replay`); `ai_embed` + `ml_dot`/`ml_cosine_sim`; native `f32` tensors (`tensor_zeros`, `tensor_fill`, `.matmul`, `.matvec`, `.relu`, `.scale`, `.sum`); `human_approve` & `autonomy_budget_check`; `isurus audit --diff --autonomy-gate`; `isurus context`; `isurus prove`; 12-tool `isurus mcp` server (`isurus_replay`, `isurus_trace_diff`); and `isurus lsp` |

---

## CLI & MCP Tooling

```sh
isurus init [dir]                                             # Scaffold a new Isurus project with isurus.toml
isurus check [--ai] [--manifest isurus.toml] [<file.isr>]          # Type, capability, taint, and policy check
isurus audit [--sarif | --diff [--ai | --autonomy-gate]] ...  # 10% human audit, SARIF 2.1.0, or auto-approval gate
isurus context <file.isr> [<fn_name>]                          # Pack minimal exact signatures/contracts for AI agents
isurus test [--ai] [<file.isr>]                                # Run built-in test_* unit tests
isurus fuzz [--ai] [--iters N] [<file.isr>]                    # Fuzz pre/post contracts for counterexamples
isurus prove [--emit-smt2 | --ai] [--fn <name>] <file.isr>     # Formally prove pure pre/post contracts via SMT-LIB2 / Z3
isurus fmt [--check | --stdout] <file.isr>                     # Canonical formatter
isurus lock [--ai] [--manifest isurus.toml] [--check]           # Resolve/fetch registry + git deps, write/verify isurus.lock
isurus fetch [--ai] [--manifest isurus.toml]                    # Restore locked packages from pinned sources (offline verify)
isurus keygen [--out <file>] [--force]                        # Generate an ML-DSA-65 package signing key
isurus publish [--registry <url-or-dir>] [--entry <path>]     # Write a signed registry record for this package
isurus registry verify [--registry <url-or-dir>] [--require-signature] [--check-sources]  # Validate registry records/signatures
isurus build [--release | --hardened | --debug] [--no-cache] <file.isr>  # Compile native binary via ISO C99 (cached in .isr/cache/)
isurus run [--record <trace.ytrace>] [<file.isr>] [-- <args...>] # Build and execute (optionally record capability trace)
isurus replay <trace.ytrace> [<file.isr>] [-- <args...>]         # Deterministically replay Clock/Rng/AI.Infer offline
isurus emit-c <file.isr>                                       # Print standalone C99 source (embedded runtime)
isurus mcp                                                    # Start stdio JSON-RPC 2.0 MCP server (12 tools)
isurus lsp                                                    # Start Language Server (diagnostics, hover, goto-def, fmt)
```

**Built-in `isurus mcp` Tools (12):** `isurus_check`, `isurus_audit`, `isurus_audit_diff`, `isurus_fuzz`, `isurus_test`, `isurus_fmt`, `isurus_emit_c`, `isurus_run`, `isurus_context_pack`, `isurus_prove`, `isurus_replay`, `isurus_trace_diff`.

**Packages & Incremental Builds:** `isurus.toml` supports path dependencies (`dep = "path/to/dep.isr"`), pinned git dependencies (`dep = { git = "https://host/repo.git", tag = "v1.2.3" }`, or `branch` / `rev`), and registry dependencies (`dep = { version = "^1.2" }`, optional `registry = "<url-or-dir>"`). `isurus lock` resolves transitive registry graphs with pure-Rust SemVer ranges and backtracking (preferring valid lock pins), fetches into `.isr/packages/<name>/<version>` (git deps into `.isr/deps/<name>`), pins exact commits and deterministic `checksum = "sha256:..."` in `isurus.lock` alongside dependency edges and `[dep_caps]` budgets, and works offline from the cache once pinned. `isurus fetch` restores locked packages without consulting the registry index. `isurus lock --check`, `isurus check`, `isurus build`, `isurus run`, and other locked commands verify checksums (`E249_PKG_CHECKSUM_MISMATCH`), and imports resolve declared dependency aliases scoped per package (`E250_PKG_IMPORT_AMBIGUOUS` on local collisions; `E251_PKG_SOLVE_FAILED` on conflicts/cycles). See `registry/README.md` and the seed packages under `packages/`. `isurus build` caches compiled artifacts in `.isr/cache/` keyed by all inputs (sources, registry packages, manifest/lock, policy, flags, target, output path) and skips C compilation on a hit; disable with `--no-cache` or `ISURUS_NO_CACHE=1`.

---

## Verified Benchmarks (`v2.8.0`)

<p align="center">
  <img src="assets/diagrams/benchmarks_v28.svg" alt="Isurus v2.8.0 AI Self-Repair & Dual-Backend Latency Benchmarks" width="100%">
</p>

Full tables: [`docs/benchmark.md`](docs/benchmark.md) · [`docs/CRANELIFT_BENCHMARK.md`](docs/CRANELIFT_BENCHMARK.md) · [`bench/RESULTS.md`](bench/RESULTS.md).

---

## Build from Source & Verify

```sh
cargo build --release
cargo test --release

./target/release/isurus test examples/isurus_healthcheck.isr
./target/release/isurus check --manifest examples/isurus_project/isurus.toml
./target/release/isurus fuzz --iters 500 examples/buggy_contract.isr
```

## Documentation & Roadmap

- **Language Specification:** [SPEC.md](SPEC.md)
- **Roadmap (post-v2.0.0):** [ROADMAP.md](ROADMAP.md) (Hybrid Post-Quantum `ML-KEM`/`ML-DSA`, full `str` Perceus RC, closures/traits, Git/registry package manager, Cranelift backend)
- **AI Agent Guide:** [AGENTS.md](AGENTS.md)
- **Website Docs:** [docs/](docs/) (English) · [docs/th/](docs/th/) (ภาษาไทย)

## __ORG_ISURUSNA_CAP__ Ecosystem

<p align="center">
  <a href="https://github.com/__ORG_ISURUSNA__">
    <img src="https://raw.githubusercontent.com/__ORG_ISURUSNA__/.github/main/profile/assets/ecosystem_map.svg" alt="__ORG_ISURUSNA_CAP__ Ecosystem Architecture" width="100%">
  </a>
</p>

| Repository | Role |
| :--- | :--- |
| **[`__ORG_ISURUSNA__/isurus`](https://github.com/__ORG_ISURUSNA__/isurus)** | Core AI-native (90/10) systems language — zero-dep Rust, ISO C99 + Cranelift JIT, closures/traits, `uses [...]`, PQC, `isurus prove`, 12-tool MCP |
| **[`__ORG_ISURUSNA__/shoal`](https://github.com/__ORG_ISURUSNA__/shoal)** | Deterministic, verifiable ML engine (`uses []` kernels, `pre`/`post` SGD contracts, BLAKE2b-256 checkpoints) |
| **[`__ORG_ISURUSNA__/sonar`](https://github.com/__ORG_ISURUSNA__/sonar)** | Private evolving acoustic dialect (`X-Wing` + `ML-DSA-65` envelopes, Honey Encryption decoys, forward-secrecy ratchet) |
| **[`__ORG_ISURUSNA__/seabox`](https://github.com/__ORG_ISURUSNA__/seabox)** | Living autonomous ML ecosystem (Scout/Healer/Guardian, Dream Mode, Multi-Pod Ocean, Live Aquarium WS) |
| **[`__ORG_ISURUSNA__/glassbox`](https://github.com/__ORG_ISURUSNA__/glassbox)** | AI Prompt Firewall & Honey Deception Lab (`untrusted[str]` taint gates, `secret[str]` canary, `linear AuditReceipt`, Honey Tarpit, X-Ray SVG) |
| **[`__ORG_ISURUSNA__/veil`](https://github.com/__ORG_ISURUSNA__/veil)** | Zero-Oracle Secrets & Lease Broker replacing `.env` (`HardwareKey` sealing, time-bounded `linear` leases, Honey Encryption decoys) |
| **[`__ORG_ISURUSNA__/terrarium`](https://github.com/__ORG_ISURUSNA__/terrarium)** | Living Ecosystem & Conservation Arena (`linear EnergyPacket` conservation, `trait CreatureBrain`, pure capturing closures) |
| **[`__ORG_ISURUSNA__/mycelium`](https://github.com/__ORG_ISURUSNA__/mycelium)** | Zero-Trust Capability-Market Agent Swarm (least-privilege `AgentNode` isolation, `linear TaskToken`, quorum closures) |
| **[`__ORG_ISURUSNA__/amber`](https://github.com/__ORG_ISURUSNA__/amber)** | Deterministic Time-Travel Replay Engine (BLAKE2b `AmberBlock` + `ct_eq`, `linear ReplayTicket`, What-If replay, SVG diff) |

## License

MIT
