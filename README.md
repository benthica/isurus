<p align="center">
  <img src="assets/yant_banner.jpg" alt="Yant — AI-Native Systems Language" width="100%">
</p>

# Yant (`v2.8.0`)

**Yant** is an **AI-native (90/10) systems programming language** with compiler-enforced capability security, audited C99 cryptography, active AI deception, and bounded autonomy — written in **zero-dependency Pure Rust** and compiling to **strict ISO C99** across **Linux, macOS, and Windows**.

**[▶ Run Yant in your browser](https://yantna.github.io/yant/playground) · [ทดลองรัน Yant (ภาษาไทย)](https://yantna.github.io/yant/th/playground)**

Change `7` to `12` and press **Run** to see the square change from `49` to `144`. Try **Missing IO permission** to see the compiler catch a capability error. The playground checks code locally and interprets a single-file subset in WebAssembly. No installation required.

> **Docs (EN):** https://yantna.github.io/yant/ · **คู่มือภาษาไทย (TH):** https://yantna.github.io/yant/th/ · **中文文档 (ZH):** https://yantna.github.io/yant/zh/
> [Download v2.8.0](https://github.com/yantna/yant/releases/latest) · [Quick Start](https://yantna.github.io/yant/getting-started) · [Language Spec](SPEC.md) · [Roadmap](ROADMAP.md) · [AI Agent Skill](.agents/skills/yant/SKILL.md)

---

## Architecture & 4-Layer Security

<p align="center">
  <img src="assets/diagrams/architecture_pipeline.svg" alt="Yant v2.8.0 Compiler & Dual-Backend Architecture" width="100%">
</p>

<p align="center">
  <img src="assets/diagrams/security_stack.svg" alt="Yant Four-Layer Provable Security Stack" width="100%">
</p>

---

## At a Glance

### 1. Scoped Capabilities & Runtime Contracts
```yant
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

Yant also includes [ML-KEM-768](SPEC.md#v16-crypto-capabilities) key encapsulation
with OS entropy, secret-typed private keys and shared secrets, and NIST
known-answer tests. The [X-Wing hybrid KEM](SPEC.md#v16-crypto-capabilities)
combines X25519 and ML-KEM-768 using the pinned IETF draft revision `-11`.
Both portable backends are embedded in the compiler.
```yant
mod vault

pub fn seal_token(password: secret[str], token: str) -> str
    uses [Crypto.Rng]
{
    let salt: bytes[16] = csprng_bytes()
    let nonce: bytes[24] = csprng_bytes()
    let key: secret[bytes[32]] = crypto_kdf(password, salt, 32)
    // XChaCha20-Poly1305 AEAD; wrong keys in honey_decrypt yield plausible decoys
    // Secret locals are automatically wiped on scope exit (yant_zeroize)
    return honey_encrypt(key, nonce, token)
}
```

### 3. AI-Native, Prompt-Injection Safe & Bounded Autonomy
```yant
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

Download a prebuilt binary from [GitHub Releases](https://github.com/yantna/yant/releases/latest) and add it to your `PATH`, or install via one-line installer, Cargo, Homebrew, or Scoop:

```sh
# One-line installer (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/yantna/setup-yant/main/install.sh | sh

# One-line installer (Windows PowerShell)
irm https://raw.githubusercontent.com/yantna/setup-yant/main/install.ps1 | iex

# Homebrew (macOS / Linux)
brew install yantna/tap/yant

# Scoop (Windows)
scoop bucket add yant https://github.com/yantna/scoop-bucket
scoop install yant/yant

# Cargo (crates.io)
cargo install --locked yant-lang
```

- **GitHub Actions CI:** Use [`yantna/setup-yant@v1`](https://github.com/yantna/setup-yant) to install Yant with SHA-256 verification and run `yant check`, `yant audit --sarif`, or `yant audit --diff --autonomy-gate`.
- **WinGet (Windows):** Manifest `2.7.0` is available under `packaging/winget/2.7.0/` and verified via CI.
- **C Compiler:** Native builds (`yant build`, `yant run`, `yant test`, `yant fuzz`) use any local C99 compiler (`cc`, `clang`, `gcc`, `cl`, or `zig cc`). Set `CC` to select one explicitly. Static commands (`yant check`, `yant audit`, `yant fmt`, `yant context`, `yant lsp`) require no C compiler.
- **VS Code Extension:** Download the `.vsix` from [GitHub Releases](https://github.com/yantna/yant/releases) and see [editors/vscode/README.md](editors/vscode/README.md).

### Quick Start
```sh
yant --version
yant init my_app
cd my_app
yant check --ai
yant audit
yant test --ai
yant run
```

---

## Feature Highlights (`v0.1 – v2.8`)

| Area | Capabilities & Features |
| :--- | :--- |
| **Core Language & Memory** | `i64` (checked arithmetic, exit `106`, explicit `wrapping_*`), `u8`/`byte`, `u32`, `u64`, `f32`, `f64`, shaped `tensor[T, D0, ...]` (static shape checks, matmul/matvec, exit `102` bounds), `bool`, `str`, `bytes[N]`, `struct`, tagged `enum`, exhaustive `match` (`E207`), `opt[T]`/`res[T, E]` + `?`, monomorphized generics, Perceus RC `vec[T]`/`map[K, V]` (in-place reuse + COW), DAG modules (`import`, `pub`), structured concurrency (`scope`/`spawn` + `Send` safety `E215`), living-systems clock (`sleep_ms` via `Clock`), safe C FFI (`extern fn ... uses [FFI]`), `--debug` (`#line` source maps) & `.yant` stack traces |
| **Security & Cryptography** | Transitive & static scoped capabilities (`Net.Https("...")`, `FS.Read("./public/*")`, `E221`), 4-pillar runtime sandbox (`allow_hosts`, `allow_paths`, `allow_cmds`, `allow_env`), `yant.lock` dependency capability budgets (`E214`), `secret[T]` taint tracking (`E216`/`E217`/`E220`), constant-time `ct_eq`, automatic `yant_zeroize`, `untrusted[T]` (`E223`), raw-`Env` guard (`E222`), `linear struct` (`E219`), `Crypto.Rng` OS CSPRNG, `Crypto.KeyStore`/`Crypto.HardwareKey`, strict C99 RFC 7693 BLAKE2b-256, XChaCha20-Poly1305 AEAD, iterated KDF, hybrid PQC (`crypto_mlkem768_*`, `crypto_xwing_*`, `crypto_mldsa65_*`, `pqc_kem_*`, `pqc_sign`, `pqc_verify`), and `--hardened` zero-oracle builds |
| **Active AI Deception** | `canary[T]` honeytokens (`E224_CANARY_SECRET_MIX`), Honey Encryption (`honey_encrypt`/`honey_decrypt`), `Deception.Alert` (`deception_alert`), `Deception.Tarpit` (`deception_pow_verify`), and compiler-enforced air-gapped lure isolation (`E225_REAL_SECRET_IN_LURE`, `E226_FORBIDDEN_LURE_CAPABILITY`) |
| **Practical Stdlib** | Strict RFC 8259 JSON validation & typed accessors (`json_is_valid`, `json_has_key`, `json_get_str`/`json_get_i64`/`json_get_bool` with full escape/UTF-16 surrogate decoding, `json_array_len`/`json_array_at`), JSON encoders (`json_quote`, `json_encode_bool`, `json_array_build`, `json_object_build`, control-char-safe `json_escape`), `Env`-gated CLI flag parsing (`cli_flag`, `cli_has_flag`), and pure UTC datetime format/parse (`time_format_utc`, `time_parse_utc`) plus `Clock`-gated `clock_now_s`/`clock_now_ns` |
| **AI-Native, ML & Autonomy** | `AI.Infer`, `AI.Embed`, `AI.Tool`, `Human.Approve`; `yant.toml` `[ai]` policy (`allow_models`, `local_only`, `max_tokens`, `max_steps`, `E227_AI_POLICY_EXCEEDED`); `ai_infer`/`ai_infer_retry` returning `res[untrusted[str], str]`; probabilistic `uncertain[T]` (`uncertain`/`confidence_of`/`settle`, `E248_UNCERTAIN_UNHANDLED`); Capability Ratchet (`E247_CAPABILITY_RATCHET`); deterministic capability-boundary record & replay (`yant run --record` / `yant replay`); `ai_embed` + `ml_dot`/`ml_cosine_sim`; native `f32` tensors (`tensor_zeros`, `tensor_fill`, `.matmul`, `.matvec`, `.relu`, `.scale`, `.sum`); `human_approve` & `autonomy_budget_check`; `yant audit --diff --autonomy-gate`; `yant context`; `yant prove`; 12-tool `yant mcp` server (`yant_replay`, `yant_trace_diff`); and `yant lsp` |

---

## CLI & MCP Tooling

```sh
yant init [dir]                                             # Scaffold a new Yant project with yant.toml
yant check [--ai] [--manifest yant.toml] [<file.yant>]          # Type, capability, taint, and policy check
yant audit [--sarif | --diff [--ai | --autonomy-gate]] ...  # 10% human audit, SARIF 2.1.0, or auto-approval gate
yant context <file.yant> [<fn_name>]                          # Pack minimal exact signatures/contracts for AI agents
yant test [--ai] [<file.yant>]                                # Run built-in test_* unit tests
yant fuzz [--ai] [--iters N] [<file.yant>]                    # Fuzz pre/post contracts for counterexamples
yant prove [--emit-smt2 | --ai] [--fn <name>] <file.yant>     # Formally prove pure pre/post contracts via SMT-LIB2 / Z3
yant fmt [--check | --stdout] <file.yant>                     # Canonical formatter
yant lock [--ai] [--manifest yant.toml] [--check]           # Resolve/fetch registry + git deps, write/verify yant.lock
yant fetch [--ai] [--manifest yant.toml]                    # Restore locked packages from pinned sources (offline verify)
yant keygen [--out <file>] [--force]                        # Generate an ML-DSA-65 package signing key
yant publish [--registry <url-or-dir>] [--entry <path>]     # Write a signed registry record for this package
yant registry verify [--registry <url-or-dir>] [--require-signature] [--check-sources]  # Validate registry records/signatures
yant build [--release | --hardened | --debug] [--no-cache] <file.yant>  # Compile native binary via ISO C99 (cached in .yant/cache/)
yant run [--record <trace.ytrace>] [<file.yant>] [-- <args...>] # Build and execute (optionally record capability trace)
yant replay <trace.ytrace> [<file.yant>] [-- <args...>]         # Deterministically replay Clock/Rng/AI.Infer offline
yant emit-c <file.yant>                                       # Print standalone C99 source (embedded runtime)
yant mcp                                                    # Start stdio JSON-RPC 2.0 MCP server (12 tools)
yant lsp                                                    # Start Language Server (diagnostics, hover, goto-def, fmt)
```

**Built-in `yant mcp` Tools (12):** `yant_check`, `yant_audit`, `yant_audit_diff`, `yant_fuzz`, `yant_test`, `yant_fmt`, `yant_emit_c`, `yant_run`, `yant_context_pack`, `yant_prove`, `yant_replay`, `yant_trace_diff`.

**Packages & Incremental Builds:** `yant.toml` supports path dependencies (`dep = "path/to/dep.yant"`), pinned git dependencies (`dep = { git = "https://host/repo.git", tag = "v1.2.3" }`, or `branch` / `rev`), and registry dependencies (`dep = { version = "^1.2" }`, optional `registry = "<url-or-dir>"`). `yant lock` resolves transitive registry graphs with pure-Rust SemVer ranges and backtracking (preferring valid lock pins), fetches into `.yant/packages/<name>/<version>` (git deps into `.yant/deps/<name>`), pins exact commits and deterministic `checksum = "sha256:..."` in `yant.lock` alongside dependency edges and `[dep_caps]` budgets, and works offline from the cache once pinned. `yant fetch` restores locked packages without consulting the registry index. `yant lock --check`, `yant check`, `yant build`, `yant run`, and other locked commands verify checksums (`E249_PKG_CHECKSUM_MISMATCH`), and imports resolve declared dependency aliases scoped per package (`E250_PKG_IMPORT_AMBIGUOUS` on local collisions; `E251_PKG_SOLVE_FAILED` on conflicts/cycles). See `registry/README.md` and the seed packages under `packages/`. `yant build` caches compiled artifacts in `.yant/cache/` keyed by all inputs (sources, registry packages, manifest/lock, policy, flags, target, output path) and skips C compilation on a hit; disable with `--no-cache` or `YANT_NO_CACHE=1`.

---

## Verified Benchmarks (`v2.8.0`)

<p align="center">
  <img src="assets/diagrams/benchmarks_v28.svg" alt="Yant v2.8.0 AI Self-Repair & Dual-Backend Latency Benchmarks" width="100%">
</p>

Full tables: [`docs/benchmark.md`](docs/benchmark.md) · [`docs/CRANELIFT_BENCHMARK.md`](docs/CRANELIFT_BENCHMARK.md) · [`bench/RESULTS.md`](bench/RESULTS.md).

---

## Build from Source & Verify

```sh
cargo build --release
cargo test --release

./target/release/yant test examples/yant_healthcheck.yant
./target/release/yant check --manifest examples/yant_project/yant.toml
./target/release/yant fuzz --iters 500 examples/buggy_contract.yant
```

## Documentation & Roadmap

- **Language Specification:** [SPEC.md](SPEC.md)
- **Roadmap (post-v2.0.0):** [ROADMAP.md](ROADMAP.md) (Hybrid Post-Quantum `ML-KEM`/`ML-DSA`, full `str` Perceus RC, closures/traits, Git/registry package manager, Cranelift backend)
- **AI Agent Guide:** [AGENTS.md](AGENTS.md)
- **Website Docs:** [docs/](docs/) (English) · [docs/th/](docs/th/) (ภาษาไทย)

## Yantna Ecosystem

<p align="center">
  <a href="https://github.com/yantna">
    <img src="https://raw.githubusercontent.com/yantna/.github/main/profile/assets/ecosystem_map.svg" alt="Yantna Ecosystem Architecture" width="100%">
  </a>
</p>

| Repository | Role |
| :--- | :--- |
| **[`yantna/yant`](https://github.com/yantna/yant)** | Core AI-native (90/10) systems language — zero-dep Rust, ISO C99 + Cranelift JIT, closures/traits, `uses [...]`, PQC, `yant prove`, 12-tool MCP |
| **[`yantna/kala`](https://github.com/yantna/kala)** | Deterministic, verifiable ML engine (`uses []` kernels, `pre`/`post` SGD contracts, BLAKE2b-256 checkpoints) |
| **[`yantna/sonar`](https://github.com/yantna/sonar)** | Private evolving acoustic dialect (`X-Wing` + `ML-DSA-65` envelopes, Honey Encryption decoys, forward-secrecy ratchet) |
| **[`yantna/seabox`](https://github.com/yantna/seabox)** | Living autonomous ML ecosystem (Scout/Healer/Guardian, Dream Mode, Multi-Pod Ocean, Live Aquarium WS) |
| **[`yantna/glassbox`](https://github.com/yantna/glassbox)** | AI Prompt Firewall & Honey Deception Lab (`untrusted[str]` taint gates, `secret[str]` canary, `linear AuditReceipt`, Honey Tarpit, X-Ray SVG) |
| **[`yantna/veil`](https://github.com/yantna/veil)** | Zero-Oracle Secrets & Lease Broker replacing `.env` (`HardwareKey` sealing, time-bounded `linear` leases, Honey Encryption decoys) |
| **[`yantna/terrarium`](https://github.com/yantna/terrarium)** | Living Ecosystem & Conservation Arena (`linear EnergyPacket` conservation, `trait CreatureBrain`, pure capturing closures) |
| **[`yantna/mycelium`](https://github.com/yantna/mycelium)** | Zero-Trust Capability-Market Agent Swarm (least-privilege `AgentNode` isolation, `linear TaskToken`, quorum closures) |
| **[`yantna/amber`](https://github.com/yantna/amber)** | Deterministic Time-Travel Replay Engine (BLAKE2b `AmberBlock` + `ct_eq`, `linear ReplayTicket`, What-If replay, SVG diff) |

## License

MIT
