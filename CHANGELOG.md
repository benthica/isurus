# Changelog

All notable changes to `isurus` (`isurus`) are documented here.
For the full historical changelog across earlier releases, see [`docs/changelog.md`](docs/changelog.md).

## [Unreleased]

### Added
- Channel timeout and cancellation-aware operations (`chan_send_timeout`, `chan_recv_timeout`, `chan_send_cancel`, `chan_recv_cancel`) with type-checked `i64` timeout/cancel handles across Linux, macOS, and Windows (`tests/async_channels.rs`).
- Loop invariants now support multiple clauses per loop (`invariant A invariant B` or comma-separated), and `isurus prove` emits inductive SMT-LIB2 obligations (`base_case`, `inductive_step`, `exit_condition`) for `for` range loops (`a..b` / `a..=b`) in addition to `while` loops (`tests/prove_for_range.rs`).
- Web backend packages: `packages/sse` (RFC-compatible SSE formatter/parser with limits and header-injection rejection, 10/10 tests), `packages/multipart` (zero-capability multipart/form-data parser with boundary validation, limits, and traversal rejection, 7/7 tests), and `packages/session_manage` (HMAC-signed session tokens, expiry/skew checks, rotation, CSPRNG session IDs, and hardened `__Host-` cookie helpers, 7/7 tests).
- Seeded `prop_*` property tests in `isurus test` (`--seeds N`, default 64) and deterministic `isr1_` replay tokens (`--seed` accepts decimal, `0x` hex, or a replay token) shared with `isurus fuzz`; failures shrink to a minimal counterexample, `isurus fuzz --ai` reports its replay seed, and the `isurus test`/`isurus_fuzz` MCP tools accept `seed` (and `isurus_test` accepts `seeds`).
- `isurus attest <file.isr>` emits a deterministic `isurus.attest/v1` document recording the source SHA-256, compiler version, capabilities, `ffi_scopes`, and counts of functions, contracts, properties, invariants, secret boundaries and `declassify` sites; `--key <file>` (or `ISURUS_SIGNING_KEY`) appends an ML-DSA-65 signature, `--out <file>` writes the document, and `--ai` prints JSON. `isurus attest --verify <file.attest> [<file.isr>] [--allow-unsigned]` verifies the schema, signature, and optional source digest, and MCP exposes `isurus_attest`.
- `for .. in` loops (`01b759b`, `tests/for_in_ergonomics.rs`): exclusive (`a..b`) and inclusive (`a..=b`) `i64` ranges (with overflow-safe `i64::MAX..=i64::MAX`), `for (k, v) in map` / `for k in map` iteration, and `for b in bytes[N]` byte iteration, all supporting `break` and `continue`.
- `f"..."` string interpolation (`0378d4a`, `tests/fstring_interpolation.rs`): supports `{expr}` interpolation for `str`, `i64`, `u8`, `u32`, `u64`, `f32`, `f64`, and `bool`, literal `{{`/`}}` brace escapes, and nested quotes/`f"..."` strings; rejects `secret[T]` with `E216_SECRET_LEAK`, unsupported types (including `untrusted[T]`) with `E202_TYPE_MISMATCH`, and non-literal `f"..."` in `#[no_heap]` with `E262_NO_HEAP_VIOLATION`.
- Expanded `#[derive(Json)]` (`5965cd1`, `tests/derive_json.rs`): supports `enum` declarations (unit variants as JSON strings and single-payload variants as single-key objects), unsigned integers (`u8`, `u32`, `u64`) with strict range/token checks, `f32`, `opt[T]`, `vec[T]`, and `map[str, V]` fields.
- `examples/v33_ergonomics_serde.isr`: showcase combining `for .. in`, `f"..."` interpolation, and expanded `#[derive(Json)]`.
- Packages `jsonrpc`, `yaml`, `md` and `diff`. None needs a capability.
- `examples/agent_tools`: a tool server that does no damage when an agent obeys a poisoned document.
- `examples/mcp_gateway`: a deployable stdio MCP gateway (`initialize`, `tools/list`, `tools/call`, `ping`) gated by `[policy] deny`, `allow_paths`, `untrusted[T]` → `validate_call`, autonomy step budget, and per-call `AUDIT` output; extends `agent_tools` and `mcp_firewall` (`test_mcp_gateway.isr` 5/5, negative `bad_proc_tool.isr` rejected with `E210`).
- `docs/package-tiers.md`: Stable / Evolving / Experimental package inventory and promotion gates, pre-registering `raft`, `kafka`, and `quic` as Tier 3 Experimental until real downstream adoption and full cross-OS CI exist.
- `bench/compiler_fuzz.py`: deterministic valid-program fuzzer focused on `vec`/`map`/`str`, closures and `spawn`, comparing `--debug` vs `--release`, running emitted C under ASan/UBSan/TSan, and checking `--backend auto` vs `--backend c99` stdout parity; wired into `ci.yml` `compiler-fuzz` job.
- Cranelift/YDIR companion (`tools/isurus-cranelift/`): fixed `map` snapshot value semantics (`isurus_rt_map_clone`) uncovered by expanded `tests/backend_parity.rs` (14/14); added `docs/backend-promotion.md` tracking the six gates, `bench/backend_compare.py` evidence harness, and cross-OS companion build in CI. Root `Cargo.toml` remains zero-dependency; C99 stays authoritative.
- `bench/cross_lang_bench.py`: configurable multi-language benchmark (`--langs`, Go/C++ support, cross-OS binary naming), with matched 5-workload fixtures for Isurus/C99/Rust/Go/C++.

### Fixed
- `isurus fmt` removed parentheses that change the meaning of an expression, such as `a && (b || c)` and `x - (y - z)`. Contract messages and `isurus doc` had the same problem.
- `isurus fmt` silently deleted comments, closure bodies, traits and impls. It now leaves such a file unchanged and exits with 1. The MCP tool `isurus_fmt` returns an error, and the language server returns no edits.
- `isurus test` printed `failed=0` when a test stopped the whole process. It now reports that test as failed and counts the tests that did not run.

Post-`v3.2.0` changes on `main` (`c738dd4..f13342a`, PRs #146–#166):

### Waves G–S (PRs #154–#166)
- **Wave S (PR #166, `f13342a`)**: fixed generic struct `#[derive(Json)]` ordering bug (`tests/derive_json.rs` 10/10, 0 ignored), added `isurus_jwt_verify_hs256` (`tests/test_jwt_hs256.c` 26/26 ASan+UBSan), verified Ed25519 JWT on vendored `monocypher` (`tests/test_jwt_ed25519.c` 17/17 ASan+UBSan), added `ISURUS_HTTP_MAX_HEADERS` + `isurus_http_has_cl_te_conflict` (`tests/test_http_cl_te.c`), added thread-safe `isurus_cancel_token` (`tests/test_cancel_token.c`), added `tests/test_reactor_mod.c` (31/31), wired Wave R C99 tests into CI, recorded `docs/audits/phase_d13_wave_r_bench.md`, and updated `SPEC.md` and `ROADMAP.md`.
- **Wave R (PR #165, `e59fa2f`)**: added `MSG_NOSIGNAL` in reactor send helpers, RFC 2104 `isurus_hmac_sha256` (5/5 RFC 4231), strict unpadded RFC 4648 `isurus_base64url_{encode,decode}`, `isurus_reactor_mod`, `isurus_mono_ms`/`isurus_deadline_expired`, `tests/derive_json.rs` (9/9 + 1 ignored generic bug), `tests/test_derive_json_fuzz.c` (173/173, 1,000 PRNG inputs), `ISURUS_DEFINE_OPT_RC`/`ISURUS_DEFINE_RES_RC` emit, `v32_rest_api.c` dead-section cut (-1,200 lines / -17.4% bytes), and single-pass `isurus update --fail-on-escalation`.
- **Wave Q (PR #164, `87aa647`)**: shipped `#[derive(Json)]` MVP E2E (`src/checker.rs` + `src/codegen_c.rs`, 0 warnings), fixed `isurus update --fail-on-escalation` lockfile safety (`tests/pkg_ux_cli.rs` 7/7), added opt-in `ISURUS_DEFINE_OPT_RC`/`ISURUS_DEFINE_RES_RC` macros, added fast CI lint guards (~0.026s), added `packaging/homebrew/` starter, and saved JWT/HTTP2/concurrency/`v32`-bloat audit plans.
- **Wave P (PR #163, `cdd0c84`)**: added `ItemAttrs` + `StructDecl::derives` in `src/ast.rs`/`src/parser.rs`, added `tests/pkg_ux_cli.rs` (7/7), fixed `src/prove.rs` unbound-var fallback, added Windows zip support to `install.sh` and `setup-isurus`, recorded `docs/audits/phase_d13_wave_o_bench.md` (`str_heavy` -41.3%), upgraded `editors/vscode/` grammar/config, and synced `AGENTS.md`, `STABILITY.md`, `CHANGELOG.md`, and `ROADMAP.md`.
- **Wave O (PR #162, `628b1b5`)**: wired `add`/`update`/`remove` CLI (0 warnings), lockfile tests (8/8), OS-aware FFI `verify.sh`, CI reactor step, `prove` `eval_block_return` if-merge, `README.md` `v3.2.0` sync, tree-sitter / `setup-isurus` starters, and rt-cache & JSON-derive specs.
- **Wave N (PR #161, `ef4b624`)**: HTTP fuzz 101/101 + CI, relock `kv_wal` (40/40 SBOM), manifest/lockfile pkg-UX foundation, dev `-O1`, `prove` if-merge, `STABILITY.md`, `install.sh`, and cross-OS CI audit.
- **Wave M (PR #160, `2f4ea86`)**: fixed 9 HTTP/JSON bugs + `%25` double-encoding, gated stdlib wrappers (-56% C size), wired `password_policy`, `prove` axioms, SBOM tree-hash, `SPEC.md` cleanup, and CI updates.
- **Wave L (PR #159, `1380440`)**: `policy_new` rename, `sbom_manifest` kit wiring, CI Wave K, `SPEC.md` error codes, strbuf fuzz, `gen_sbom`, and Phase C/D audits.
- **Wave K (PR #158, `9c3b5a6`)**: renamed `ValidationResult`, CI Wave J, 7 AppSec 0-cap packages, and `appsec_pipeline_kit`.
- **Wave J (PR #157, `a59a1ea`)**: `E263` loader tests, CI Wave I, 7 AppSec 0-cap packages, and `defense_in_depth_kit`.
- **Wave I (PR #156, `ae37681`)**: added `E263_SYMBOL_CONFLICT` diagnostic in `src/loader.rs` (preserving diamond deduplication), updated `.github/workflows/ci.yml` for Wave H packages and `examples/http_conditional_kit`, added 7 pure 0-cap packages (`oauth_scope`, `audit_event`, `ip_cidr`, `url_ssrf_guard`, `json_patch_guard`, `graphql_guard`, `sbom_manifest`), and `examples/zero_trust_edge_kit`.
- **Wave H (PR #155, `e52ba01`)**: fixed `ISURUS_NOOP_RC` use-after-free for `vec[Struct]` and `map[K,V]` with `str`/RC fields in `src/codegen_c.rs`, updated CI for Wave G and `examples/api_web_edge_kit`, renamed colliding `ParseResult` structs (`EtagParseResult`, `CacheControlParseResult`, `RangeParseResult`), added 7 pure 0-cap packages (`http_date`, `csrf_policy`, `circuit_breaker`, `structured_log`, `http_forwarded`, `mime_sniff`, `tenant_isolation`), and `examples/http_conditional_kit`.
- **Wave G (PR #154, `78806b1`)**: fixed all 7 semantic edge cases in `isurus_raw_json_get` (`test_json_get_fuzz` 2055/2055 pass, 0 findings), fixed C99 codegen ordering for structs containing `vec[T]` fields (renamed `CodegenC` -> `CGen`), updated CI for Wave F, `security_gateway_kit`, and `test_json_get_fuzz` (ASan+UBSan), added 6 pure 0-cap packages (`http_etag`, `content_negotiation`, `http_cache_control`, `jwt_policy`, `http_range`, `health_probe`), and `examples/api_web_edge_kit`.

### Phases A–F & Post-Tag Ecosystem/CI (PRs #146–#153)
- **Phase F (PR #153, `97a172d`)**: wired fused JSON helpers (`json_raw_field_{raw,str,i64,bool}`, `json_raw_object_{1,2,3}`) and `strbuf` JSON helpers (`strbuf_{reset,reserve,push_i64,push_json_str,finish_own}`) into checker, `codegen_c`, `no_heap`, and `json_codec`; wired pure `i64` two-branch `isurus_i64_select` into `Stmt::If` codegen; added `bench/http_baselines/isurus_server_reactor_v2.isr` (8,785 req/s keep-alive, 140 KiB RSS) and `REACTOR_V2_REPORT.md`; added `tests/test_json_get_fuzz.c` (ASan+UBSan, 2,048/2,048 pass); added 4 pure 0-cap packages (`url_query`, `cookie_policy`, `pagination`, `retry_budget`) and `examples/security_gateway_kit`.
- **Phase E (PR #152, `1345cfb`)**: JSON `strbuf` 1.00x C99 parity, nested `json_get` fix, keep-alive 9,178 rps, reactor status API, `i64_select`, and 4 security packages.
- **Phase D (PR #151, `ee96a77`)**: JSON 3.81x/7.3x-RSS fast path, `arena_reset` TLS fix, reactor 6,051 rps, HTTP keep-alive, and 4 Phase B packages.
- **Phase A (PR #150, `fba37a8`)**: `str_len` 2.79x, codegen toposort, 9 pure DB/Redis packages, hardened SQLite/PG shims, and HTTP bench.
- **Roadmap (PR #149, `9668a3f`)**: added 20-item post-`v3.2.0` main-product readiness roadmap (`ROADMAP.md`).
- **Cap-diff & CI (PR #148, `6036b92`)**: added `--old-record`/`--new-record` support to `isurus cap-diff` and live Postgres/SQLite CI job.
- **HTTP client & CI (PR #147, `a667fd0`)**: added pure `http_client` package, loop invariant proof fixture, and full backend CI.
- **Ecosystem (PR #146, `0168c0c`)**: added `env_config`, `openapi`, `api_service_kit` (Docker/Caddy), and WinGet `3.2.0` manifests (`packaging/winget/3.2.0/`).

## [v3.2.0] - 2026-12-23

Tag `v3.2.0` @ `c738dd4` (shallow clone; commits prior to `f7663be` are not present in this repository's git history).

### Changed
- **Release bump (PR #145, `c738dd4`)**: bumped Isurus crate (`Cargo.toml`, `Cargo.lock`) and VS Code extension (`editors/vscode/package.json`, `editors/vscode/package-lock.json`) to `3.2.0`; added `invariant` syntax highlighting in `editors/vscode/syntaxes/isurus.tmLanguage.json`.
- **Included base commit (PR #144, `f7663be`, grafted)**: fast `str_len` + pre-seeded `range_opt`, `obs_log` & `db_migrate` packages, and `cap-diff` CLI.

## [v3.1.2]
- _Release date and commit history not available in this shallow clone (no `v3.1.2` tag; commits prior to `f7663be` are omitted)._ WinGet manifests exist under `packaging/winget/3.1.2/`.

## [v3.1.1]
- _Release date and commit history not available in this shallow clone (no `v3.1.1` tag; commits prior to `f7663be` are omitted)._ Referenced by `bench/results_v311.json`.

## [v3.1.0]
- _Release date and commit history not available in this shallow clone (no `v3.1.0` tag; commits prior to `f7663be` are omitted)._

## [v3.0.0]
- _Release date and commit history not available in this shallow clone (no `v3.0.0` tag; commits prior to `f7663be` are omitted)._ WinGet manifests exist under `packaging/winget/3.0.0/`; `ROADMAP.md` records baseline `v3.0.0` @ `fb228c4`.

## [v2.8.0] - 2026-12-23

Release notes: [`docs/RELEASE_NOTES_v2.8.0.md`](docs/RELEASE_NOTES_v2.8.0.md)

### Added (Wave 2 — PR #111, `68204bb`)
- **Signed package revocation (`isurus yank`)**: ML-DSA-65 signed, immutable sibling `<version>.yank` records bound to `record_sha256` and the original schema-2+ publisher key (`src/publish.rs`, `src/registry.rs`, `src/lockfile.rs`, `src/resolver.rs`).
- **Yanked lockfile warnings (`W252_PKG_YANKED`)**: `isurus audit` detects yanked dependencies in `isurus.lock` and emits SARIF `"level":"warning"` diagnostics (`src/audit.rs`).
- **Cache garbage collection (`isurus cache gc`)**: `--max-mb`, `--max-age-days`, `--dry-run`, `--manifest` with atomic `.gc.lock`, `.use-<pid>` lease markers, `.atime/` tracking, `*.isr_hash` sidecar protection, deterministic `(last_used_secs, fingerprint)` eviction, and stale marker reaping (`src/cache.rs`).
- **Backend routing (`isurus run --backend <auto|cranelift|c99>`)**: routes runs through `isurus-cranelift` when available with C99 fallback/enforcement and checks for C99-only flags (`--hardened`, `--target`, `--record`).
- **Target matrix builds (`isurus build --targets <a,b,c>`)**: builds multiple target triples and writes `SHA256SUMS` atomically (`src/main.rs`).
- **Stdlib encoders & route params**: `csv_encode_field`, `csv_encode_row`, `toml_encode_kv`, and `http_route_param` (`src/checker.rs`, `src/codegen_c.rs`, `runtime/isurus_rt.h`).

### Security & Hardening (Wave 2 — PR #111, `68204bb`)
- Added `isurus_path_has_parent_segment`, `isurus_http_path_has_traversal` (including percent-encoded traversal checks), strict UTF-8 decoding for route parameters, `ISURUS_HWKEY_STRICT_HW`, and overflow-checked `isurus_str_format_i64` in `runtime/isurus_rt.h`.

### Added & Fixed (PR #109, `493105b`)
- **Hardened C99 builds (`--hardened`)**: target/compiler-aware PIE, Full RELRO, NX stack, stack canary, `_FORTIFY_SOURCE=3` (`=2` fallback), CET/BTI, `-fzero-call-used-regs=used-gpr`, and opt-in Clang CFI (`ISURUS_ENABLE_CFI=1`), preserving `check_native_min_cc` (`E255_NATIVE_CC_UNSUPPORTED`).
- **Hybrid PQC signatures**: `Ed25519 + ML-DSA-65` (`runtime/isurus_hybrid_sig.h`, `runtime/isurus_hybrid_sig_core.h`, `tests/hybrid_sig.rs`).
- **Unix `hwkey` probes**: `macos_keychain`, `tpm2_tss2`, and `secret_tool` probes with thread-local error buffers and fail-closed `E245_HWKEY_BACKEND_UNAVAILABLE`.
- **Deception runtime**: SHA-256 PoW (`isurus_deception_pow_*`) and bounded tarpit helper; GCC 15 `-Werror=unterminated-string-initialization` fix for `isurus-pow-v1` tag.
- **FFI, TCC & YDIR v1**: scoped `FFI("<id>")` capability, `src/native_spec.rs` (`E254_INVALID_NATIVE_SPEC`), `CompilerKind::Tcc` (`src/cc.rs`), `src/codegen_ydir.rs`, and standalone `tools/isurus-cranelift/` with direct YDIR v1 evaluator (`--run`).
- **Language & compiler**: `\xNN` ASCII hex escapes (`E101_LEX_ERROR`), `continue`/`break` (`E252`/`E253`), arbitrary-depth RC-safe `Stmt::FieldAssign`, integer literal `match` patterns, `--debug` `#line` directives, and SIMD/string-replace optimizations.
- **Perceus RC & memory safety**: struct RC helpers (`isurus_struct_<Name>_inc/_dec`), Group-2 `isurus_rt.h` leak fixes, `isurus_str_own` wrappers at Isurus-facing boundaries, immortal static string RC elision, struct field collection handle write-back, and releasing owned temp `str` args in `print()`.
- **CLI/UX**: reject unknown flags in `emit-c` and top-level, clearer struct comma diagnostic, `vec.at` hint, and octal-escaping control bytes in `c_escape`.

## [v2.7.0]
- See [`docs/changelog.md#v270`](docs/changelog.md#v270) for v2.7.0 and earlier release history.
