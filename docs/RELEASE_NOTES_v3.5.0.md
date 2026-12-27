# Isurus v3.5.0 Release Notes

- **Release Tag:** `v3.5.0`
- **Date:** 2026-12-27
- **Commit:** `ff022ba` (plus packaging/Dockerfile sync PR #243)
- **GitHub Release:** https://github.com/benthica/isurus/releases/tag/v3.5.0
- **Signed OCI Image:** `ghcr.io/benthica/isurus` (keyless Cosign OIDC + SLSA Build Provenance)

## Highlights

- **Stdlib Stability Milestone (`102/115` stable packages):** Promoted Waves 1–3 across HTTP/AppSec guards, DB utilities, Redis/OTLP/NATS/S3 infrastructure clients, gRPC, OAuth2/OIDC, OpenAPI, SQL query/migration, and pure-Isurus service stacks (PRs #226, #231–#234, #237). Verified by `scripts/check_package_tiers.py` (`102 stable, 13 experimental; 18 runtime/product surfaces`).
- **LSP, DAP, VS Code & Tree-sitter IDE Upgrades:** Added UTF-16 safety, `signatureHelp`, `references`, `rename`, `workspace/symbol`, `semanticTokens/full`, `uses [...]` capability completion, v3.4 snake_case hints, monotonic DAP breakpoints with variable-ref cleanup, VS Code v3.5.0 grammar/formatter gating, and expanded Tree-sitter attribute parsing (PRs #235, #236).
- **Cross-Platform Parity:** Hardened Win32 Job Object + `SetProcessMitigationPolicy` + cross-OS fail-closed `isurus_sandbox_check_fs_path()`, and added WASI Preview 2 (`wasi@0.2.0`) Component Model `.wit` emitter (`emit_wasi_p2_wit`) (PR #238).
- **Static Musl Builds, Distroless Containers & Signed OCI:** Added `--static` musl linking (`-static-pie`/`-static`), `--debug`-gated `#line` directives + `--keep-c`, `deploy/Dockerfile` on `gcr.io/distroless/static-debian12:nonroot`, and `.github/workflows/oci-release.yml` (PRs #229, #230, #241, #243).
- **Testing, Continuous Fuzzing & Security Audit Readiness:** Added C99 ASan/UBSan/TSan harnesses (`scripts/run_sanitizers.sh`), live loopback TCP wire-protocol integration tests (NATS Core, S3 SigV4, OTLP/HTTP, Redis RESP3), configurable 24h soak harness (`scripts/run_soak_24h.sh`), OSS-Fuzz packaging (`fuzz/oss-fuzz/`), `docs/SECURITY_AUDIT_SCOPE.md`, and `docs/INTERNAL_SECURITY_AUDIT_REPORT.md` (PRs #228, #239, #240).

## Security & Fixes

- Enforced caller `uses [...]` capability checks on `Type::Fn` callbacks across all 12 `vec`/`opt`/`res`/`iter` combinators (PR #224).
- Hardened Linux seccomp-bpf (`prog[96]`) & Landlock ABI v2/v3/v5 and rejected empty SNI when `verify_peer` is enabled (PR #225).
- Added `pg_rollback` on transaction error + autovacuum tuning in `examples/production_service` (PR #227).

## Assets & Checksums

- `isurus-linux-arm64.tar.gz` — `3ae92ee3a2bd758d82f27eca6db9562cf30e1b0c4effcad1dc54d5f4cf2077c4`
- `isurus-linux-x86_64.tar.gz` — `952a670cd7a87b3e45fae378332e8b53ad930804c581dfab91c8653cb19ed642`
- `isurus-macos-arm64.tar.gz` — `f3a925d5a97a5172bbdecbe02938286876d1b6a017cbf7560f5a8056ce26d4f3`
- `isurus-macos-x86_64.tar.gz` — `3ac5f26a5014ecc2822d4822ba5e1a1d68bfc372e7847d13c98a75cf30cc433f`
- `isurus-windows-x86_64.zip` — `b6a5b15eb229f652b2bd701b70d7403fff2ac16d2d0729598e7409508b8bc4a4`
- `isurus-lang-3.5.0.vsix` + `isurus-lang-3.5.0.vsix.sha256`
- `SHA256SUMS`

## Distribution Channels

- Homebrew: `benthica/homebrew-tap` (PR #9, `3.5.0`)
- Scoop: `benthica/scoop-bucket` (PR #6, `3.5.0`)
- WinGet: `packaging/winget/3.5.0/` (PR #243)
- GitHub Action: `benthica/setup-isurus` (PR #7, `3.5.0`)
- Container Registry: `ghcr.io/benthica/isurus:3.5.0` (signed with keyless Cosign + SLSA Build Provenance)
