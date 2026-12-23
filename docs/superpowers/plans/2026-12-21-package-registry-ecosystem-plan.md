# Package Registry & Ecosystem Implementation Plan

1. **SemVer module** (`src/semver.rs`, delegated): parse versions/requirements,
   precedence, matching, unit tests.
2. **Manifest registry spec** (`src/manifest.rs`): add `DependencySpec::Registry`,
   inline `version`/`registry` parsing, reject mixed sources, validate requirement.
3. **Registry client** (`src/registry.rs`, new): load local directory or Git-backed
   registry index (`packages/<name>/<version>.toml`), parse immutable records,
   resolve package source into `.isr/packages/<name>/<version>`, verify SHA-256,
   reject symlinks/unsafe entry paths.
4. **Resolver** (`src/resolver.rs`, new): pure backtracking solver over registry
   candidates with lock-pin preference and deterministic descending order; report
   conflicts and cycles with chains. Returns selected package records + root
   registry constraints.
5. **Lockfile graph** (`src/lockfile.rs`): persist registry fields and dependency
   edges; generate lock via resolver + fetches; verify offline; keep path/Git
   legacy paths; `fetch_locked` restores missing cache from lock; scan all package
   modules for capabilities and enforce `[dep_caps]` on transitive packages.
6. **Loader integration** (`src/loader.rs`, `src/main.rs`, `src/cache.rs`):
   build verified project context from lockfile (bindings per package directory),
   pass to check/build/run/test/fuzz/replay and cache fingerprinting; resolve
   imports by sibling first then package alias, reject ambiguity, scope aliases.
7. **CLI** (`src/main.rs`): `isurus fetch [--manifest]`, registry-aware `lock`,
   preflight/fetch behavior for build/run/check.
8. **Community seeds & registry docs** (delegated): `packages/web_health`,
   `packages/json_snapshot`, `registry/README.md`.
9. **Tests & docs**: unit + integration tests, update `ROADMAP.md`, `SPEC.md`,
   `README.md`; run full `cargo test --release` and strict C99 check.
10. **Review**: verify no external Rust dependencies, cross-OS-safe commands and
    paths, no unrelated edits; commit and report.
