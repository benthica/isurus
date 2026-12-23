# Package Registry & Ecosystem Design

Date: 2026-12-21
Status: Approved for implementation (user directive "ทำเลย")
Branch: `feat/package-registry-ecosystem`

## Outcome

A clean Isurus project can declare a registry dependency with a SemVer requirement,
run `isurus lock` to resolve a transitive dependency graph, then `isurus run` or
`isurus build` offline from verified cache entries. Imports resolve against the
declared dependency aliases, not only sibling files. Capability budgets apply to
every module in a package.

## Scope (v1)

- Git-backed central registry with immutable per-version records reviewed via PR.
- Local directory registry supported for offline development and CI fixtures.
- Registry dependency syntax: `name = { version = "<semver requirement>" }` with
  optional `registry = "<url-or-directory>"`.
- SemVer 2.0.0 precedence and ranges: exact, `^`, `~`, wildcards, comparison
  operators, comma-separated AND, prerelease opt-in.
- One selected version per package name. Deterministic backtracking solver,
  preferring an existing valid lock pin, otherwise highest satisfying version.
- Registry packages may depend on other registry packages (transitive graph).
  Path and Git dependencies remain direct-only in v1; registry dependency aliases
  must equal their package name.
- Registry records pin Git source URL, full 40-hex commit, entry file, SHA-256
  source tree checksum, and registry dependency requirements. Records are
  immutable; yank markers are deferred.
- `isurus lock` resolves/fetches and writes the graph; `isurus fetch` restores locked
  packages from the lock without consulting the registry; `isurus lock --check`,
  `isurus check`, and `isurus build` are offline.
- Loader receives verified alias-to-entry bindings per package. Local sibling
  imports keep priority; a local file colliding with a package alias is an error
  (`E250_PKG_IMPORT_AMBIGUOUS`).
- New diagnostics: `E250_PKG_IMPORT_AMBIGUOUS`, `E251_PKG_SOLVE_FAILED`.
- Community seeds: `packages/web_health` and `packages/json_snapshot`, plus
  `registry/README.md` describing the central index contract.

## Out of scope

- Hosted publish API, package ownership service, signed provenance, yank flow.
- Multiple simultaneous versions of one package or namespaced packages.
- Executable/global installs, `isurus add`, incremental build cache redesign.
- SQLite/native library package support.

## Safety and offline invariants

- Registry content is verified against the index record checksum before cache
  acceptance and verified again from `isurus.lock` on offline commands.
- Registry trees must not contain symlinks or out-of-root entry paths.
- Capability summaries are recomputed from every loaded module in a package, and
  checked against the root manifest `[dep_caps]` budget.
- A dependency manifest's policy never widens the root policy.
- Existing path/Git lockfile behavior and legacy lockfiles remain valid.

## Testing

- Unit tests for SemVer parsing, ordering, ranges, prerelease opt-in.
- Pure resolver tests for backtracking, conflicts, cycles, pin reuse.
- Integration tests using local Git package repos and a local registry directory:
  transitive `import` + `run` offline, lock `--check`, `fetch` restore, tamper
  detection, over-budget leaf capability rejection, conflict/cycle diagnostics,
  deterministic re-lock and cross-OS path handling.
- Verify seed packages with `isurus check --ai`.
