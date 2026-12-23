#!/usr/bin/env python3
"""Zero-dependency deterministic CycloneDX 1.5 JSON SBOM generator for Isurus.

Scans an Isurus repository or package directory (`isurus.toml`, `isurus.lock`,
`packages/*`), computes real SHA-256 hashes of each package's entry source
file (e.g., `lib.isr`) and `isurus.toml`, extracts capability policies from
`[policy] allow`, cross-checks any `isurus.lock` files on disk, and emits a
byte-for-byte deterministic CycloneDX 1.5 JSON document.

Uses Python 3.11+ standard library only (`tomllib`, `hashlib`, `json`, etc.).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import tomllib
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


_IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_]*)\b", re.MULTILINE)


def collect_module_tree(entry_file: Path) -> dict[str, bytes]:
    """Collect entry file plus transitively imported sibling `.isr` modules.

    Mirrors `src/pkg.rs::collect_module_tree` (relative POSIX path -> bytes).
    """
    base_dir = entry_file.parent
    out: dict[str, bytes] = {}
    seen: set[Path] = set()

    def visit(file: Path) -> None:
        key_path = file.resolve()
        if key_path in seen:
            return
        seen.add(key_path)
        data = file.read_bytes()
        try:
            rel = file.relative_to(base_dir).as_posix()
        except ValueError:
            rel = file.as_posix()
        out[rel] = data
        text = data.decode("utf-8", errors="replace")
        for match in _IMPORT_RE.finditer(text):
            sibling = file.parent / f"{match.group(1)}.isr"
            if sibling.is_file():
                visit(sibling)

    visit(entry_file)
    return out


def checksum_path_dep(entry_file: Path) -> str:
    """Compute `isurus-dep-tree-v1` SHA-256 checksum matching `src/pkg.rs::hash_tree`."""
    entries = collect_module_tree(entry_file)
    h = hashlib.sha256()
    h.update(b"isurus-dep-tree-v1\n")
    for key in sorted(entries):
        data = entries[key]
        h.update(key.encode("utf-8"))
        h.update(b"\x00")
        h.update(struct.pack("<Q", len(data)))
        h.update(data)
    return f"sha256:{h.hexdigest()}"


def deterministic_uuid_from_hex(hex_digest: str) -> str:
    """Format a 32-hex prefix as a RFC-4122-shaped version-5 UUID string."""
    raw = bytearray(bytes.fromhex(hex_digest[:32]))
    raw[6] = (raw[6] & 0x0F) | 0x50  # version 5
    raw[8] = (raw[8] & 0x3F) | 0x80  # variant RFC 4122
    h = raw.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def scan_lockfiles(root: Path) -> list[dict[str, Any]]:
    """Collect lockfile entries from root, packages/*, and examples/*."""
    lock_paths: list[Path] = []
    root_lock = root / "isurus.lock"
    if root_lock.is_file():
        lock_paths.append(root_lock)
    for subdir in ("packages", "examples"):
        d = root / subdir
        if d.is_dir():
            lock_paths.extend(sorted(d.glob("*/isurus.lock")))

    entries: list[dict[str, Any]] = []
    for lp in sorted(set(lock_paths)):
        try:
            data = load_toml(lp)
        except Exception:
            continue
        rel_lock = lp.relative_to(root).as_posix()
        for dep in data.get("dependency", []):
            if not isinstance(dep, dict):
                continue
            entries.append(
                {
                    "lockfile": rel_lock,
                    "name": str(dep.get("name", "")),
                    "version": str(dep.get("version", "")),
                    "path": str(dep.get("path", "")),
                    "checksum": str(dep.get("checksum", "")),
                    "capabilities": sorted(str(c) for c in dep.get("capabilities", [])),
                }
            )
    entries.sort(key=lambda e: (e["lockfile"], e["name"], e["version"]))
    return entries


def detect_root_metadata(root: Path) -> tuple[str, str]:
    """Infer root repository/package name and version from Cargo.toml or isurus.toml."""
    isurus_toml = root / "isurus.toml"
    if isurus_toml.is_file():
        data = load_toml(isurus_toml)
        pkg = data.get("package", {})
        return str(pkg.get("name", root.name)), str(pkg.get("version", "0.0.0"))
    cargo_toml = root / "Cargo.toml"
    if cargo_toml.is_file():
        data = load_toml(cargo_toml)
        pkg = data.get("package", {})
        return str(pkg.get("name", root.name)), str(pkg.get("version", "0.0.0"))
    return root.name, "0.0.0"


def discover_manifests(root: Path) -> list[Path]:
    manifests: list[Path] = []
    root_manifest = root / "isurus.toml"
    if root_manifest.is_file():
        manifests.append(root_manifest)
    packages_dir = root / "packages"
    if packages_dir.is_dir():
        manifests.extend(sorted(packages_dir.glob("*/isurus.toml")))
    return sorted(set(manifests), key=lambda p: p.relative_to(root).as_posix())


def build_component(
    manifest_path: Path,
    root: Path,
    lock_index: dict[str, list[dict[str, Any]]],
) -> tuple[dict[str, Any], list[str]]:
    pkg_dir = manifest_path.parent
    data = load_toml(manifest_path)

    pkg = data.get("package", {})
    name = str(pkg.get("name") or pkg_dir.name)
    version = str(pkg.get("version") or "0.0.0")
    entry_rel = str(pkg.get("entry") or "lib.isr")
    entry_path = pkg_dir / entry_rel

    manifest_sha = sha256_file(manifest_path)
    if entry_path.is_file():
        entry_sha = sha256_file(entry_path)
    else:
        entry_sha = ""

    combined_input = f"entry:{entry_rel}:{entry_sha}\nmanifest:isurus.toml:{manifest_sha}\n"
    combined_sha = sha256_bytes(combined_input.encode("utf-8"))

    policy = data.get("policy", {})
    allow_caps = sorted(str(c) for c in policy.get("allow", []))
    deny_caps = sorted(str(c) for c in policy.get("deny", []))

    deps_raw = data.get("dependencies", {})
    dep_names = sorted(str(k) for k in deps_raw.keys()) if isinstance(deps_raw, dict) else []

    rel_manifest = manifest_path.relative_to(root).as_posix()
    bom_ref = f"isurus:{name}@{version}"
    comp_type = "application" if Path(entry_rel).name == "main.isr" else "library"

    props: list[dict[str, str]] = [
        {"name": "isurus:capabilities:allow", "value": ",".join(allow_caps) if allow_caps else "none"},
        {"name": "isurus:capabilities:allow_count", "value": str(len(allow_caps))},
        {"name": "isurus:entry", "value": entry_rel},
        {"name": "isurus:manifest", "value": rel_manifest},
        {"name": "isurus:sha256:entry", "value": entry_sha if entry_sha else "missing"},
        {"name": "isurus:sha256:manifest", "value": manifest_sha},
    ]

    if deny_caps:
        props.append({"name": "isurus:capabilities:deny", "value": ",".join(deny_caps)})

    native = data.get("native")
    if isinstance(native, dict) and native.get("native_id"):
        props.append({"name": "isurus:native:id", "value": str(native["native_id"])})

    lock_matches = lock_index.get(name, [])
    if lock_matches and entry_sha:
        expected = checksum_path_dep(entry_path)
        mismatches = [m["lockfile"] for m in lock_matches if m["checksum"] and m["checksum"] != expected]
        props.append({"name": "isurus:lock:references", "value": str(len(lock_matches))})
        props.append({"name": "isurus:lock:verified", "value": "false" if mismatches else "true"})

    props.sort(key=lambda p: (p["name"], p["value"]))

    component: dict[str, Any] = {
        "bom-ref": bom_ref,
        "hashes": [{"alg": "SHA-256", "content": combined_sha}],
        "name": name,
        "properties": props,
        "purl": f"pkg:generic/{name}@{version}",
        "type": comp_type,
        "version": version,
    }
    return component, dep_names


def generate_sbom(root: Path) -> dict[str, Any]:
    root = root.resolve()
    root_name, root_version = detect_root_metadata(root)
    lock_entries = scan_lockfiles(root)

    lock_index: dict[str, list[dict[str, Any]]] = {}
    for entry in lock_entries:
        lock_index.setdefault(entry["name"], []).append(entry)

    manifests = discover_manifests(root)
    components: list[dict[str, Any]] = []
    dep_map: dict[str, list[str]] = {}
    name_to_ref: dict[str, str] = {}

    for mp in manifests:
        comp, dep_names = build_component(mp, root, lock_index)
        components.append(comp)
        name_to_ref[comp["name"]] = comp["bom-ref"]
        dep_map[comp["bom-ref"]] = dep_names

    components.sort(key=lambda c: c["bom-ref"])

    dependencies: list[dict[str, Any]] = []
    for comp in components:
        ref = comp["bom-ref"]
        resolved = sorted(name_to_ref.get(d, f"isurus:{d}@unknown") for d in dep_map.get(ref, []))
        dep_entry: dict[str, Any] = {"ref": ref}
        if resolved:
            dep_entry["dependsOn"] = resolved
        dependencies.append(dep_entry)

    cap_summary: dict[str, int] = {}
    for comp in components:
        for prop in comp["properties"]:
            if prop["name"] == "isurus:capabilities:allow" and prop["value"] != "none":
                for cap in prop["value"].split(","):
                    cap_summary[cap] = cap_summary.get(cap, 0) + 1

    root_ref = f"isurus-root:{root_name}@{root_version}"
    digest_basis = json.dumps(
        {"root": root_ref, "components": components, "dependencies": dependencies},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    serial = f"urn:uuid:{deterministic_uuid_from_hex(sha256_bytes(digest_basis))}"

    metadata_props = [
        {"name": "isurus:capability_summary", "value": json.dumps(dict(sorted(cap_summary.items())), sort_keys=True)},
        {"name": "isurus:component_count", "value": str(len(components))},
        {"name": "isurus:lockfile_entries", "value": str(len(lock_entries))},
    ]

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "components": components,
        "dependencies": dependencies,
        "metadata": {
            "component": {
                "bom-ref": root_ref,
                "name": root_name,
                "properties": metadata_props,
                "type": "application",
                "version": root_version,
            },
            "tools": {
                "components": [
                    {
                        "name": "gen_sbom.py",
                        "type": "application",
                        "version": "1.0.0",
                    }
                ]
            },
        },
        "serialNumber": serial,
        "specVersion": "1.5",
        "version": 1,
    }
    return bom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a deterministic CycloneDX 1.5 JSON SBOM for an Isurus repo/package directory."
    )
    parser.add_argument("target", type=Path, help="Path to Isurus repo or package directory")
    parser.add_argument("--out", type=Path, required=True, help="Output CycloneDX 1.5 JSON file path")
    args = parser.parse_args(argv)

    if not args.target.is_dir():
        print(f"error: target directory does not exist: {args.target}", file=sys.stderr)
        return 1

    bom = generate_sbom(args.target)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(bom, indent=2, sort_keys=True) + "\n"
    args.out.write_text(payload, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
