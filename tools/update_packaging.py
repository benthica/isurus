#!/usr/bin/env python3
"""Point the Homebrew formula and Scoop manifest at a published release.

Usage:
    gh release download v3.2.0 --pattern SHA256SUMS
    python3 tools/update_packaging.py 3.2.0 SHA256SUMS
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FORMULA = ROOT / "packaging" / "homebrew" / "isurus.rb"
SCOOP = ROOT / "packaging" / "scoop" / "isurus.json"
BREW_ASSETS = (
    "isurus-macos-arm64.tar.gz",
    "isurus-macos-x86_64.tar.gz",
    "isurus-linux-arm64.tar.gz",
    "isurus-linux-x86_64.tar.gz",
)
SCOOP_ASSET = "isurus-windows-x86_64.zip"


def read_sums(path):
    sums = {}
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, name = line.split(None, 1)
            sums[name.strip().lstrip("*")] = digest.lower()
    for asset in BREW_ASSETS + (SCOOP_ASSET,):
        if not re.fullmatch(r"[0-9a-f]{64}", sums.get(asset, "")):
            sys.exit(f"{path}: no SHA-256 for {asset}")
    return sums


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    version = sys.argv[1].lstrip("v")
    sums = read_sums(sys.argv[2])

    formula = FORMULA.read_text(encoding="utf-8")
    formula, count = re.subn(r'version "[^"]+"', f'version "{version}"', formula)
    if count != 1:
        sys.exit(f"{FORMULA}: expected one version line, found {count}")
    for asset in BREW_ASSETS:
        pattern = rf'({re.escape(asset)}"\s+sha256 ")[^"]*(")'
        formula, count = re.subn(pattern, rf"\g<1>{sums[asset]}\g<2>", formula)
        if count != 1:
            sys.exit(f"{FORMULA}: expected one sha256 line for {asset}, found {count}")
    FORMULA.write_text(formula, encoding="utf-8", newline="\n")

    manifest = json.loads(SCOOP.read_text(encoding="utf-8"))
    manifest["version"] = version
    arch = manifest["architecture"]["64bit"]
    arch["url"] = f"https://github.com/benthica/isurus/releases/download/v{version}/{SCOOP_ASSET}"
    arch["hash"] = sums[SCOOP_ASSET]
    SCOOP.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
