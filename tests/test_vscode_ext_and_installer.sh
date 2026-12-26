#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> Validating JSON files & TextMate grammar regexes"
python3 - <<'PY'
import json
import re
from pathlib import Path

json_files = [
    "editors/vscode-isurus/package.json",
    "editors/vscode-isurus/language-configuration.json",
    "editors/vscode-isurus/syntaxes/isurus.tmLanguage.json",
    "editors/vscode-isurus/snippets/isurus.json",
]

loaded = {}
for path in json_files:
    p = Path(path)
    assert p.is_file(), f"missing file: {path}"
    data = json.loads(p.read_text(encoding="utf-8"))
    loaded[path] = data
    print(f"  OK JSON: {path}")

# Validate required manifest keys
pkg = loaded["editors/vscode-isurus/package.json"]
for key in ("languages", "grammars", "snippets", "configuration"):
    assert key in pkg["contributes"], f"missing contributes.{key}"
props = pkg["contributes"]["configuration"]["properties"]
for setting in ("isurus.lsp.path", "isurus.lsp.enable", "isurus.formatOnSave"):
    assert setting in props, f"missing configuration setting: {setting}"
assert "onLanguage:isurus" in pkg["activationEvents"], "missing activationEvent onLanguage:isurus"
print("  OK manifest: package.json schema checks passed")

# Validate snippets
snippets = loaded["editors/vscode-isurus/snippets/isurus.json"]
prefixes = {v["prefix"] for v in snippets.values()}
for expected in ("fn", "fnet", "fcontract", "struct", "test", "match res", "match opt"):
    assert expected in prefixes, f"missing snippet prefix: {expected}"
print(f"  OK snippets: {len(prefixes)} snippets verified")

# Recursively compile every regex field in TextMate grammar
grammar = loaded["editors/vscode-isurus/syntaxes/isurus.tmLanguage.json"]
regex_count = 0
def check_node(node, loc):
    global regex_count
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("match", "begin", "end", "while") and isinstance(v, str):
                re.compile(v)
                regex_count += 1
            else:
                check_node(v, f"{loc}.{k}")
    elif isinstance(node, list):
        for i, item in enumerate(node):
            check_node(item, f"{loc}[{i}]")

check_node(grammar, "grammar")
assert regex_count > 0, "no regexes found in TextMate grammar"
print(f"  OK grammar: all {regex_count} regex patterns compiled cleanly")

# Check language-configuration regexes
lang_cfg = loaded["editors/vscode-isurus/language-configuration.json"]
for section in ("increaseIndentPattern", "decreaseIndentPattern"):
    re.compile(lang_cfg["indentationRules"][section])
re.compile(lang_cfg["wordPattern"])
print("  OK language-configuration: indentation and wordPattern regexes compiled cleanly")
PY

echo "==> Validating VS Code extension JS syntax"
if command -v node >/dev/null 2>&1; then
    node --check editors/vscode-isurus/src/extension.js
    echo "  OK node --check editors/vscode-isurus/src/extension.js"
else
    echo "  SKIP node not installed"
fi

echo "==> Validating scripts/install.sh"
bash -n "$ROOT/scripts/install.sh"
echo "  OK bash -n scripts/install.sh"

HELP_OUT="$(bash "$ROOT/scripts/install.sh" --help)"
echo "$HELP_OUT" | grep -q -- "--version"
echo "$HELP_OUT" | grep -q -- "--prefix"
echo "$HELP_OUT" | grep -q -- "--from-source"
echo "$HELP_OUT" | grep -q -- "--dry-run"
echo "  OK install.sh --help"

DRY_OUT="$(bash "$ROOT/scripts/install.sh" --dry-run)"
echo "$DRY_OUT" | grep -q "detected os:"
echo "$DRY_OUT" | grep -q "detected arch:"
echo "$DRY_OUT" | grep -q "asset url:"
echo "$DRY_OUT" | grep -q "checksum url:"
echo "  OK install.sh --dry-run"

SRC_DRY_OUT="$(bash "$ROOT/scripts/install.sh" --from-source --prefix /tmp/isurus-test-prefix --dry-run)"
echo "$SRC_DRY_OUT" | grep -q "mode: from-source"
echo "$SRC_DRY_OUT" | grep -q "/tmp/isurus-test-prefix/bin/isurus"
echo "  OK install.sh --from-source --dry-run"

echo "==> Checking scripts/install.ps1 and docs/DISTRIBUTION_AND_IDE_GUIDE.md exist"
test -f scripts/install.ps1
test -f docs/DISTRIBUTION_AND_IDE_GUIDE.md
echo "  OK scripts/install.ps1 & docs/DISTRIBUTION_AND_IDE_GUIDE.md"

echo "ALL CHECKS PASSED"
