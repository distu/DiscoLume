#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
bundle="${1:-out/DiscoLume.app}"
codesign --verify --deep --strict --verbose=2 "$bundle"
# Read entitlements from the actual signed binary and check the entire allowlist.
temp="$(mktemp -d)"
trap 'rm -rf "$temp"' EXIT
codesign --display --entitlements - --xml "$bundle" > "$temp/signed.plist" 2>/dev/null
/usr/bin/python3 - "$temp/signed.plist" "$bundle" <<'PY'
import pathlib, plistlib, sys
entitlements = plistlib.loads(pathlib.Path(sys.argv[1]).read_bytes())
expected = {"com.apple.security.app-sandbox", "com.apple.security.files.user-selected.read-write",
            "com.apple.security.files.bookmarks.app-scope"}
if set(entitlements) != expected or not all(v is True for v in entitlements.values()):
    raise SystemExit("Unexpected entitlements: " + repr(entitlements))
root = pathlib.Path(sys.argv[2])
allowed = {"Contents/MacOS/DiscoLume", "Contents/Info.plist", "Contents/Resources/DiscoLume.icns",
           "Contents/_CodeSignature/CodeResources"}
files = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() or p.is_symlink()}
if files != allowed or any(p.is_symlink() for p in root.rglob("*")):
    raise SystemExit("Unexpected bundle contents: " + repr(files ^ allowed))
print("Assinatura válida. Sandbox ativo, pasta escolhida com leitura/escrita, sem permissões de rede.")
PY
