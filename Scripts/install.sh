#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
Scripts/build.sh
dest="$HOME/Applications/DiscoLume.app"
mkdir -p "$HOME/Applications"
if [ -e "$dest" ]; then
    oldid=$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$dest/Contents/Info.plist")
    if [ "$oldid" != dev.distu.discolume ]; then echo "Outro app ocupa $dest." >&2; exit 1; fi
fi
stage="$(mktemp -d "$HOME/Applications/.discolume-install.XXXXXX")"
trap 'rmdir "$stage" 2>/dev/null || true' EXIT
ditto out/DiscoLume.app "$stage/DiscoLume.app"
Scripts/verify.sh "$stage/DiscoLume.app"
if [ -e "$dest" ]; then
    # Publish one complete bundle atomically, including during a running session.
    /usr/bin/python3 - "$stage/DiscoLume.app" "$dest" <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
if libc.renamex_np(os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2]), 2) != 0:  # RENAME_SWAP
    raise OSError(ctypes.get_errno(), "Não foi possível trocar os bundles.")
PY
    rm -rf "$stage/DiscoLume.app"
    echo "Se o app estava aberto, a nova versão entra em uso ao reabri-lo."
else
    mv "$stage/DiscoLume.app" "$dest"
fi
echo "$dest"
