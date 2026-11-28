#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
output="${DISCOLUME_BUILD_OUTPUT:-$root/out}"
mkdir -p "$output"
stage="$(mktemp -d "$output/build.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
bundle="$stage/DiscoLume.app"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources" "$stage/DiscoLume.iconset"

# No remote Swift packages. The installed SDK supplies every framework.
flags=(-c release --product DiscoLume -Xswiftc -file-prefix-map -Xswiftc "$root=/src/DiscoLume")
swift build "${flags[@]}"
bin="$(swift build -c release --show-bin-path)/DiscoLume"
install -m 755 "$bin" "$bundle/Contents/MacOS/DiscoLume"
strip -S -x "$bundle/Contents/MacOS/DiscoLume"
/usr/bin/swift Scripts/Icon.swift "$stage/icon.png"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        pixels=$((size * scale))
        suffix=""
        if [ "$scale" = 2 ]; then suffix="@2x"; fi
        sips -z "$pixels" "$pixels" "$stage/icon.png" --out "$stage/DiscoLume.iconset/icon_${size}x${size}${suffix}.png" >/dev/null
    done
done
iconutil -c icns "$stage/DiscoLume.iconset" -o "$bundle/Contents/Resources/DiscoLume.icns"
cp Resources/Info.plist "$bundle/Contents/"
codesign --force --sign - --timestamp=none --options runtime --entitlements Resources/DiscoLume.entitlements "$bundle"
Scripts/verify.sh "$bundle"
# Move the previous generated build aside until the replacement is ready.
if [ -e "$output/DiscoLume.app" ]; then mv "$output/DiscoLume.app" "$stage/previous.app"; fi
if ! mv "$bundle" "$output/DiscoLume.app"; then
    if [ -d "$stage/previous.app" ]; then mv "$stage/previous.app" "$output/DiscoLume.app"; fi
    exit 1
fi
echo "$output/DiscoLume.app"
