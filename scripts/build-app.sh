#!/usr/bin/env bash
# Builds dist/SSH Config Manager.app with the sshcm helper inside.
# Signs with $DEVELOPER_ID (a "Developer ID Application: ..." identity) and
# the hardened runtime when set, otherwise ad hoc for local use.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=${VERSION:-$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}
VERSION=${VERSION#v}
OUT="$ROOT/dist"
APP="$OUT/SSH Config Manager.app"

# SwiftUI macros need a full Xcode, not the command line tools.
if [[ -z "${DEVELOPER_DIR:-}" && "$(xcode-select -p)" == /Library/Developer/CommandLineTools && -d /Applications/Xcode.app ]]; then
	export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi

rm -rf "$APP"
mkdir -p "$OUT" "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "building sshcm $VERSION"
for arch in arm64 amd64; do
	(cd "$ROOT" && CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X main.version=$VERSION" -o "$OUT/sshcm-$arch" ./cmd/sshcm)
done
lipo -create -output "$OUT/sshcm" "$OUT/sshcm-arm64" "$OUT/sshcm-amd64"
rm "$OUT/sshcm-arm64" "$OUT/sshcm-amd64"

echo "building app"
(cd "$ROOT/macos" && swift build -c release --arch arm64 --arch x86_64)
BIN=$(cd "$ROOT/macos" && swift build -c release --arch arm64 --arch x86_64 --show-bin-path)

cp "$BIN/SSHConfigManager" "$APP/Contents/MacOS/SSHConfigManager"
cp "$OUT/sshcm" "$APP/Contents/MacOS/sshcm"
sed "s/__VERSION__/$VERSION/g" "$ROOT/macos/Resources/Info.plist" > "$APP/Contents/Info.plist"
chmod 755 "$APP/Contents/MacOS/"*

ENT="$ROOT/macos/Resources/entitlements.plist"
if [[ -n "${DEVELOPER_ID:-}" ]]; then
	echo "signing with $DEVELOPER_ID"
	codesign --force --timestamp --options runtime -s "$DEVELOPER_ID" "$APP/Contents/MacOS/sshcm"
	codesign --force --timestamp --options runtime --entitlements "$ENT" -s "$DEVELOPER_ID" "$APP"
else
	echo "DEVELOPER_ID not set: ad hoc signing (local use only, not notarizable)"
	codesign --force --options runtime -s - "$APP/Contents/MacOS/sshcm"
	codesign --force --options runtime --entitlements "$ENT" -s - "$APP"
fi
codesign --verify --strict --deep "$APP"

(cd "$OUT" && shasum -a 256 sshcm > sshcm.sha256)
echo "done: $APP"
