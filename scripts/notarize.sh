#!/usr/bin/env bash
# Notarizes and staples the app built by build-app.sh with DEVELOPER_ID set.
# One-time setup of the keychain profile:
#   xcrun notarytool store-credentials sshcm-notary --apple-id YOU --team-id TEAM
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
APP="$ROOT/dist/SSH Config Manager.app"
ZIP="$ROOT/dist/SSH-Config-Manager.zip"
PROFILE=${NOTARY_PROFILE:-sshcm-notary}

codesign --verify --strict --deep "$APP"
if codesign -dv "$APP" 2>&1 | grep -q "Signature=adhoc"; then
	echo "the app is ad hoc signed; rebuild with DEVELOPER_ID set" >&2
	exit 1
fi
ditto -c -k --keepParent "$APP" "$ZIP"
xcrun notarytool submit "$ZIP" --keychain-profile "$PROFILE" --wait
xcrun stapler staple "$APP"
ditto -c -k --keepParent "$APP" "$ZIP"
spctl --assess --type execute -v "$APP"
(cd "$ROOT/dist" && shasum -a 256 SSH-Config-Manager.zip > SSH-Config-Manager.zip.sha256)
echo "notarized: $ZIP"
