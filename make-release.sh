#!/bin/bash
# Builds, signs and verifies a distributable Sweep release. Publishes nothing.
#
#   SWEEP_SIGN_ID="Developer ID Application: Name (TEAMID)" ./make-release.sh
#
# The release is signed on this Mac and not notarized: the app is never sent to Apple. The
# secure timestamp is the one request made (a hash, to Apple's timestamp server); without it
# the signature stops verifying when the certificate expires.
set -euo pipefail
cd "$(dirname "$0")"

: "${SWEEP_SIGN_ID:?Set SWEEP_SIGN_ID — see: security find-identity -v -p codesigning}"

# The updater only accepts a Developer ID signature, and a release has to run on both architectures.
case "$SWEEP_SIGN_ID" in
    "Developer ID Application:"*) ;;
    *) echo "error: SWEEP_SIGN_ID must be a \"Developer ID Application\" identity" >&2; exit 1 ;;
esac
unset SWEEP_NATIVE_ONLY

# A Developer ID Application certificate of our team, under Apple's anchor. The same text the
# updater demands (UpdateChecker.releaseRequirement), so nothing is released that it would refuse.
CERT='anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "P66SB4MX92"'
APP="build/Sweep.app"
# A checksum left from an earlier run must not sit beside an image that failed its checks.
rm -f build/*.dmg.sha256

echo "==> Building and signing"
./make-app.sh release

echo "==> Packaging"
./make-dmg.sh
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")"
DMG="build/Sweep-$VERSION.dmg"

# Verification is the point of the script: the release is only claimed after these pass.
echo "==> Verifying"
codesign --verify --deep --strict --verbose=2 "$APP"
codesign --verify --strict -R="$CERT" "$DMG"

# The app people get is the one inside the image, so that is the one checked.
MOUNT="$(mktemp -d)"
trap 'hdiutil detach -quiet "$MOUNT" 2>/dev/null || true' EXIT
hdiutil attach -readonly -nobrowse -mountpoint "$MOUNT" "$DMG" >/dev/null
codesign --verify --deep --strict -R="identifier \"com.sweep.app\" and $CERT" "$MOUNT/Sweep.app"

# Tests run without the Hardened Runtime, so only this shows that a scan does not crash the signed
# app: one rule, run with the app's own YARA library and entitlements.
PROBE="$(mktemp -d)"
cp "$MOUNT/Sweep.app/Contents/Frameworks/libyara_x_capi.1.dylib" "$PROBE/"
codesign -d --entitlements - --xml "$MOUNT/Sweep.app" > "$PROBE/app.entitlements" 2>/dev/null
clang -x c - -x none -Ibuild/yara-universal/include "$PROBE/libyara_x_capi.1.dylib" \
    -Wl,-rpath,@executable_path -o "$PROBE/probe" <<'C'
#include <yara_x.h>
int main(void) {
    struct YRX_RULES *rules = 0;
    struct YRX_SCANNER *scanner = 0;
    const char *rule = "rule probe { strings: $a = \"sweep\" condition: #a == 1 and filesize < 1KB }";
    return yrx_compile(rule, &rules) || yrx_scanner_create(rules, &scanner)
        || yrx_scanner_scan(scanner, (const unsigned char *)"sweep", 5);
}
C
codesign --force --options runtime --timestamp=none --entitlements "$PROBE/app.entitlements" \
    --sign "$SWEEP_SIGN_ID" "$PROBE/probe"
"$PROBE/probe" || { echo "error: a YARA rule crashes or fails in the signed app" >&2; exit 1; }
rm -rf "$PROBE"
hdiutil detach -quiet "$MOUNT"
trap - EXIT

# The in-app updater refuses a download without this file. Written last, so it exists only for an
# image that passed, and with a bare filename so `shasum -c` works beside the download.
(cd build && shasum -a 256 "Sweep-$VERSION.dmg" > "Sweep-$VERSION.dmg.sha256")

echo
echo "Release ready: $DMG"
cat "$DMG.sha256"
echo "Publish both files, tagged exactly v$VERSION (the updater compares the tag to the app's version):"
echo "  gh release create v$VERSION $DMG $DMG.sha256 --title \"Sweep $VERSION\" --notes-file <notes>"
