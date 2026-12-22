#!/bin/bash
# Assembles Sweep.app from the SwiftPM executable.
#
# SwiftPM builds a bare Mach-O; macOS needs a bundle for the menu bar, window activation,
# and — importantly for this app — a stable identity that TCC can attach a Full Disk Access
# grant to. Re-signing with a different identity resets that grant, which is why the ad-hoc
# signature below is applied deterministically.
set -euo pipefail

CONFIG="${1:-release}"
cd "$(dirname "$0")"

# Universal (arm64 + x86_64) so the same bundle runs on Apple Silicon and Intel Macs. The
# YARA-X dylib has to be universal too, hence the helper and the pkg-config override.
# SWEEP_NATIVE_ONLY=1 skips that for CI and quick local builds; never use it for a release.
if [ "${SWEEP_NATIVE_ONLY:-}" = "1" ]; then
    ARCHS=(--arch "$(uname -m)")
else
    ./make-yara-universal.sh
    export PKG_CONFIG_PATH="$PWD/build/yara-universal/lib/pkgconfig"
    ARCHS=(--arch arm64 --arch x86_64)
fi

swift build -c "$CONFIG" "${ARCHS[@]}"
# Regenerate the icon from SweepMark so the shipped asset can never drift from the source.
swift run -c "$CONFIG" MakeIcon Resources >/dev/null
BIN="$(swift build -c "$CONFIG" "${ARCHS[@]}" --show-bin-path)/SweepApp"
APP="build/Sweep.app"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/Sweep"
cp Resources/Info.plist "$APP/Contents/Info.plist"
cp Resources/Sweep.icns "$APP/Contents/Resources/Sweep.icns"
# BSD-3-Clause requires the YARA-X copyright notice to accompany the binary, so it ships
# inside the bundle rather than only in the repo — the DMG is what users actually receive.
cp THIRD-PARTY-NOTICES.txt "$APP/Contents/Resources/THIRD-PARTY-NOTICES.txt"

# Bundle YARA-X (BSD-3-Clause) so the shipped app does not depend on Homebrew being installed
# on the machine that runs it. The library is re-pointed at the bundle and re-signed with the
# app's own identity below, which is what lets it load under the Hardened Runtime's library
# validation.
YARA_LIB="$(pkg-config --variable=libdir yara_x_capi)/libyara_x_capi.1.dylib"
if [ ! -f "$YARA_LIB" ]; then
    echo "error: $YARA_LIB not found. Install it with: brew install yara-x" >&2
    exit 1
fi
mkdir -p "$APP/Contents/Frameworks"
cp "$YARA_LIB" "$APP/Contents/Frameworks/libyara_x_capi.1.dylib"
chmod u+w "$APP/Contents/Frameworks/libyara_x_capi.1.dylib"
install_name_tool -id "@rpath/libyara_x_capi.1.dylib" \
    "$APP/Contents/Frameworks/libyara_x_capi.1.dylib"
install_name_tool -change "$(otool -D "$YARA_LIB" | tail -1)" "@rpath/libyara_x_capi.1.dylib" \
    "$APP/Contents/MacOS/Sweep"
install_name_tool -add_rpath "@executable_path/../Frameworks" "$APP/Contents/MacOS/Sweep"

# Signing identity comes from the environment, never from the file, so a public build script
# carries no account details and an unconfigured checkout still produces a runnable app.
#
# SWEEP_SIGN_ID unset  -> ad-hoc: runs locally, keeps a stable bundle identity, but no update
#                         check accepts it.
# SWEEP_SIGN_ID set    -> Developer ID, with Hardened Runtime and a secure timestamp, so the
#                         signature still verifies after the certificate expires.
#
# One entitlement is required: YARA-X runs rule conditions through wasmtime, which JITs.
# Without com.apple.security.cs.allow-unsigned-executable-memory the Hardened Runtime kills the app the moment a
# scan evaluates a rule (EXC_BAD_ACCESS / CODESIGNING Invalid Page). The bundled YARA-X
# dylib is re-signed with the same identity, so library validation needs no exception, and
# file access is governed by TCC, not entitlements — Sweep is not sandboxed (see
# docs/DEPLOYMENT.md on why the App Store is not the channel for this product).
ENTITLEMENTS="$(dirname "$0")/Resources/Sweep.entitlements"
if [ -n "${SWEEP_SIGN_ID:-}" ]; then
    codesign --force --options runtime --timestamp \
        --entitlements "$ENTITLEMENTS" \
        --sign "$SWEEP_SIGN_ID" "$APP/Contents/Frameworks/libyara_x_capi.1.dylib"
    codesign --force --options runtime --timestamp \
        --entitlements "$ENTITLEMENTS" \
        --sign "$SWEEP_SIGN_ID" --identifier com.sweep.app "$APP"
    echo "Built $APP (signed: $SWEEP_SIGN_ID)"
else
    codesign --force --sign - "$APP/Contents/Frameworks/libyara_x_capi.1.dylib" >/dev/null 2>&1
    codesign --force --entitlements "$ENTITLEMENTS" --sign - \
        --identifier com.sweep.app "$APP" >/dev/null 2>&1
    echo "Built $APP (ad-hoc — set SWEEP_SIGN_ID for a distributable signature)"
fi
