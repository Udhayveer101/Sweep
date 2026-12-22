# Deployment

## Local build

Needs `brew install yara-x pkgconf`, and for a universal build `cargo-c` and the Rust target for
the other processor (see `make-yara-universal.sh`). `SWEEP_NATIVE_ONLY=1` builds for this Mac only.

```bash
./make-app.sh release      # produces build/Sweep.app, ad-hoc signed
./make-dmg.sh              # produces build/Sweep-<version>.dmg and prints its SHA-256
```

## Signed release build

One command, once the certificate below exists:

```bash
SWEEP_SIGN_ID="Developer ID Application: Your Name (TEAMID)" ./make-release.sh
```

It builds both architectures, signs the app with Hardened Runtime and a secure timestamp, builds
and signs the DMG, and verifies the app. It then mounts the DMG, requires the app inside to carry a
Developer ID Application signature of team `P66SB4MX92`, and writes `Sweep-<version>.dmg.sha256`
last. It fails rather than reporting success if any of that does not pass, and it publishes
nothing. The secure timestamp sends Apple's timestamp server a hash of the signature; the app
itself is never sent to Apple.

Releases are **not notarized**, so macOS blocks the first open of a browser download until the user
allows it (see [INSTALL.md](INSTALL.md)).

The identity is read from `SWEEP_SIGN_ID`. With the variable unset, `make-app.sh` builds ad-hoc, so
a fresh clone still produces a runnable app, and `make-release.sh` refuses to run. The team is
written into `make-release.sh` and the updater (`UpdateChecker.releaseTeam`): a fork must change
both.

### Prerequisite: the certificate

A **Developer ID Application** certificate and its private key in the login keychain. Confirm with
`security find-identity -v -p codesigning`; the identity string it prints is what `SWEEP_SIGN_ID`
should be set to. An *Apple Development* certificate is not a substitute: the updater refuses it.

## The one entitlement

`Resources/Sweep.entitlements` holds `com.apple.security.cs.allow-unsigned-executable-memory`.
The bundled YARA-X library compiles rule conditions at scan time, and without it the Hardened Runtime
kills the app; `allow-jit` alone is not enough. `make-release.sh` runs a rule with the signed app's own
library and entitlements, because the tests run without the Hardened Runtime. File
access is governed by TCC, not entitlements, and Sweep is not sandboxed.

The bundle identifier is `com.sweep.app` and the signature is applied with a fixed identifier so
the identity stays stable between local rebuilds.

## Versioning

One source of truth: `CFBundleShortVersionString` (marketing) and `CFBundleVersion` (build) in
`Resources/Info.plist`. `make-dmg.sh` reads the marketing version out of the built bundle, so
the artifact name follows automatically, as `Sweep-<version>.dmg`. The Git tag is `v` plus the same
marketing version, and the GitHub release is named `Sweep <version>`. Bump the plist, rebuild, tag.
CI fails if `README.md` or `docs/` name a different DMG version or state a test count.

The in-app updater reads this repository's release list, so a release must have:

- a tag that is exactly `v` plus `CFBundleShortVersionString`, or installs will report the update as failed;
- both `Sweep-<version>.dmg` and `Sweep-<version>.dmg.sha256` (both written by `make-release.sh`), or the release is ignored;
- a public repository. The feed is read without credentials.

## Signing status

Releases are signed with `Developer ID Application: Udhayveer Singh (P66SB4MX92)`. From 1.2.0 they
are not notarized.

History: 1.0 was ad-hoc signed and Gatekeeper rejected it. 1.0.1 and 1.1.0 were Developer ID signed
and notarized, with stapled tickets.

Certificate expiry: **1 Feb 2027**. Signatures with a secure timestamp keep verifying after that
date; signing *new* builds requires a renewed certificate. The updater pins the team, not one
certificate, so a renewal under the same team is accepted.

### App Store distribution: not viable as designed, by choice
The App Sandbox would prevent Sweep from reading `~/Library/Caches` and `~/Library/Application
Support` for other applications, which is most of what it does. Direct distribution is the
correct channel for this product; this is a design conclusion, not a gap.

## Known operational note: ad-hoc rebuilds reset TCC grants

Each ad-hoc rebuild changes the code signature, so macOS treats the app as a new identity and
re-asks for folder permissions. This was observed during development and is expected there.
Developer ID signed releases do not have this problem: the signature is stable across builds, so
permission grants survive an update. Anyone developing against an unsigned local build should
still expect the re-prompting.

## Known limitations

- Cleaning is limited to the home folder. A few system locations are read and shown only, and
  system-level caches are out of scope by design.
- Scheduled and background cleaning are not implemented. The research flagged this as
  experimental and trust-risky; it is deliberately omitted rather than half-built.

## Verification before release

```bash
swift test
SWEEP_PERF=1 swift test --filter Performance # timings on the target machine
SWEEP_SIGN_ID="Developer ID Application: Your Name (TEAMID)" ./make-release.sh
```

Then check that the updater accepts the image you are about to publish:

```bash
SWEEP_DMG="$(ls -t build/Sweep-*.dmg | head -1)" swift test --filter testStagesARealRelease
```

Last, install it the way a user would: upload it somewhere private, download it in a browser, and
follow [INSTALL.md](INSTALL.md), including the **Open Anyway** step.
