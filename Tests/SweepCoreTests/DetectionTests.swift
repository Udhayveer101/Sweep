import Foundation
import Testing
@testable import SweepCore

/// A signature the scanner is told it read, so no test depends on a real identity.
func fakeSignature(_ status: CodeSignature.Status, cdhash: String? = nil, teamID: String? = nil,
                   signingID: String? = nil, leaf: String? = nil) -> CodeSignature {
    CodeSignature(status: status, cdhash: cdhash, teamID: teamID, signingID: signingID,
                  leafCertificateSHA256: leaf, isHardenedRuntime: false,
                  designatedRequirementMismatch: false, rawStatus: 0)
}

/// A scan confined to the fixture: no system domains, so no real processes or startup items.
private func scanContext(_ f: Fixture, baseline: TrustBaseline = TrustBaseline(),
                         definitions: DefinitionsStore = DefinitionsStore(),
                         signature: @escaping @Sendable (String) -> CodeSignature) -> ProtectionContext {
    ProtectionContext(home: f.root, roots: [f.root], definitions: definitions, baseline: baseline,
                      scanSystemDomains: false, signature: signature)
}

@Suite("Trust baseline")
struct TrustBaselineBuildTests {

    @Test("Built from what a finished scan found clean, never from the findings")
    func cleanOnly() async throws {
        let f = Fixture("detect-baseline")
        f.file("tools/good.sh", bytes: 10)
        f.file("tools/.hidden.sh", bytes: 10)
        let context = scanContext(f) { path in
            path.hasSuffix("good.sh") ? fakeSignature(.adHoc, cdhash: "good")
                                      : fakeSignature(.revoked, cdhash: "bad")
        }
        let report = try await MalwareScanner().scan(context: context)
        #expect(report.cleanCDHashes == ["good"])

        let store = BaselineStore(directory: URL(fileURLWithPath: f.dir("data")))
        #expect(!store.establishIfNeeded(from: report, rulesLoaded: false))
        #expect(store.establishIfNeeded(from: report, rulesLoaded: true))
        #expect(store.load().knownCDHashes == ["good"])
        // Never replaced once it exists.
        #expect(!store.establishIfNeeded(from: report, rulesLoaded: true))
    }

    @Test("A scan cut short gives no baseline")
    func incomplete() async throws {
        let f = Fixture("detect-baseline-cut")
        f.file("tools/a.sh", bytes: 10)
        let context = ProtectionContext(home: f.root, roots: [f.root],
                                        limits: FS.WalkLimits(maxDepth: 8, maxEntries: 1),
                                        scanSystemDomains: false,
                                        signature: { _ in fakeSignature(.adHoc, cdhash: "a") })
        let report = try await MalwareScanner().scan(context: context)
        #expect(report.cleanCDHashes == nil)
        let store = BaselineStore(directory: URL(fileURLWithPath: f.dir("data")))
        #expect(!store.establishIfNeeded(from: report, rulesLoaded: true))
    }

    @Test("A baseline without a version is discarded and rebuilt")
    func unversioned() throws {
        let f = Fixture("detect-baseline-old")
        let store = BaselineStore(directory: URL(fileURLWithPath: f.dir("data")))
        try Data(#"{"cdhashes":["bad"],"established":"2026-01-01T00:00:00Z"}"#.utf8).write(to: store.fileURL)
        #expect(!store.exists)
        #expect(store.load().knownCDHashes.isEmpty)
        #expect(store.establish(cdhashes: ["good"]))
        #expect(store.load().knownCDHashes == ["good"])
    }

    @Test("The baseline never vouches for tampered, revoked or unreadable code")
    func neverForBroken() {
        let baseline = TrustBaseline(knownCDHashes: ["x"], established: .now)
        for status in [CodeSignature.Status.tampered, .revoked, .undetermined] {
            #expect(baseline.evaluate(signature: fakeSignature(status, cdhash: "x"), exactMatch: false) == .untrusted)
        }
        #expect(baseline.evaluate(signature: fakeSignature(.adHoc, cdhash: "x"), exactMatch: false) != .untrusted)
        #expect(baseline.evaluate(signature: fakeSignature(.adHoc, cdhash: "x"), exactMatch: true) == .untrusted)
    }
}

@Suite("Apple's blocked extensions")
struct BlockedExtensionTests {

    @Test("Each identifier keeps every team it is blocked for, and needs one")
    func readsTeams() throws {
        let f = Fixture("detect-xprotect-meta")
        let path = f.dir("x") + "/XProtect.meta.plist"
        let entries: [[String: String]] = [
            ["CFBundleIdentifier": "com.bad.ext", "Developer Identifier": "AAA"],
            ["CFBundleIdentifier": "com.bad.ext", "Developer Identifier": "BBB"],
            ["CFBundleIdentifier": "com.noteam.ext"],
        ]
        try PropertyListSerialization.data(fromPropertyList: ["ExtensionBlacklist": ["Extensions": entries]],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: path))
        #expect(XProtectStatus.readBlockedExtensions(at: path) == ["com.bad.ext": ["AAA", "BBB"]])
    }

    @Test("Same identifier from another team, or with no team, is not blocked")
    func teamMustMatch() async throws {
        let f = Fixture("detect-blocked-team")
        let contents = f.dir("Applications/Helper.app/Contents")
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.bad.ext"],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: contents + "/Info.plist"))

        func blocked(team: String?) async throws -> Bool {
            let context = ProtectionContext(
                home: f.root, roots: [f.root], scanSystemDomains: false,
                appleBlockedExtensions: ["com.bad.ext": ["AAA", "BBB"]],
                signature: { _ in fakeSignature(.developerID, cdhash: "c", teamID: team) })
            return try await MalwareScanner().scan(context: context).findings
                .contains { $0.signals.contains { $0.kind == .appleBlockedExtension } }
        }
        #expect(try await blocked(team: "BBB"))
        #expect(try await !blocked(team: "OTHER"))
        #expect(try await !blocked(team: nil))
    }
}

/// Runs a system developer tool on fixture files only.
@discardableResult
func run(_ tool: String, _ arguments: [String]) throws -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: tool)
    process.arguments = arguments
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    return process.terminationStatus
}

@Suite("Sweep's own signature")
struct SelfCheckTests {

    @Test("The running build passes, and a changed copy of an ad-hoc bundle does not")
    func changedCopy() throws {
        #expect(CodeSignatureInspector.selfProblem() == nil)

        let f = Fixture("detect-self")
        let app = f.dir("Sweep.app/Contents/MacOS")
        let binary = app + "/Sweep"
        try FileManager.default.copyItem(atPath: "/bin/ls", toPath: binary)
        try PropertyListSerialization.data(
            fromPropertyList: ["CFBundleExecutable": "Sweep", "CFBundleIdentifier": "test.sweep",
                               "CFBundlePackageType": "APPL"], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: f.root + "/Sweep.app/Contents/Info.plist"))
        try Data("original".utf8).write(to: URL(fileURLWithPath: f.dir("Sweep.app/Contents/Resources") + "/a.txt"))
        #expect(try run("/usr/bin/codesign", ["-f", "-s", "-", f.root + "/Sweep.app"]) == 0)
        #expect(CodeSignatureInspector.selfProblem(at: f.root + "/Sweep.app") == nil)

        try Data("changed".utf8).write(to: URL(fileURLWithPath: f.root + "/Sweep.app/Contents/Resources/a.txt"))
        #expect(CodeSignatureInspector.selfProblem(at: f.root + "/Sweep.app") != nil)
    }
}
