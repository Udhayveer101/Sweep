import Foundation
import Testing
@testable import SweepCore

/// A signature the scanner is told it read, so no test depends on a real identity.
func fakeSignature(_ status: CodeSignature.Status, cdhash: String? = nil, teamID: String? = nil,
                   signingID: String? = nil) -> CodeSignature {
    CodeSignature(status: status, cdhash: cdhash, teamID: teamID, signingID: signingID,
                  leafCertificateSHA256: nil, isHardenedRuntime: false,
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
