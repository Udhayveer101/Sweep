import Foundation
import Testing
@testable import SweepCore

private func signature(_ status: CodeSignature.Status, cdhash: String? = nil,
                       team: String? = nil, signing: String? = nil) -> CodeSignature {
    CodeSignature(status: status, cdhash: cdhash, teamID: team, signingID: signing,
                  leafCertificateSHA256: nil, isHardenedRuntime: false,
                  designatedRequirementMismatch: false, rawStatus: 0)
}

private func finding(_ path: String, _ signals: [Signal] = []) -> Finding {
    Finding(path: path, displayName: "tool", bytes: 8, threat: .suspicious, confidence: .low,
            signals: signals, sha256: SHA256Digest.digest(ofItemAt: path))
}

private func trusts(_ rules: [TrustRule], _ found: CodeSignature, _ path: String,
                    exact: Bool = false) -> Bool {
    TrustBaseline().adding(rules).evaluate(signature: found, exactMatch: exact, path: path) != .untrusted
}

@Suite("Trust this item")
struct TrustItemTests {
    @Test("An unsigned program is trusted at its path until it changes")
    func unsigned() throws {
        let f = Fixture("trust-unsigned")
        let tool = f.file("bin/tool", bytes: 8)
        let offer = TrustRule.offer(for: finding(tool), signature: { _ in signature(.unsigned) })
        let rule = try #require(offer.item)
        #expect(offer.developer == nil)
        #expect(trusts([rule], signature(.unsigned), tool))
        #expect(!trusts([rule], signature(.unsigned), f.file("bin/copy", bytes: 8)), "another path")
        try Data("changed".utf8).write(to: URL(fileURLWithPath: tool))
        #expect(!trusts([rule], signature(.unsigned), tool))
    }

    @Test("An ad-hoc program is pinned to its code, not to names anyone can write")
    func adHoc() throws {
        let f = Fixture("trust-adhoc")
        let tool = f.file("tool", bytes: 8)
        let found = signature(.adHoc, cdhash: "aa", team: "T", signing: "s")
        let rule = try #require(TrustRule.offer(for: finding(tool), signature: { _ in found }).item)
        #expect(rule.teamID == nil && rule.cdhash == "aa")
        #expect(trusts([rule], found, tool))
        #expect(!trusts([rule], signature(.adHoc, cdhash: "bb", team: "T", signing: "s"), tool))
    }

    @Test("A signed program is trusted by path and signer, through updates")
    func signed() throws {
        let f = Fixture("trust-signed")
        let tool = f.file("tool", bytes: 8)
        let found = signature(.developerID, cdhash: "aa", team: "T", signing: "s")
        let rule = try #require(TrustRule.offer(for: finding(tool), signature: { _ in found }).item)
        #expect(trusts([rule], signature(.developerID, cdhash: "bb", team: "T", signing: "s"), tool))
        #expect(!rule.covers(signature(.developerID, team: "X", signing: "s"), at: tool) { _ in nil })
        #expect(!rule.covers(signature(.adHoc, team: "T", signing: "s"), at: tool) { _ in nil })
    }

    @Test("Exact matches and revoked or broken signatures win, and are not offered")
    func alwaysWin() throws {
        let f = Fixture("trust-win")
        let tool = f.file("tool", bytes: 8)
        let found = signature(.unsigned)
        let rule = try #require(TrustRule.offer(for: finding(tool), signature: { _ in found }).item)
        #expect(!trusts([rule], found, tool, exact: true))
        for status in [CodeSignature.Status.revoked, .tampered, .undetermined] {
            #expect(!trusts([rule], signature(status), tool))
            let offer = TrustRule.offer(for: finding(tool), signature: { _ in signature(status) })
            #expect(offer.item == nil && offer.developer == nil)
        }
        for signal in [Signal(kind: .knownMalwareHash, detail: "d", source: "s"),
                       Signal(kind: .blocklistedCertificate, detail: "d", source: "s"),
                       Signal(kind: .contentRuleMatch, detail: "d", source: "XProtect")] {
            #expect(TrustRule.offer(for: finding(tool, [signal]), signature: { _ in found }).item == nil)
        }
    }

    @Test("Nothing is offered for an item that changed since the scan")
    func changed() throws {
        let f = Fixture("trust-changed")
        let tool = f.file("tool", bytes: 8)
        let scanned = finding(tool)
        try Data("swapped".utf8).write(to: URL(fileURLWithPath: tool))
        #expect(TrustRule.offer(for: scanned, signature: { _ in signature(.unsigned) }).item == nil)
    }

    @Test("Rules are kept in settings and come back")
    func stored() throws {
        let f = Fixture("trust-stored")
        let url = URL(fileURLWithPath: f.root + "/settings.json")
        let integrity = Integrity(keys: MemoryKeys())
        var settings = Settings()
        settings.trustRules = [TrustRule(name: "tool", path: "/x/tool", digest: "d")]
        #expect(settings.save(to: url, integrity: integrity))
        let loaded = Settings.open(at: url, integrity: integrity)
        #expect(!loaded.needsReview)
        #expect(loaded.settings.trustRules?.map(\.id) == settings.trustRules?.map(\.id))
    }
}
