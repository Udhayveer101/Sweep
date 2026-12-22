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

@Suite("Trust this developer")
struct TrustDeveloperTests {
    private let notarized = signature(.notarized, cdhash: "aa", team: "T", signing: "s")

    @Test("Offered for notarized Developer ID code only, as its own choice, anywhere")
    func offered() throws {
        let f = Fixture("developer-offer")
        let tool = f.file("tool", bytes: 8)
        let both = TrustRule.offer(for: finding(tool), signature: { _ in notarized })
        let rule = try #require(both.developer)
        #expect(both.item?.path == tool && rule.path == nil)
        #expect(trusts([rule], notarized, f.file("elsewhere", bytes: 8)))
        #expect(!rule.covers(signature(.notarized, team: "T", signing: "other"), at: tool) { _ in nil })
        #expect(!trusts([rule], signature(.adHoc, team: "T", signing: "s"), tool))
        #expect(!trusts([rule], signature(.revoked, team: "T", signing: "s"), tool))
        #expect(!trusts([rule], notarized, tool, exact: true))
        for status in [CodeSignature.Status.developerID, .appStore] {
            let other = signature(status, team: "T", signing: "s")
            #expect(TrustRule.offer(for: finding(tool), signature: { _ in other }).developer == nil)
        }
    }
}

/// A rule nobody signed must never be believed, however it got into the file.
@Suite("Integrity: forged trust rules")
struct ForgedTrustTests {
    private let integrity = Integrity(keys: MemoryKeys())
    private let found = signature(.adHoc, cdhash: "aa")

    /// Signs honest settings, then puts a cdhash rule for the fixture into the named copies.
    private func forge(_ f: Fixture, mainToo: Bool = true) throws -> (url: URL, tool: String) {
        let url = URL(fileURLWithPath: f.root + "/settings.json")
        let tool = f.file("tool", bytes: 8)
        var settings = Settings()
        settings.protectedPaths = ["/keep"]
        #expect(settings.save(to: url, integrity: integrity))
        settings.trustRules = [TrustRule(name: "tool", path: tool, cdhash: "aa")]
        let forged = try JSONEncoder.sweep.encode(settings)
        for file in (mainToo ? [url] : []) + [Settings.lastGoodURL(for: url)] { try forged.write(to: file) }
        return (url, tool)
    }

    private func expectFlagged(_ loaded: Settings.Loaded, _ tool: String) {
        #expect(loaded.needsReview)
        #expect(loaded.settings.trustRules == nil, "so confirming cannot sign it")
        #expect(loaded.settings.protectedPaths == ["/keep"])
        #expect(!trusts(loaded.settings.trustRules ?? [], found, tool))
    }

    @Test("Edited under an old signature")
    func wrong() throws {
        let f = Fixture("forged-wrong")
        let (url, tool) = try forge(f)
        expectFlagged(Settings.open(at: url, integrity: integrity), tool)
    }

    @Test("The signature deleted: rejected, and the file is kept on confirming")
    func unsigned() throws {
        let f = Fixture("forged-unsigned")
        let (url, tool) = try forge(f)
        for file in [url, Settings.lastGoodURL(for: url)] {
            try FileManager.default.removeItem(at: Integrity.signatureURL(for: file))
        }
        let loaded = Settings.open(at: url, integrity: integrity)
        expectFlagged(loaded, tool)
        #expect(loaded.settings.replaceUnreadable(at: url, integrity: integrity))
        let after = Settings.open(at: url, integrity: integrity)
        #expect(!after.needsReview && after.settings.trustRules == nil)
        #expect(try FileManager.default.contentsOfDirectory(atPath: f.root)
            .contains { $0.hasPrefix("settings.unreadable") })
    }

    @Test("No key to check with")
    func noKey() throws {
        let f = Fixture("forged-nokey")
        let (url, tool) = try forge(f)
        expectFlagged(Settings.open(at: url, integrity: Integrity(keys: MemoryKeys())), tool)
    }

    @Test("A corrupted settings file and a rule added to the last good copy")
    func lastGood() throws {
        let f = Fixture("forged-last-good")
        let (url, tool) = try forge(f, mainToo: false)
        try Data("{".utf8).write(to: url)
        let loaded = Settings.open(at: url, integrity: integrity)
        #expect(loaded.problem != nil)
        expectFlagged(loaded, tool)
    }

    @Test("A rule that cannot be read does not cost the protected list")
    func malformed() throws {
        let settings = try JSONDecoder.sweep.decode(
            Settings.self, from: Data(#"{"protectedPaths":["/keep"],"trustRules":[{"id":1}]}"#.utf8))
        #expect(settings.protectedPaths == ["/keep"] && settings.trustRules == nil)
    }
}
