import Foundation
import Testing
@testable import SweepCore

@Suite("Safety rules: Spotlight evidence")
struct SpotlightEvidenceTests {

    /// What macOS returns for a path it never indexed: file-system attributes and an invented
    /// last-used date equal to the write time.
    let unindexed = MetadataReader(spotlight: { _ in
        ["kMDItemFSName": "App.dmg", "kMDItemFSSize": 1,
         "kMDItemLastUsedDate": Date().addingTimeInterval(-900 * days)]
    })

    @Test("File-system attributes alone are not evidence, so an old installer is not safe")
    func unindexedIsUnknown() {
        let f = Fixture()
        let path = f.file("Downloads/App.dmg", bytes: 5_000_000, age: 900 * days)
        let evidence = unindexed.evidence(for: path)
        #expect(evidence.lastUsed == nil)
        #expect(evidence.metadataUnavailable)
        let v = f.engine.classify(path: path, category: .staleInstallers, evidence: evidence,
                                  bytes: 5_000_000, attribution: nil)
        #expect(v.risk == .review)
    }

    @Test("The last-used attribute is read directly, but cannot make an unindexed item high confidence")
    func lastUsedAttribute() {
        let f = Fixture()
        let path = f.file("Downloads/App.dmg")
        var words = [Int64(1_700_000_000).littleEndian, Int64(0).littleEndian]
        _ = setxattr(path, "com.apple.lastuseddate#PS", &words, 16, 0, 0)
        let evidence = unindexed.evidence(for: path)
        #expect(evidence.lastUsed == Date(timeIntervalSince1970: 1_700_000_000))
        #expect(evidence.confidence(for: .staleInstallers) == .low)
    }
}

/// Stands in for iCloud: everything at or under `root` syncs.
func syncing(_ root: String, _ state: CloudState = CloudState()) -> @Sendable (String) -> CloudState? {
    { $0 == root || FS.isDescendant($0, of: root) ? state : nil }
}

@Suite("Safety rules: iCloud sync")
struct CloudSyncTests {
    let old = UsageEvidence(modified: Date().addingTimeInterval(-400 * days),
                            added: Date().addingTimeInterval(-400 * days))

    @Test("A synced item is never pre-ticked in any category, and says why")
    func neverPreTicked() {
        let f = Fixture()
        let desktop = f.dir("Desktop")
        // Only the folder answers: the item inherits it from its ancestor.
        let engine = SafetyEngine(home: f.root, cloudState: { $0 == desktop ? CloudState() : nil })
        let path = f.file("Desktop/App.dmg")
        for category in SweepCategory.allCases {
            let v = engine.classify(path: path, category: category, evidence: old, bytes: 500_000_000,
                                    attribution: .exactBundleID)
            #expect(v.risk != .safe, "\(category)")
            #expect(v.rationale.contains { $0.detail.contains("on all devices") }, "\(category)")
        }
    }

    @Test("A file that is not uploaded, or is in conflict, is never offered")
    func notUploaded() {
        let f = Fixture()
        let path = f.file("Desktop/draft.mov")
        for state in [CloudState(isUploaded: false), CloudState(hasConflicts: true)] {
            let engine = SafetyEngine(home: f.root, cloudState: syncing(path, state))
            #expect(engine.eligibility(of: path) == .cloudNotReady)
        }
        #expect(SafetyEngine(home: f.root, cloudState: syncing(path)).eligibility(of: path) == nil)
    }
}

@Suite("Safety rules: Trash")
struct TrashRuleTests {
    let now = Date()

    func verdict(_ evidence: UsageEvidence) -> SafetyEngine.Verdict {
        let f = Fixture()
        return f.engine.classify(path: f.root + "/.Trash/x", category: .trash, evidence: evidence,
                                 bytes: 5_000_000, attribution: nil, now: now)
    }

    @Test("Age in the Trash comes from the date added, not the edit date")
    func dateAdded() {
        let justTrashed = verdict(UsageEvidence(modified: now.addingTimeInterval(-730 * days), added: now))
        #expect(justTrashed.risk == .review)
        #expect(!justTrashed.rationale.contains { $0.detail.contains("over 30") })
        let longAgo = verdict(UsageEvidence(modified: now, added: now.addingTimeInterval(-90 * days)))
        #expect(longAgo.risk == .safe)
        #expect(verdict(UsageEvidence(modified: now.addingTimeInterval(-730 * days))).risk == .review)
    }

    @Test("A two-year-old file trashed just now is read as trashed just now")
    func realReader() async throws {
        let f = Fixture()
        f.file(".Trash/old.bin", age: 730 * days)
        f.file(".Trash/folder/inner.bin")
        f.ageTree(".Trash/folder", age: 730 * days)
        let result = await TrashScanner().scan(f.context())
        #expect(result.items.count == 2)
        #expect(result.items.allSatisfy { $0.risk == .review })
    }

    @Test("Trash items never arrive ticked, even when safe")
    func neverTicked() {
        let item = Item(category: .trash, path: "/u/.Trash/x", displayName: "x", bytes: 5_000_000,
                        modified: now, risk: .safe, rationale: [])
        let out = RecommendationEngine().apply(to: [CategoryResult(category: .trash, items: [item])])
        #expect(out[0].items.map(\.autoSelected) == [false])
    }
}
