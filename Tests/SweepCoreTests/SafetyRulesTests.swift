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
