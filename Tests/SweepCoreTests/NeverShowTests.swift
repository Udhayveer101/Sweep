import Foundation
import Testing
@testable import SweepCore

@Suite("6.3 never show")
struct NeverShowTests {
    private let integrity = Integrity(keys: MemoryKeys())

    private func report(_ paths: [String]) -> ScanReport {
        let items = paths.map {
            Item(category: .userCaches, path: $0, displayName: $0, bytes: 10, modified: Date(),
                 fileCount: 1, risk: .safe, confidence: .high, evidence: nil, rationale: [],
                 autoSelected: true)
        }
        return ScanReport(categories: [CategoryResult(category: .userCaches, items: items)],
                          started: Date(), finished: Date(), cancelled: false, limitedByPermissions: false)
    }

    @Test("A listed path is hidden and counted, and returns when unlisted")
    func hides() {
        var settings = Settings()
        settings.neverShow = ["/c/one"]
        let applied = settings.applyingNeverShow(to: report(["/c/one", "/c/one-more"]))
        #expect(applied.hidden == 1)
        #expect(applied.report.allItems.map(\.path) == ["/c/one-more"])
        #expect(applied.report.totalBytes == 10)
        settings.neverShow = []
        #expect(settings.applyingNeverShow(to: report(["/c/one"])).hidden == 0)
    }

    @Test("A forged entry hides nothing")
    func forged() throws {
        for attack in ["edit", "unsign", "nokey"] {
            let f = Fixture("never-\(attack)")
            let url = URL(fileURLWithPath: f.root + "/settings.json")
            var settings = Settings()
            #expect(settings.save(to: url, integrity: integrity))
            settings.neverShow = ["/c/evil"]
            let forged = try JSONEncoder.sweep.encode(settings)
            for file in [url, Settings.lastGoodURL(for: url)] {
                try forged.write(to: file)
                if attack == "unsign" { try FileManager.default.removeItem(at: Integrity.signatureURL(for: file)) }
            }
            let loaded = Settings.open(at: url, integrity: attack == "nokey" ? Integrity(keys: MemoryKeys()) : integrity)
            #expect(loaded.needsReview, "\(attack)")
            #expect(loaded.settings.neverShow == nil, "\(attack)")
        }
    }

    @Test("An edited list warns and the last good copy is used")
    func lastGood() throws {
        let f = Fixture("never-last-good")
        let url = URL(fileURLWithPath: f.root + "/settings.json")
        var settings = Settings()
        settings.neverShow = ["/c/mine"]
        #expect(settings.save(to: url, integrity: integrity))
        settings.neverShow = ["/c/evil"]
        try JSONEncoder.sweep.encode(settings).write(to: url)
        let loaded = Settings.open(at: url, integrity: integrity)
        #expect(loaded.problem != nil)
        #expect(loaded.settings.neverShow == ["/c/mine"])
    }
}
