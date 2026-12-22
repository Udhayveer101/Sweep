import Foundation
import Testing
@testable import SweepCore

@Suite("Shown-only and synced wording")
struct ShownOnlyWordingTests {
    private func item(_ name: String, _ bytes: Int64, category: SweepCategory = .largeOldFiles,
                      synced: Bool = false) -> Item {
        Item(category: category, path: "/x/" + name, displayName: name, bytes: bytes, modified: Date(),
             risk: .review, rationale: synced ? [Rationale(rule: Rationale.syncedRule, detail: "")] : [])
    }

    @Test("Shown-only rows are left out of counts and added to totals as a note")
    func shownOnly() {
        let shown = item("sim", 1_000_000).shownOnly("Delete it in Xcode.")
        let mixed = CategoryResult(category: .largeOldFiles, items: [item("a", 10), shown])
        #expect(mixed.removableCount == 1 && mixed.shownOnlyBytes == 1_000_000 && mixed.totalBytes == 10)
        #expect(mixed.shownOnlyNote == "+ \(Format.bytes(1_000_000)) shown only")
        #expect(shown.shownOnlyHelp == "Delete it in Xcode.")
        let summary = RecommendationEngine().summary(for: mixed)
        #expect(summary.hasPrefix("1 item(s),") && summary.hasSuffix("shown only."))
        let only = CategoryResult(category: .largeOldFiles, items: [shown])
        #expect(RecommendationEngine().summary(for: only).hasPrefix("Nothing Sweep can clean. + "))
        #expect(CategoryResult(category: .largeOldFiles, items: [item("a", 10)]).shownOnlyNote == nil)
    }

    @Test("The confirmation names synced items and follows unticking")
    func confirm() {
        let trash = item("old", 1, category: .trash), cloud = item("a.pdf", 2, synced: true), plain = item("b", 3)
        var selection = ItemSelection([trash, cloud, plain])
        #expect(selection.confirmMessage.hasPrefix("1 item(s) already in the Trash will be deleted for good."))
        #expect(selection.confirmMessage.contains("(a.pdf): cleaning removes it on every device."))
        #expect(selection.confirmMessage.contains("The other 2 item(s) go to the Trash."))
        selection.set(cloud, to: false)
        #expect(!selection.confirmMessage.contains("every device"))
    }
}

@Suite("Opening a category during a scan")
struct ScanProgressListTests {
    @Test("A finished category lists what the report would, not what is inside another")
    func listed() {
        func item(_ path: String, _ category: SweepCategory, _ bytes: Int64) -> Item {
            Item(category: category, path: path, displayName: path, bytes: bytes, modified: Date(),
                 risk: .safe, rationale: [])
        }
        var progress = ScanProgress()
        progress.add(CategoryResult(category: .largeOldFiles, items: [item("/x/a/b", .largeOldFiles, 4)]))
        #expect(progress.result(for: .largeOldFiles)?.items.count == 1)
        progress.add(CategoryResult(category: .userCaches,
                                    items: [item("/x/c", .userCaches, 1), item("/x/a", .userCaches, 10)]))
        #expect(progress.result(for: .largeOldFiles)?.items.isEmpty == true)
        #expect(progress.result(for: .userCaches)?.items.map(\.path) == ["/x/a", "/x/c"])
        #expect(progress.totalBytes == 11)
        #expect(progress.result(for: .trash) == nil)
    }
}
