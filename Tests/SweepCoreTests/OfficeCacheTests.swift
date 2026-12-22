import Foundation
import Testing
@testable import SweepCore

@Suite("Office shared cache, the one cleanable Group Containers folder")
struct OfficeCacheTests {
    private let container = "Library/Group Containers/UBF8T346G9.Office"
    private var cache: String { container + "/Library/Caches" }

    private func row(_ path: String) -> Item {
        Item(category: .userCaches, path: path, displayName: "row", bytes: 1, modified: .distantFuture,
             risk: .review, rationale: [])
    }

    private func scan(_ f: Fixture, running: RunningApps = .none) async -> CategoryResult {
        var result = CategoryResult(category: .userCaches)
        CacheScanner().officeSharedCache(f.context(running: running), into: &result)
        return RecommendationEngine().apply(to: [result])[0]
    }

    @Test("The cache is offered unticked, goes to the Trash, and Put Back returns it")
    func cleanAndPutBack() async {
        let f = Fixture()
        let blob = f.file(cache + "/a")
        let items = await scan(f).items
        #expect(items.count == 1)
        #expect(items.allSatisfy { $0.risk == .review && !$0.autoSelected && $0.isSelectable })
        let report = f.executor().run(items: items)
        #expect(report.outcomes.map(\.status) == [.trashed])
        #expect(!FS.exists(f.root + "/" + cache))
        #expect(FS.exists(f.root + "/" + container))
        let restored = await Restorer().restore(report)
        #expect(restored.failed.isEmpty)
        #expect(FS.exists(blob))
    }

    @Test("The container, a sibling folder and another app's container are refused")
    func onlyTheCache() {
        let f = Fixture()
        f.file(cache + "/a")
        f.file(container + "/Library/Preferences/p")
        f.file("Library/Group Containers/TEAM.other/Library/Caches/a")
        let paths = [container, container + "/Library", container + "/Library/Preferences",
                     "Library/Group Containers/TEAM.other/Library/Caches"].map { f.root + "/" + $0 }
        let report = f.executor().run(items: paths.map(row))
        #expect(report.outcomes.map(\.status) == Array(repeating: .skipped, count: 4))
        #expect(report.outcomes.allSatisfy { $0.reason == SafetyEngine.Refusal.protectedLocation.rawValue })
        #expect(paths.allSatisfy(FS.exists))
    }

    @Test("While an Office app runs there is no row, and the executor says in use")
    func running() async {
        let f = Fixture()
        f.file(cache + "/a")
        let word = RunningApps(bundleIDs: ["com.microsoft.Word"])
        let result = await scan(f, running: word)
        #expect(result.items.isEmpty)
        #expect(result.inUse.map(\.path) == [f.root + "/" + cache])
        let report = f.executor().run(items: [row(f.root + "/" + cache)], runningApps: word)
        #expect(report.outcomes.map(\.reason) == [SafetyEngine.Refusal.inUse.rawValue])
        #expect(FS.exists(f.root + "/" + cache + "/a"))
    }

    @Test("A link inside the cache, or in place of it, keeps it")
    func links() async throws {
        let f = Fixture()
        f.file(cache + "/a")
        let mine = f.file("Documents/mine")
        try FileManager.default.createSymbolicLink(atPath: f.root + "/" + cache + "/link", withDestinationPath: mine)
        let items = await scan(f).items
        #expect(items.map(\.displayOnly) == [true])
        let report = f.executor().run(items: [row(f.root + "/" + cache)])
        #expect(report.outcomes.map(\.reason) == [SafetyEngine.Refusal.containsSymlink.rawValue])
        #expect(FS.exists(mine) && FS.exists(f.root + "/" + cache + "/a"))

        let g = Fixture()
        g.file("Documents/real/a")
        g.dir(container + "/Library")
        try FileManager.default.createSymbolicLink(atPath: g.root + "/" + cache,
                                                   withDestinationPath: g.root + "/Documents/real")
        let swapped = g.executor().run(items: [row(g.root + "/" + cache)])
        #expect(swapped.outcomes.map(\.status) == [.skipped])
        #expect(FS.exists(g.root + "/Documents/real/a"))
    }
}
