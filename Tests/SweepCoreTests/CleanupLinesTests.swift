import Foundation
import Testing
@testable import SweepCore

@Suite("Left out lists, snapshot line, project groups and Never Show on nested rows")
struct CleanupLinesTests {
    private func item(_ path: String, _ category: SweepCategory = .userCaches,
                      rules: [String] = []) -> Item {
        Item(category: category, path: path, displayName: path, bytes: 1, modified: Date(), risk: .review,
             rationale: rules.map { Rationale(rule: $0, detail: "") })
    }

    private func report(_ categories: [CategoryResult]) -> ScanReport {
        ScanReport(categories: categories, started: Date(), finished: Date(),
                   cancelled: false, limitedByPermissions: false)
    }

    @Test("A parent and a child of a hidden path go, a sibling stays, and one category agrees")
    func nested() {
        var caches = CategoryResult(category: .userCaches,
                                    items: [item("/x/a"), item("/x/a/b/c"), item("/x/a/d"), item("/x/ab")])
        caches.leftOut = [LeftOut(path: "/x/a/b", bytes: 1, reason: .inUse),
                          LeftOut(path: "/x/z", bytes: 1, reason: .inUse)]
        let logs = CategoryResult(category: .userLogs, items: [item("/x", .userLogs), item("/y", .userLogs)])
        var settings = Settings()
        settings.neverShow = ["/x/a/b"]

        let whole = NeverShow.apply(settings, needsReview: false, to: report([caches, logs]))
        #expect(whole.report.allItems.map(\.path) == ["/x/a/d", "/x/ab", "/y"])
        #expect(whole.hidden == 3)
        #expect(whole.report.leftOut.map(\.path) == ["/x/z"])
        for (index, category) in [caches, logs].enumerated() {
            let one = NeverShow.apply(settings, needsReview: false, to: category)
            #expect(one.items.map(\.path) == whole.report.categories[index].items.map(\.path))
        }
    }

    @Test("In use and protected are counted apart, and the protected line is not said twice")
    func groups() {
        var category = CategoryResult(category: .userCaches)
        category.leftOut = [LeftOut(path: "/x/a", bytes: 5, reason: .inUse, app: "Keep"),
                            LeftOut(path: "/x/b", bytes: 7, reason: .containsProtected)]
        category.hiddenCount = 3
        let found = report([category])
        let groups = found.leftOutGroups
        #expect(groups.map(\.title) == ["1 item in use", "1 item protected"])
        #expect(groups.map(\.bytes) == [5, 7])
        #expect(groups.last?.note.contains("2 more") == true)
        #expect(groups.first?.items.first?.explanation.hasPrefix("Keep is running") == true)
        #expect(found.hiddenLine == nil)
        #expect(report([CategoryResult(category: .userCaches)]).leftOutGroups.isEmpty)
    }

    @Test("Unchecked snapshots never read as none")
    func snapshots() {
        #expect(LocalSnapshots.listed([]).line == "No Time Machine local snapshots.")
        #expect(LocalSnapshots.couldNotCheck.line.contains("could not be checked"))
        #expect(LocalSnapshots.listed(["a", "b"]).line.hasPrefix("2 "))
    }

    @Test("A full scan finds build folders and they group under their project")
    func projects() async throws {
        let f = Fixture("cleanup-lines-project")
        f.file("code/web/package.json", bytes: 10)
        f.file("code/web/node_modules/x/index.js", bytes: 4000)
        let found = try await ScanOrchestrator(scanners: [DeveloperJunkScanner()]).scan(context: f.context())
        let rows = found.allItems
        #expect(rows.map(\.project) == [f.root + "/code/web"])
        #expect(rows.allSatisfy { !$0.autoSelected })
        let groups = ProjectGroup.grouping(rows + [item("/x/loose")])
        #expect(groups.map(\.title) == [nil, "web, in active use"])
    }

    @Test("The Office cache is still unticked after recommendation")
    func office() async {
        let f = Fixture("cleanup-lines-office")
        let rule = GroupContainerRule.officeCaches[0]
        f.file("Library/Group Containers/\(rule.group)/\(rule.subfolder)/blob", bytes: 4000)
        var result = CategoryResult(category: .userCaches)
        CacheScanner().officeSharedCache(f.context(), into: &result)
        let rows = RecommendationEngine().apply(to: [result])[0].items
        #expect(!rows.isEmpty && rows.allSatisfy { !$0.autoSelected })
    }
}
