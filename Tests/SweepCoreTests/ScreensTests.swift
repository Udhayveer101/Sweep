import Foundation
import Testing
@testable import SweepCore

@Suite("Screen wording")
struct ScreensTests {
    @Test("Put Back headline says what was deleted for good")
    func headline() {
        func report(_ statuses: [ItemOutcome.Status]) -> CleanupReport {
            CleanupReport(started: Date(), finished: Date(), outcomes: statuses.enumerated().map {
                ItemOutcome(path: "/x/\($0.offset)", displayName: "x", category: .trash, bytes: 1, status: $0.element)
            }, verifiedBytesFreed: 0, cancelled: false)
        }
        #expect(report([.trashed]).putBackHeadline == "1 item(s) went to the Trash")
        #expect(report([.trashed, .deleted]).putBackHeadline.contains("1 deleted for good cannot be put back"))
    }

    @Test("A stopped or earlier protection run can never show a result")
    func protectionRun() {
        var run = ProtectionRun()
        let first = run.start()
        run.stop()
        run.apply(.phase(.signatures), run: first)
        #expect(run.state == .stopped)
        let late = run.finish(run: first, cancelled: false)
        #expect(!late)
        let second = run.start()
        run.apply(.progress(examined: 50, current: ""), run: first)
        #expect(run.examined == 0)
        let stale = run.finish(run: first, cancelled: false)
        #expect(!stale && run.isRunning)
        let cancelled = run.finish(run: second, cancelled: true)
        #expect(!cancelled && run.state == .stopped)
        let third = run.start()
        let accepted = run.finish(run: third, cancelled: false)
        #expect(accepted && run.state == .finished)
    }

    @Test("A blocked folder or a cut-short scan never reads as nothing found")
    func unchecked() {
        var category = CategoryResult(category: .largeOldFiles)
        func report(cancelled: Bool = false) -> ScanReport {
            ScanReport(categories: [category], started: Date(), finished: Date(),
                       cancelled: cancelled, limitedByPermissions: false)
        }
        #expect(report().checkedEverything)
        #expect(!report(cancelled: true).checkedEverything)
        category.unreadableRoots = ["/x/Movies"]
        #expect(!report().checkedEverything)
        #expect(report().uncheckedRoots == ["/x/Movies"])
    }

    @Test("The running total counts a folder found twice once")
    func progress() {
        func item(_ path: String, _ category: SweepCategory, _ bytes: Int64) -> Item {
            Item(category: category, path: path, displayName: path, bytes: bytes,
                 modified: Date(), risk: .safe, rationale: [])
        }
        var progress = ScanProgress()
        progress.add(CategoryResult(category: .userCaches, items: [item("/x/a", .userCaches, 10)]))
        progress.add(CategoryResult(category: .largeOldFiles, items: [item("/x/a/b", .largeOldFiles, 4)]))
        #expect(progress.totalBytes == 10)
        #expect(progress.result(for: .userCaches)?.items.count == 1)
    }

    @Test("Progress updates are held to one per interval")
    func throttle() {
        let throttle = Throttle(interval: 1)
        let start = Date()
        let seen = [0, 0.5, 1.1].map { throttle.allows(at: start.addingTimeInterval($0)) }
        #expect(seen == [true, false, true])
    }

    @Test("The running selection total follows every tick")
    func selection() {
        func item(_ bytes: Int64, _ category: SweepCategory = .userCaches, _ risk: Risk = .safe) -> Item {
            Item(category: category, path: "/x/\(bytes)", displayName: "x", bytes: bytes,
                 modified: Date(), risk: risk, rationale: [])
        }
        let a = item(10), b = item(5, .trash), unknown = item(100, .userCaches, .unknown)
        var selection = ItemSelection([a, b, unknown])
        #expect(selection.count == 2 && selection.bytes == 15 && selection.trashCount == 1)
        selection.set(a, to: true)
        #expect(selection.bytes == 15)
        selection.set(b, to: false)
        selection.set(b, to: false)
        #expect(selection.bytes == 10 && selection.trashCount == 0 && !selection.contains(b.id))
    }

    @Test("Only an exact bundle identifier earns an app's icon")
    func icons() {
        func choose(_ category: SweepCategory, _ attribution: Attribution?, installed: Bool) -> IconChoice {
            IconChoice.choose(category: category, attribution: attribution, bundleID: "com.example.app",
                              isDirectory: true, appInstalled: installed)
        }
        #expect(choose(.userCaches, .exactBundleID, installed: true) == .app("com.example.app"))
        #expect(choose(.userCaches, .nameHeuristic, installed: true) == .folder)
        #expect(choose(.userCaches, .pathConvention, installed: true) == .folder)
        #expect(choose(.appLeftovers, .exactBundleID, installed: false) == .removedApp)
        #expect(choose(.staleInstallers, .exactBundleID, installed: true) == .folder)
    }

    @Test("Previews are refused for anything that should not be read")
    func previews() throws {
        let fixture = Fixture()
        let photo = fixture.file("Pictures/a.jpg", bytes: 10)
        let installer = fixture.file("Downloads/a.dmg", bytes: 10)
        let flagged = fixture.file("Downloads/bad/tool.sh", bytes: 10)
        let policy = PreviewPolicy(home: fixture.root, excluded: [fixture.root + "/Downloads/bad"],
                                   sweepData: fixture.root + "/data")
        #expect(policy.allows(photo))
        #expect(!policy.allows(photo, risk: .unknown))
        #expect(!policy.allows(installer))
        #expect(!policy.allows(flagged))
        #expect(!policy.allows(fixture.root + "/Pictures"))
        let link = fixture.root + "/Pictures/link.jpg"
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: photo)
        #expect(!policy.allows(link))
    }

    @Test("Every problem names itself and a next step")
    func problems() {
        #expect(Set(Problem.allCases.map(\.title)).count == Problem.allCases.count)
        #expect(Problem.allCases.allSatisfy { $0.message.contains("then ") })
    }

    @Test("Search and sort change only what is shown")
    func arrange() {
        func item(_ name: String, _ bytes: Int64, _ modified: TimeInterval) -> Item {
            Item(category: .userCaches, path: "/x/\(name)", displayName: name, bytes: bytes,
                 modified: Date(timeIntervalSince1970: modified), risk: .safe, rationale: [])
        }
        let items = [item("b", 1, 3), item("a", 2, 1), item("c", 3, 2)]
        func names(_ order: ItemOrder, _ search: String = "") -> [String] {
            order.arrange(items, search: search).map(\.displayName)
        }
        #expect(names(.suggested) == ["b", "a", "c"])
        #expect(names(.largest) == ["c", "a", "b"])
        #expect(names(.name) == ["a", "b", "c"])
        #expect(names(.newest) == ["b", "c", "a"])
        #expect(names(.name, "X/C") == ["c"])
    }

    @Test("A skipped folder means the category was not read in full")
    func readInFull() {
        var category = CategoryResult(category: .userCaches)
        category.skipped = [SkipRecord(path: "/x/a", reason: .vanished), SkipRecord(path: "/x/b", reason: .symlink)]
        #expect(category.readInFull)
        category.skipped.append(SkipRecord(path: "/x/c", reason: .cloudOnly))
        #expect(!category.readInFull)
    }

    @Test("Rows that have moved away leave the results")
    func removal() {
        func item(_ path: String) -> Item {
            Item(category: .userCaches, path: path, displayName: path, bytes: 1,
                 modified: Date(), risk: .safe, rationale: [])
        }
        var report = ScanReport(categories: [CategoryResult(category: .userCaches,
                                                           items: [item("/x/a"), item("/x/a/b"), item("/x/ab")])],
                                started: Date(), finished: Date(), cancelled: false, limitedByPermissions: false)
        #expect(report.remove(under: ["/x/a"]).count == 2)
        #expect(report.allItems.map(\.path) == ["/x/ab"])
        #expect(report.totalBytes == 1)
    }

    @Test("The running total stays right over a very long list")
    func manyRows() {
        let items = (0..<50_000).map {
            Item(category: .userCaches, path: "/x/\($0)", displayName: "\($0)", bytes: 2,
                 modified: Date(), risk: .safe, rationale: [])
        }
        var selection = ItemSelection(items)
        for item in items.prefix(100) { selection.set(item, to: false) }
        let (count, bytes) = (selection.count, selection.bytes)
        #expect(count == 49_900)
        #expect(bytes == 99_800)
    }

    @Test("Hidden line appears only when something was hidden")
    func hidden() {
        var category = CategoryResult(category: .userCaches)
        func report() -> ScanReport {
            ScanReport(categories: [category], started: Date(), finished: Date(),
                       cancelled: false, limitedByPermissions: false)
        }
        #expect(report().hiddenLine == nil)
        category.hiddenCount = 3
        #expect(report().hiddenLine?.hasPrefix("3 protected item(s)") == true)
    }
}
