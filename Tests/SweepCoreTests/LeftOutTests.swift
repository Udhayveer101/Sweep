import Foundation
import Testing
@testable import SweepCore

@Suite("Left out of a scan")
struct LeftOutTests {
    @Test("An open app's cache is counted with its app and size, and is not offered")
    func inUse() async {
        let f = Fixture()
        f.file("Library/Caches/com.example.keep/blob", bytes: 3_000_000)
        let app = f.dir("Apps/Keep.app/Contents")
        try? PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.example.keep"],
                                            format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: app + "/Info.plist"))
        let running = RunningApps(bundleIDs: ["com.example.keep"], bundlePaths: [f.root + "/Apps/Keep.app"])

        let result = await CacheScanner().scan(f.context(running: running))

        #expect(result.items.isEmpty && result.totalBytes == 0)
        #expect(result.inUse.map(\.app) == ["Keep"])
        #expect(result.inUse.first?.bytes ?? 0 >= 3_000_000)
        #expect(result.protectedItems.isEmpty && result.hiddenCount == 0)
    }

    @Test("Protected things are listed with their reason, once per path across the report")
    func protected() async {
        let f = Fixture()
        f.file("Library/Caches/Sweep/blob")
        f.file("Library/Caches/com.apple.thing/blob")
        f.file("Documents/.ssh/id")
        let mine = f.dir("Downloads/keep")
        f.file("Downloads/keep/a.dmg")
        var policy = SafetyPolicy()
        policy.userProtectedPaths = [mine]
        let ctx = f.context(policy: policy)

        let caches = await CacheScanner().scan(ctx)
        let large = await LargeFileScanner(minimumBytes: 1_000_000, unopenedDays: 0).scan(ctx)
        let report = ScanReport(categories: [caches, large, large], started: Date(), finished: Date(),
                                cancelled: false, limitedByPermissions: false)

        let reasons = Dictionary(uniqueKeysWithValues: report.protectedItems.map {
            (String($0.path.dropFirst(f.root.count + 1)), $0.reason)
        })
        #expect(reasons == ["Library/Caches/Sweep": .protectedLocation,
                            "Library/Caches/com.apple.thing": .appleSoftware,
                            "Documents/.ssh": .protectedLocation,
                            "Downloads/keep": .userProtected])
        #expect(caches.hiddenCount == 2 && report.inUse.isEmpty)
        #expect(report.protectedItems.allSatisfy { $0.bytes > 0 })
    }
}

@Suite("iCloud Trash, large leftovers and local snapshots")
struct ReadOnlyExtrasTests {
    @Test("Both iCloud Trash folders are shown with a size and are never removed")
    func iCloudTrash() async {
        let f = Fixture()
        let paths = ["Library/Mobile Documents/.Trash", "Library/Mobile Documents/com~apple~CloudDocs/.Trash"]
        paths.forEach { f.file($0 + "/gone.bin") }
        let items = await TrashScanner().scan(f.context()).items
        #expect(items.map(\.displayName) == ["iCloud Trash", "iCloud Drive Trash"])
        #expect(items.allSatisfy { $0.category == .trash && $0.displayOnly == true && !$0.isSelectable && !$0.autoSelected })
        let report = f.executor().run(items: items)
        #expect(report.outcomes.map(\.status) == [.skipped, .skipped])
        #expect(paths.allSatisfy { FS.exists(f.root + "/" + $0 + "/gone.bin") })
    }

    @Test("A leftover over 500 MB is for review, a smaller one is not held for its size")
    func largeLeftover() {
        let f = Fixture()
        let path = f.file("Library/Application Support/com.gone.app/blob")
        let old = UsageEvidence(modified: Date().addingTimeInterval(-400 * days))
        func verdict(_ bytes: Int64) -> SafetyEngine.Verdict {
            f.engine.classify(path: (path as NSString).deletingLastPathComponent, category: .appLeftovers,
                              evidence: old, bytes: bytes, attribution: .exactBundleID)
        }
        #expect(verdict(1_000).risk == .safe)
        #expect(verdict(600_000_000).risk == .review)
        #expect(verdict(600_000_000).rationale.contains { $0.rule == "Large leftover" })
    }

    @Test("Local snapshots are listed, and anything else reads as could not check")
    func snapshots() {
        func check(_ status: Int32, _ text: String) -> LocalSnapshots {
            LocalSnapshots.check { _, _, _ in CommandOutput(status: status, text: text) }
        }
        let name = "com.apple.TimeMachine.2026-12-01-101010.local"
        #expect(check(0, "Snapshots for disk /:\n\(name)\n") == .listed([name]))
        #expect(check(0, "Snapshots for disk /:\n") == .listed([]))
        #expect(check(0, "Snapshots for volume group containing disk /:\n\(name)\n") == .listed([name]))
        #expect(check(1, "Snapshots for disk /:\n") == .couldNotCheck)
        #expect(check(0, "tmutil: something went wrong") == .couldNotCheck)
        #expect(LocalSnapshots.check { _, _, _ in nil } == .couldNotCheck)
    }
}
