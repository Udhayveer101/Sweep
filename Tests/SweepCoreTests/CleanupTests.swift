import Foundation
import Testing
@testable import SweepCore

/// An item measured the way a scanner measures it, including what the walk saw.
private func scanned(_ path: String, category: SweepCategory = .userCaches) -> Item {
    let walk = FS.aggregate(path)
    return Item(category: category, path: path,
                displayName: (path as NSString).lastPathComponent,
                bytes: walk.bytes, modified: walk.newestModification,
                risk: .safe, rationale: [], autoSelected: true,
                measured: Item.Measurement(walk))
}

/// A cache folder old enough that only its contents can give a change away.
private func agedTree(_ f: Fixture) -> String {
    f.file("Library/Caches/app/1/2/3/4/5/6/7/8/old.bin", bytes: 4096)
    f.ageTree("Library/Caches/app", age: 90 * days)
    return f.root + "/Library/Caches/app"
}

@Suite("Whole-tree re-check")
struct RecheckTests {

    @Test("A file added eight levels deep is noticed even with an old date")
    func deepAddition() {
        let f = Fixture()
        let target = agedTree(f)
        let item = scanned(target)
        let added = f.file("Library/Caches/app/1/2/3/4/5/6/7/8/new.bin", bytes: 4096)
        f.ageTree("Library/Caches/app", age: 90 * days)

        let report = f.executor().run(items: [item])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(report.outcomes.first?.reason == SafetyEngine.Refusal.changed.rawValue)
        #expect(FS.exists(added))
    }

    @Test("A folder that cannot be read is never removed")
    func unreadable() throws {
        let f = Fixture()
        let target = agedTree(f)
        let item = scanned(target)
        let locked = target + "/1/2"
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: locked)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: locked) }

        let report = f.executor().run(items: [item])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(report.outcomes.first?.reason?.isEmpty == false)
        #expect(FS.exists(target))
    }

    @Test("Running out of time skips the item and says why")
    func outOfTime() {
        let f = Fixture()
        let target = agedTree(f)
        var executor = f.executor()
        executor.recheckSeconds = 0
        let report = executor.run(items: [scanned(target)])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(report.outcomes.first?.reason?.contains("too many files") == true)
        #expect(FS.exists(target))
    }

    @Test("What a real scan stores survives recommendation and lets an unchanged item be cleaned")
    func throughTheScan() async throws {
        let f = Fixture()
        f.file("Library/Caches/com.example.gone/a/x.bin", bytes: 20_000_000)
        f.ageTree("Library/Caches/com.example.gone", age: 90 * days)

        let report = try await ScanOrchestrator(scanners: [CacheScanner()]).scan(context: f.context())
        let item = try #require(report.allItems.first)
        #expect(item.measured?.fileCount == 1)
        #expect(f.executor().run(items: [item]).outcomes.first?.status == .trashed)
    }
}

@Suite("Folders that hold something protected")
struct HeldInsideTests {

    @Test("A key folder or photo library nested inside keeps the whole folder",
          arguments: ["deep/er/.ssh/id_ed25519", "old/Family.photoslibrary/db.bin", "x/Keychains/a.db"])
    func nestedNames(inside: String) {
        let f = Fixture()
        let child = f.file("Library/Caches/app/" + inside, bytes: 4096)
        let report = f.executor().run(items: [scanned(f.root + "/Library/Caches/app")])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(report.outcomes.first?.reason?.isEmpty == false)
        #expect(FS.exists(child))
    }

    @Test("A path the user protected keeps every folder above it")
    func userListed() {
        let f = Fixture()
        let child = f.file("Library/Caches/app/keep/me.bin", bytes: 4096)
        var policy = SafetyPolicy()
        policy.userProtectedPaths = [f.root + "/Library/Caches/app/keep"]
        let engine = SafetyEngine(home: f.root, policy: policy)
        let report = f.executor(engine).run(items: [scanned(f.root + "/Library/Caches/app")])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(report.outcomes.first?.reason?.isEmpty == false)
        #expect(FS.exists(child))
    }

    @Test("A folder above a fixed protected location is refused")
    func fixedLocation() {
        let f = Fixture()
        let child = f.file("Library/Keychains/login.db", bytes: 4096)
        let report = f.executor().run(items: [scanned(f.root + "/Library")])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(FS.exists(child))
    }
}

/// A snapshot with one process, so no test depends on what this Mac happens to be running.
private func running(_ name: String, paths: [String] = [], blind: Bool = false) -> ProcessSnapshot {
    ProcessSnapshot(processes: [.init(name: name, paths: paths, blind: blind)])
}

@Suite("In use")
struct InUseTests {

    @Test("A file a process has open keeps its folder, and the reason names the process")
    func openFile() {
        let f = Fixture()
        let file = f.file("Library/Caches/app/a.db", bytes: 4096)
        var executor = f.executor()
        // Kernel paths keep /private, which the scanned path does not.
        let raw = file.hasPrefix("/var/") ? "/private" + file : file
        executor.processes = { running("Editor", paths: [raw]) }
        let report = executor.run(items: [scanned(f.root + "/Library/Caches/app")])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(report.outcomes.first?.inUseBy == "Editor")
        #expect(FS.exists(file))
    }

    @Test("The real check sees a file held open by another process")
    func liveCheck() async throws {
        let f = Fixture()
        let file = f.file("Library/Caches/app/a.log", bytes: 4096)
        let item = scanned(f.root + "/Library/Caches/app")
        let tail = Process()
        tail.executableURL = URL(fileURLWithPath: "/usr/bin/tail")
        tail.arguments = ["-f", file]
        tail.standardOutput = FileHandle.nullDevice
        try tail.run()
        defer { tail.terminate() }

        var use = ProcessUse.free
        for _ in 0..<100 where use == .free {
            try await Task.sleep(for: .milliseconds(50))
            use = ProcessSnapshot.current().use(of: item, runningApps: .none)
        }
        #expect(use == .inUse(by: "tail"))
    }

    @Test("A process that cannot be inspected is not treated as free for its own files")
    func blind() {
        let f = Fixture()
        f.file("Library/Caches/com.example.daemond/a.bin", bytes: 4096)
        f.file("Library/Caches/other/a.bin", bytes: 4096)
        var executor = f.executor()
        executor.processes = { running("daemond", blind: true) }
        let report = executor.run(items: [scanned(f.root + "/Library/Caches/com.example.daemond"),
                                          scanned(f.root + "/Library/Caches/other")])
        #expect(report.outcomes.map(\.status) == [.skipped, .trashed])
        #expect(report.outcomes.first?.reason?.contains("could not check") == true)
    }

    @Test("Nothing is removed when the processes cannot be listed at all")
    func unlisted() {
        let f = Fixture()
        f.file("Library/Caches/app/a.bin", bytes: 4096)
        var executor = f.executor()
        executor.processes = { ProcessSnapshot(processes: [], listed: false) }
        #expect(executor.run(items: [scanned(f.root + "/Library/Caches/app")]).outcomes.first?.status == .skipped)
    }

    @Test("A running app's bundle path and bundle identifier count as in use")
    func runningApps() {
        let f = Fixture()
        f.file("Library/Caches/com.example.live/a.bin", bytes: 4096)
        f.file("Library/Caches/build/Built.app/Contents/x", bytes: 4096)
        let apps = RunningApps(bundleIDs: ["com.example.live"],
                               bundlePaths: [f.root + "/Library/Caches/build/Built.app"])
        let report = f.executor().run(items: [scanned(f.root + "/Library/Caches/com.example.live"),
                                              scanned(f.root + "/Library/Caches/build")], runningApps: apps)
        #expect(report.outcomes.map(\.inUseBy) == ["com.example.live", "Built"])
    }
}

@Suite("Locked and swapped items")
struct LockedAndSwappedTests {

    @Test("A locked file, or a folder holding one, is refused")
    func locked() {
        let f = Fixture()
        let file = f.file("Library/Caches/one/a.bin", bytes: 4096)
        let inner = f.file("Library/Caches/two/deep/b.bin", bytes: 4096)
        let items = [scanned(file), scanned(f.root + "/Library/Caches/two")]
        for p in [file, inner] { chflags(p, UInt32(UF_IMMUTABLE)) }
        defer { for p in [file, inner] { chflags(p, 0) } }

        let report = f.executor().run(items: items)
        #expect(report.outcomes.map(\.status) == [.skipped, .skipped])
        #expect(report.outcomes.allSatisfy { $0.reason?.isEmpty == false })
        #expect(FS.exists(file) && FS.exists(inner))
    }

    @Test("An item swapped after the checks is not moved")
    func swapped() {
        let f = Fixture()
        let file = f.file("Library/Caches/app/a.bin", bytes: 4096)
        let other = f.file("Documents/important.bin", bytes: 4096)
        var executor = f.executor()
        executor.beforeMove = { path in
            try FileManager.default.removeItem(atPath: path)
            try FileManager.default.moveItem(atPath: other, toPath: path)
        }
        let report = executor.run(items: [scanned(file)])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(report.outcomes.first?.reason?.contains("replaced") == true)
        #expect(FS.exists(file), "what was swapped in stays where it is")
    }

    @Test("A folder the app recreates straight away still counts as moved, and can be put back")
    func recreated() {
        let f = Fixture()
        f.file("Library/Caches/app/a.bin", bytes: 4096)
        let target = f.root + "/Library/Caches/app"
        let trash = f.dir(".Trash")
        let executor = CleanupExecutor(safety: f.engine, disposal: .init(
            trash: { path in
                let to = trash + "/app"
                try FileManager.default.moveItem(atPath: path, toPath: to)
                try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: false)
                return to
            },
            remove: { _ in }), journal: f.journal)
        let outcome = executor.run(items: [scanned(target)]).outcomes.first
        #expect(outcome?.status == .trashed)
        #expect(outcome?.trashPath == trash + "/app")
    }
}

private final class Counter: @unchecked Sendable {
    var value = 0
}

@Suite("Undo that survives")
struct JournalTests {

    private func three(_ f: Fixture) -> [Item] {
        ["a", "b", "c"].map {
            f.file("Library/Caches/\($0)/x.bin", bytes: 4096)
            return scanned(f.root + "/Library/Caches/\($0)")
        }
    }

    private func store(_ f: Fixture) -> HistoryStore {
        HistoryStore(directory: f.journal.fileURL.deletingLastPathComponent())
    }

    @Test("Killed part way, the next launch offers to put back what had moved")
    func killed() async throws {
        let f = Fixture()
        let items = three(f)
        let journal = f.journal.fileURL
        let kept = URL(fileURLWithPath: f.root + "/as-it-was")
        var executor = f.executor()
        let count = Counter()
        executor.beforeMove = { _ in
            count.value += 1
            guard count.value == 3 else { return }
            // What the disk held at the moment of the kill, before the third move.
            try FileManager.default.copyItem(at: journal, to: kept)
            throw CancellationError()
        }
        _ = executor.run(items: items)
        try Data(contentsOf: kept).write(to: journal)

        let recovered = await store(f).recoverInterrupted(home: f.root)
        #expect(recovered.first?.outcomes.map(\.path) == [items[0].path, items[1].path])
        #expect(await store(f).all().first?.recoverable == true)
        let back = await Restorer().restore(try #require(recovered.first))
        #expect(back.restored == [items[0].path, items[1].path])
        #expect(await store(f).recoverInterrupted(home: f.root).isEmpty)
    }

    @Test("A torn last line is passed over and the moved item is still found")
    func tornLine() async throws {
        let f = Fixture()
        f.file("Library/Caches/a/x.bin", bytes: 4096)
        let item = scanned(f.root + "/Library/Caches/a")
        _ = f.executor().run(items: [item])
        let whole = try Data(contentsOf: f.journal.fileURL)
        try whole.dropLast(20).write(to: f.journal.fileURL)

        // A later run appends after the torn line without losing its own first one.
        f.file("Library/Caches/b/x.bin", bytes: 4096)
        _ = f.executor().run(items: [scanned(f.root + "/Library/Caches/b")])

        let recovered = await store(f).recoverInterrupted(home: f.root)
        #expect(recovered.count == 2)
        #expect(recovered.allSatisfy { $0.outcomes.first?.status == .trashed && $0.recoverable })
    }

    @Test("A run already in the history is not recovered twice")
    func alreadyRecorded() async {
        let f = Fixture()
        let report = f.executor().run(items: three(f))
        let history = store(f)
        await history.record(report)
        #expect(await history.recoverInterrupted(home: f.root).isEmpty)
        #expect(await history.all().count == 1)
    }

    @Test("Nothing is moved when the journal cannot be written")
    func unwritable() {
        let f = Fixture()
        let items = three(f)
        f.file(".sweep", bytes: 1) // a file where the folder should be
        let report = f.executor().run(items: items)
        #expect(report.outcomes.map(\.status) == [.skipped, .skipped, .skipped])
        #expect(FS.exists(items[0].path))
    }

    @Test("One item can be put back later from the saved history, and never over another file")
    func putBackOne() async throws {
        let f = Fixture()
        let items = three(f)
        await store(f).record(f.executor().run(items: items))
        let saved = try #require(await store(f).all().first?.outcomes)

        let one = await Restorer().restore([saved[1]])
        #expect(one.restored == [items[1].path])
        #expect(!Restorer().canRestore(saved[1]))
        #expect(Restorer().canRestore(saved[0]))

        f.file("Library/Caches/a/new.bin", bytes: 1)
        let blocked = await Restorer().restore([saved[0]])
        #expect(blocked.failed.first?.reason.contains("already exists") == true)
        #expect(FS.exists(items[0].path + "/new.bin"))

        // Something else now has that name in the Trash.
        let trashed = try #require(saved[2].trashPath)
        try FileManager.default.removeItem(atPath: trashed)
        try FileManager.default.createDirectory(atPath: trashed, withIntermediateDirectories: false)
        let other = await Restorer().restore([saved[2]])
        #expect(other.restored.isEmpty)
    }
}

@Suite("Honest numbers")
struct NumbersTests {

    /// Two names for one file, one in each folder.
    private func linkedPair(_ f: Fixture) -> (a: String, b: String) {
        let file = f.file("Library/Caches/a/big.bin", bytes: 1_000_000)
        f.dir("Library/Caches/b")
        link(file, f.root + "/Library/Caches/b/same.bin")
        return (f.root + "/Library/Caches/a", f.root + "/Library/Caches/b")
    }

    @Test("A hard link spread over two items is counted once, and only when both names go")
    func hardLinksAcrossItems() {
        let f = Fixture()
        let pair = linkedPair(f)
        let both = f.executor().run(items: [scanned(pair.a), scanned(pair.b)])
        #expect(both.movedToTrashBytes >= 1_000_000 && both.movedToTrashBytes < 2_000_000)

        let g = Fixture()
        let one = g.executor().run(items: [scanned(linkedPair(g).a)])
        #expect(one.movedToTrashBytes < 1_000_000, "the other name still holds the file")
    }

    @Test("Two names inside one item are counted once")
    func hardLinksWithinItem() {
        let f = Fixture()
        let file = f.file("Library/Caches/a/big.bin", bytes: 1_000_000)
        link(file, f.root + "/Library/Caches/a/same.bin")
        let report = f.executor().run(items: [scanned(f.root + "/Library/Caches/a")])
        #expect(report.movedToTrashBytes >= 1_000_000 && report.movedToTrashBytes < 2_000_000)
    }

    @Test("A clone makes the size an upper bound, an ordinary file does not")
    func clones() {
        let f = Fixture()
        let file = f.file("Library/Caches/plain/a.bin", bytes: 1_000_000)
        #expect(f.executor().run(items: [scanned(f.root + "/Library/Caches/plain")]).sizeIsUpperBound == false)

        let original = f.file("Documents/a.bin", bytes: 1_000_000)
        f.dir("Library/Caches/cloned")
        #expect(clonefile(original, f.root + "/Library/Caches/cloned/a.bin", 0) == 0, "\(file)")
        #expect(f.executor().run(items: [scanned(f.root + "/Library/Caches/cloned")]).sizeIsUpperBound == true)
    }

    @Test("Emptying the Trash counts as freed, and survives the history file")
    func freed() async throws {
        let f = Fixture()
        let file = f.file(".Trash/old.bin", bytes: 1_000_000)
        let report = f.executor().run(items: [scanned(file, category: .trash)])
        #expect(report.freedBytes >= 1_000_000 && report.movedToTrashBytes == 0)

        let history = HistoryStore(directory: URL(fileURLWithPath: f.dir("history")))
        await history.record(report)
        let reopened = HistoryStore(directory: URL(fileURLWithPath: f.root + "/history"))
        #expect(await reopened.totalBytesFreed() == report.freedBytes)
        let saved = try #require(await reopened.all().first)
        #expect(saved.bytesMovedToTrash == 0 && saved.outcomes.first?.identity != nil)
    }

    @Test("An old record that counted a move as freed is read correctly")
    func oldRecords() {
        let old = CleanupReport(started: Date(), finished: Date(),
                                outcomes: [ItemOutcome(path: "/a", displayName: "a", category: .userCaches,
                                                       bytes: 500, status: .trashed)],
                                verifiedBytesFreed: 500, cancelled: false)
        #expect(old.freedBytes == 0 && old.movedToTrashBytes == 500)
    }
}

@Suite("What may be deleted for good")
struct PermanentDeleteTests {

    @Test("An iCloud trash is never deleted from, whatever the item is labelled",
          arguments: ["Library/Mobile Documents/.Trash/a.bin",
                      "Library/Mobile Documents/com~apple~CloudDocs/.Trash/a.bin"])
    func cloudTrash(path: String) {
        let f = Fixture()
        let file = f.file(path, bytes: 4096)
        for category in SweepCategory.allCases {
            let report = f.executor().run(items: [scanned(file, category: category)])
            #expect(report.outcomes.first?.status == .skipped, "\(category)")
        }
        #expect(FS.exists(file))
    }

    @Test("A synced item in the Trash is left for Finder, neither deleted nor moved")
    func syncedInTrash() {
        let f = Fixture()
        let file = f.file(".Trash/shared.bin", bytes: 4096)
        var executor = f.executor()
        executor.isSynced = { _ in true }
        let report = executor.run(items: [scanned(file, category: .trash)])
        #expect(report.outcomes.first?.status == .skipped)
        #expect(report.outcomes.first?.reason?.contains("every device") == true)
        #expect(FS.exists(file))
    }
}

@Suite("Fails closed")
struct FailClosedTests {

    @Test("A synced state that cannot be read counts as synced")
    func unreadableSyncState() {
        let f = Fixture()
        #expect(f.executor().isSynced(f.root + "/nothing/here"))
        #expect(!f.executor().isSynced(f.file(".Trash/plain.bin", bytes: 1)))
    }

    @Test("A hidden process with no name blocks everything")
    func namelessProcess() {
        let f = Fixture()
        f.file("Library/Caches/app/a.bin", bytes: 4096)
        var executor = f.executor()
        executor.processes = { ProcessSnapshot(processes: [.init(name: "", paths: [], blind: true)]) }
        #expect(executor.run(items: [scanned(f.root + "/Library/Caches/app")]).outcomes.first?.status == .skipped)
    }
}
