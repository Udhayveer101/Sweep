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
        #expect(report.outcomes.first?.reason?.contains("could not be read") == true)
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
        #expect(report.outcomes.first?.reason?.contains("never removes") == true)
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
        #expect(report.outcomes.first?.reason?.contains("protected list") == true)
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
