import Foundation
import Testing
@testable import SweepCore

/// The executor no longer calls `eligibility`, so every refusal it gave is proven here.
@Suite("Clean-time refusals")
struct CleanTimeRefusalTests {

    private func outcome(_ f: Fixture, _ path: String, engine: SafetyEngine? = nil,
                         running: RunningApps = .none) -> ItemOutcome? {
        let item = Item(category: .userCaches, path: path, displayName: (path as NSString).lastPathComponent,
                        bytes: 4096, modified: Date(), risk: .safe, rationale: [])
        return f.executor(engine).run(items: [item], runningApps: running).outcomes.first
    }

    @Test("A protected folder at any depth keeps its parent", arguments: [
        "a/b/.ssh", "a/b/.GnuPG", "a/.password-store", "a/Keychains", "a/.aws", "a/b/.Kube",
        "a/Pictures.photoslibrary", "a/Old.migratedphotolibrary", "a/b/Shots.aplibrary",
    ])
    func protectedChild(_ child: String) {
        let f = Fixture()
        let held = f.file("Library/Caches/app/\(child)/x", bytes: 4096)
        let out = outcome(f, f.root + "/Library/Caches/app")
        #expect(out?.status == .skipped)
        #expect(out?.reason?.contains("never removes") == true)
        #expect(FS.exists(held))
    }

    @Test("A folder that cannot be read all the way through is left alone")
    func unreadable() throws {
        let f = Fixture()
        let inner = f.dir("Library/Caches/app/locked")
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: inner)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: inner) }
        let out = outcome(f, f.root + "/Library/Caches/app")
        #expect(out?.status == .skipped)
        #expect(out?.reason?.contains("could not be read") == true)
    }

    @Test("Path refusals: protected place, user list, link, outside home, home itself")
    func pathRefusals() throws {
        let f = Fixture()
        let keychain = f.file("Library/Keychains/login.db", bytes: 4096)
        let mine = f.file("Library/Caches/mine/keep.bin", bytes: 4096)
        let real = f.dir("Library/Caches/real")
        let link = f.root + "/Library/Caches/link"
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: real)
        let other = Fixture("elsewhere")
        let outside = other.file("x.bin", bytes: 4096)
        var policy = SafetyPolicy()
        policy.userProtectedPaths = [f.root + "/Library/Caches/mine"]
        let engine = SafetyEngine(home: f.root, policy: policy)
        for path in [keychain, mine, f.root + "/Library/Caches", link, outside, f.root] {
            #expect(outcome(f, path, engine: engine)?.status == .skipped, "\(path)")
            #expect(FS.exists(path), "\(path)")
        }
    }

    @Test("A running app's folder is refused and names the app")
    func runningApp() {
        let f = Fixture()
        let file = f.file("Library/Caches/com.example.app/x", bytes: 4096)
        let out = outcome(f, f.root + "/Library/Caches/com.example.app",
                          running: RunningApps(bundleIDs: ["com.example.app"]))
        #expect(out?.status == .skipped)
        #expect(out?.inUseBy == "com.example.app")
        #expect(FS.exists(file))
    }

    @Test("An upload iCloud has not finished is left alone")
    func cloudNotReady() {
        let f = Fixture()
        let file = f.file("Documents/a.bin", bytes: 4096)
        let engine = SafetyEngine(home: f.root, cloudState: { _ in
            CloudState(isUploaded: false, hasConflicts: false)
        })
        #expect(outcome(f, file, engine: engine)?.status == .skipped)
        #expect(FS.exists(file))
    }
}
