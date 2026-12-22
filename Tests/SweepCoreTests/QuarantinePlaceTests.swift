import Foundation
import Testing
@testable import SweepCore

@Suite("Where quarantine may move things")
struct QuarantinePlaceTests {
    private func store(_ f: Fixture, user: uid_t = getuid(), protected: [String] = []) -> QuarantineStore {
        QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { $0 }, home: f.dir("home"),
                        launchctl: { _ in 0 }, processes: { [] }, integrity: nil,
                        applications: f.dir("Applications"), local: f.dir("local"), user: user,
                        protected: { protected })
    }

    private func finding(_ path: String) -> Finding {
        Finding(path: path, displayName: (path as NSString).lastPathComponent,
                bytes: FS.meta(path)?.bytes ?? 0, threat: .knownMalware, confidence: .high,
                signals: [Signal(kind: .knownMalwareHash, detail: "match", name: "Test.Sample",
                                 source: "test")],
                sha256: SHA256Digest.hex(ofFileAt: path))
    }

    @Test("Something outside home, Applications and /usr/local is reported, not moved",
          arguments: ["tmp/payload", "Library/Application Support/Bad/agent"])
    func outside(_ relative: String) async {
        let f = Fixture("q-outside")
        let victim = f.file(relative, bytes: 32)
        let outcome = await store(f).quarantine(finding(victim))
        #expect(outcome.status == .refused)
        #expect(outcome.reason?.contains("delete \(victim) yourself") == true)
        #expect(FS.exists(victim))
    }

    @Test("A file the user owns under /usr/local moves and Put Back restores it")
    func local() async {
        let f = Fixture("q-local")
        let store = store(f)
        let tool = f.file("local/bin/tool", bytes: 32)
        chmod(tool, 0o755)
        #expect(await store.quarantine(finding(tool)).status == .quarantined)
        #expect(!FS.exists(tool))
        #expect(await store.restore(await store.entries()[0]).status == .restored)
        #expect(FS.exists(tool))
    }

    @Test("Another user's file is reported with that reason")
    func otherUser() async {
        let f = Fixture("q-owner")
        let tool = f.file("local/bin/tool", bytes: 32)
        let outcome = await store(f, user: getuid() + 1).quarantine(finding(tool))
        #expect(outcome.status == .refused)
        #expect(outcome.reason?.contains("belongs to another user") == true)
        #expect(FS.exists(tool))
    }

    @Test("What Homebrew installed is left to Homebrew")
    func homebrew() async {
        let f = Fixture("q-brew")
        let tool = f.file("local/Cellar/thing/1.0/bin/thing", bytes: 32)
        let outcome = await store(f).quarantine(finding(tool))
        #expect(outcome.status == .refused)
        #expect(outcome.reason?.contains("Homebrew") == true)
    }

    @Test("A loose file in Applications is reported")
    func looseInApplications() async {
        let f = Fixture("q-loose")
        let file = f.file("Applications/payload", bytes: 32)
        #expect(await store(f).quarantine(finding(file)).status == .refused)
        #expect(FS.exists(file))
    }

    private func app(_ f: Fixture) -> Finding {
        let app = f.dir("Applications/Bad.app")
        f.file("Applications/Bad.app/Contents/MacOS/bad", bytes: 16)
        let plist = try? PropertyListSerialization.data(
            fromPropertyList: ["CFBundleIdentifier": "com.example.bad"], format: .xml, options: 0)
        FileManager.default.createFile(atPath: app + "/Contents/Info.plist", contents: plist)
        return Finding(path: app, displayName: "Bad.app", bytes: 16, threat: .knownMalware,
                       confidence: .high, signals: [],
                       contentDigest: SHA256Digest.digest(ofItemAt: app))
    }

    @Test("An app in Applications that could be uninstalled moves")
    func appInApplications() async {
        let f = Fixture("q-app")
        let store = store(f)
        let found = app(f)
        #expect(await store.quarantine(found).status == .quarantined)
        #expect(!FS.exists(found.path))
    }

    @Test("An app the user protected stays")
    func protectedApp() async {
        let f = Fixture("q-protected")
        let found = app(f)
        let store = store(f, protected: [found.path])
        #expect(await store.quarantine(found).status == .refused)
        #expect(FS.exists(found.path))
    }

    private func started(_ program: String, _ f: Fixture) throws -> (finding: Finding, plist: String) {
        let plist = f.dir("home/Library/LaunchAgents") + "/com.example.job.plist"
        try PropertyListSerialization.data(
            fromPropertyList: ["Label": "com.example.job", "ProgramArguments": [program]],
            format: .xml, options: 0).write(to: URL(fileURLWithPath: plist))
        let agent = try #require(PersistenceEnumerator(home: f.root + "/home")
            .parseLaunchd(path: plist, mechanism: .launchAgent))
        var found = finding(program)
        found = Finding(path: program, displayName: found.displayName, bytes: found.bytes,
                        threat: .suspicious, confidence: .low, signals: [], sha256: found.sha256,
                        persistence: agent)
        return (found, plist)
    }

    @Test("A shell that a startup item runs is left alone, with no advice to delete it")
    func host() async throws {
        let f = Fixture("q-host")
        let (found, plist) = try started("/bin/sh", f)
        let outcome = await store(f).quarantine(found)
        #expect(outcome.status == .quarantined)
        #expect(outcome.reason?.contains("delete /bin/sh") == false)
        #expect(!FS.exists(plist))
    }

    @Test("A program left outside stays listed, and its startup item is moved")
    func outsideWithStartup() async throws {
        let f = Fixture("q-outside-start")
        let program = f.file("tmp/payload", bytes: 32)
        let (found, plist) = try started(program, f)
        let outcome = await store(f).quarantine(found)
        #expect(outcome.status == .refused)
        #expect(outcome.reason?.hasPrefix("Sweep moved its startup item.") == true)
        #expect(FS.exists(program) && !FS.exists(plist))
    }
}
