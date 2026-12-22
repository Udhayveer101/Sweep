import Foundation
import Testing
@testable import SweepCore

/// A store whose Trash is a folder in the fixture, so nothing reaches the real one.
private func store(_ f: Fixture) -> QuarantineStore {
    let bin = f.dir("Trash")
    return QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { path in
        var target = bin + "/" + (path as NSString).lastPathComponent
        if FS.exists(target) { target += " " + UUID().uuidString }
        try FileManager.default.moveItem(atPath: path, toPath: target)
        return target
    }, home: f.root)
}

private func finding(_ path: String, hash: String? = nil) -> Finding {
    Finding(path: path, displayName: (path as NSString).lastPathComponent,
            bytes: FS.meta(path)?.bytes ?? 0, threat: .knownMalware, confidence: .high,
            signals: [Signal(kind: .knownMalwareHash, detail: "match", name: "Test.Sample",
                             source: "test")],
            sha256: hash ?? SHA256Digest.hex(ofFileAt: path),
            contentDigest: FS.meta(path)?.isDirectory == true ? SHA256Digest.digest(ofItemAt: path) : nil)
}

private func chmod(_ path: String, _ mode: Int) {
    try? FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: path)
}

private func mode(_ path: String) -> mode_t {
    var st = stat()
    lstat(path, &st)
    return st.st_mode & 0o7777
}

@Suite("Quarantine safety")
struct QuarantineSafetyTests {

    @Test("Move to Trash keeps the name, never overwrites, and stays unable to run")
    func trashThenPutBack() async {
        let f = Fixture("q-trash")
        let victim = f.file("a/payload.sh", bytes: 64)
        chmod(victim, 0o755)
        f.file("Trash/payload.sh", bytes: 5)
        let store = store(f)
        _ = await store.quarantine(finding(victim))

        let outcome = await store.moveToTrash(await store.entries()[0])
        #expect(outcome.status == .trashed)
        #expect(await store.entries().isEmpty)
        let record = await store.removedEntries()[0]
        let trashed = record.trashPath!
        #expect((trashed as NSString).lastPathComponent.hasPrefix("payload.sh"))
        #expect(FS.meta(f.root + "/Trash/payload.sh") != nil, "the older item is untouched")
        #expect(mode(trashed) & 0o111 == 0)

        #expect(await store.restore(record).status == .restored)
        #expect(mode(victim) == 0o755)
        #expect(await store.removedEntries().isEmpty)
    }

    @Test("A failed move to Trash leaves the item held")
    func trashFailure() async {
        let f = Fixture("q-trash-fail")
        let victim = f.file("payload.sh", bytes: 64)
        struct No: Error {}
        let store = QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { _ in throw No() }, home: f.root)
        _ = await store.quarantine(finding(victim))

        #expect(await store.moveToTrash(await store.entries()[0]).status == .failed)
        #expect(await store.entries().count == 1)
        #expect(await store.restore(await store.entries()[0]).status == .restored)
    }

    @Test("A bundle keeps working folders, loses execute bits, and gets each mode back")
    func bundleModes() async {
        let f = Fixture("q-modes")
        let app = f.dir("Bad.app")
        let tool = f.file("Bad.app/Contents/MacOS/tool", bytes: 16)
        let data = f.file("Bad.app/Contents/data", bytes: 16)
        let outside = f.file("outside", bytes: 16)
        chmod(tool, 0o744); chmod(data, 0o640); chmod(outside, 0o755)
        f.symlink("Bad.app/Contents/link", to: outside)
        let store = store(f)
        #expect(await store.quarantine(finding(app)).status == .quarantined)

        let entry = await store.entries()[0]
        let held = f.root + "/q/items/" + entry.storedName
        #expect(mode(held + "/Contents/MacOS/tool") == 0o644)
        #expect(mode(outside) == 0o755, "a link is never followed")

        #expect(await store.restore(entry).status == .restored)
        #expect(mode(tool) == 0o744)
        #expect(mode(data) == 0o640)
    }

    @Test("An unreadable journal is kept byte for byte, and nothing moves")
    func corruptJournal() async throws {
        let f = Fixture("q-corrupt")
        let journal = f.file("q/journal.json", bytes: 1)
        let garbage = Data("[{ not a journal".utf8)
        try garbage.write(to: URL(fileURLWithPath: journal))
        let victim = f.file("payload.sh", bytes: 64)
        let store = store(f)

        #expect(await store.journalProblem() != nil)
        let outcome = await store.quarantine(finding(victim))
        #expect(outcome.status == .failed)
        #expect(FS.exists(victim))
        #expect(try Data(contentsOf: URL(fileURLWithPath: journal)) == garbage)
    }

    @Test("A journal written by an older version loads and can be put back")
    func olderJournal() async throws {
        let f = Fixture("q-old")
        let victim = f.file("payload.sh", bytes: 16)
        chmod(victim, 0o755)
        _ = await store(f).quarantine(finding(victim))
        let journal = URL(fileURLWithPath: f.root + "/q/journal.json")
        let known = ["id", "originalPath", "displayName", "bytes", "quarantined", "sha256", "threat",
                     "confidence", "detectionName", "originalMode", "storedName"]
        let records = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: journal)) as? [[String: Any]])
        try JSONSerialization.data(withJSONObject: records.map { $0.filter { known.contains($0.key) } })
            .write(to: journal)

        let store = store(f)
        #expect(await store.journalProblem() == nil)
        #expect(await store.restore(await store.entries()[0]).status == .restored)
        #expect(mode(victim) == 0o755)
    }

    @Test("Something reached through a linked folder is reported, not moved")
    func linkedParent() async {
        let f = Fixture("q-link")
        let real = f.file("elsewhere/deep/payload.sh", bytes: 64)
        f.symlink("home/folder", to: f.root + "/elsewhere")
        let store = store(f)

        let outcome = await store.quarantine(finding(f.root + "/home/folder/deep/payload.sh"))
        #expect(outcome.status == .refused)
        #expect(FS.exists(real))
        #expect(await store.entries().isEmpty)
    }

    @Test("Put Back refuses a parent that has since become a link")
    func linkedParentOnRestore() async throws {
        let f = Fixture("q-link-back")
        let victim = f.file("folder/payload.sh", bytes: 64)
        let store = store(f)
        _ = await store.quarantine(finding(victim))
        try FileManager.default.removeItem(atPath: f.root + "/folder")
        f.symlink("folder", to: f.dir("elsewhere"))

        #expect(await store.restore(await store.entries()[0]).status == .refused)
        #expect(!FS.exists(f.root + "/elsewhere/payload.sh"))
    }

    private func unsigned(_ path: String, digest: String?, cdhash: String? = nil) -> Finding {
        Finding(path: path, displayName: (path as NSString).lastPathComponent, bytes: 0,
                threat: .suspicious, confidence: .medium, signals: [],
                cdhash: cdhash, contentDigest: digest)
    }

    @Test("A bundle swapped after the scan is refused")
    func swappedBundle() async {
        let f = Fixture("q-swap")
        let app = f.dir("Bad.app")
        f.file("Bad.app/Contents/Resources/run.sh", bytes: 16)
        let scanned = unsigned(app, digest: SHA256Digest.digest(ofItemAt: app))
        f.file("Bad.app/Contents/Resources/run.sh", bytes: 17)
        let store = store(f)

        #expect(await store.quarantine(scanned).status == .refused)
        #expect(FS.exists(app))
    }

    @Test("A signed program is matched by its code identity")
    func codeIdentity() async throws {
        let f = Fixture("q-cdhash")
        let tool = f.root + "/tool"
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: tool)
        let cdhash = try #require(CodeSignatureInspector.inspect(path: tool).cdhash)
        let store = store(f)

        try FileManager.default.removeItem(atPath: tool)
        try FileManager.default.copyItem(atPath: "/usr/bin/false", toPath: tool)
        #expect(await store.quarantine(unsigned(tool, digest: nil, cdhash: cdhash)).status == .refused)
        #expect(FS.exists(tool))

        try FileManager.default.removeItem(atPath: tool)
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: tool)
        #expect(await store.quarantine(unsigned(tool, digest: nil, cdhash: cdhash)).status == .quarantined)
    }

    @Test("With nothing to compare, nothing moves")
    func noIdentity() async {
        let f = Fixture("q-none")
        let victim = f.file("payload.sh", bytes: 8)
        #expect(await store(f).quarantine(unsigned(victim, digest: nil)).status == .refused)
        #expect(FS.exists(victim))
    }

    @Test("What the scanner records is enough to quarantine a bundle it flagged")
    func scannerRecordsIdentity() async throws {
        let f = Fixture("q-scan")
        let plist = f.dir("x/Bad.plugin/Contents") + "/Info.plist"
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.bad.plugin"],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: plist))
        let context = ProtectionContext(home: f.root, roots: [f.root + "/x"],
                                        definitions: DefinitionsStore(blocklistedCertificates: ["bad"]),
                                        scanSystemDomains: false,
                                        signature: { _ in fakeSignature(.unsigned, leaf: "bad") })
        let report = try await MalwareScanner().scan(context: context)
        let flagged = try #require(report.findings.first)
        #expect(flagged.cdhash != nil || flagged.contentDigest != nil)
        #expect(await store(f).quarantine(flagged).status == .quarantined)
    }

    @Test("Only the journalled copy, unchanged, is skipped by a scan")
    func ownQuarantineSkipped() async throws {
        let f = Fixture("q-skip")
        let payload = f.file("x/Bad.plugin/Contents/run.sh", bytes: 64)
        let hash = try #require(SHA256Digest.hex(ofFileAt: payload))
        let store = store(f)
        #expect(await store.quarantine(finding(f.root + "/x/Bad.plugin")).status == .quarantined)
        let held = await store.heldDigests()
        #expect(held.count == 1)

        func found() async throws -> [String] {
            let context = ProtectionContext(home: f.root, roots: [f.root + "/q"],
                                            definitions: DefinitionsStore(malwareHashes: [hash]),
                                            scanSystemDomains: false, quarantined: held)
            return try await MalwareScanner().scan(context: context).findings.map(\.path)
        }
        #expect(try await found().isEmpty)

        // Something else dropped into the same folder is still looked at.
        let dropped = f.file("q/dropped.sh", bytes: 64)
        #expect(try await found() == [dropped])

        // And so is a held copy once anything is added to it.
        let copy = try #require(held.keys.first)
        FileManager.default.createFile(atPath: copy + "/Contents/extra.sh", contents: Data("x".utf8))
        #expect(try await found().contains(copy + "/Contents/run.sh"))
    }

    @Test("Only a withdrawn hash or rule is offered back")
    func recheckNeedsWithdrawableHit() async {
        let f = Fixture("q-recheck")
        let victim = f.file("payload.sh", bytes: 8)
        let store = store(f)
        let weak = Finding(path: victim, displayName: "payload.sh", bytes: 8, threat: .suspicious,
                           confidence: .medium, signals: [Signal(kind: .persists, detail: "", source: "")],
                           sha256: SHA256Digest.hex(ofFileAt: victim))
        _ = await store.quarantine(weak)
        #expect(await store.recheck(with: DefinitionsStore(), engine: nil).isEmpty)
    }
}

/// Records what would have been asked of `launchctl`, and what was running.
private final class Launch: @unchecked Sendable {
    var calls: [[String]] = []
    var running: [ProcessInventory.Process] = []
}

@Suite("Quarantine: startup items")
struct QuarantineStartupTests {

    private func store(_ f: Fixture, _ launch: Launch) -> QuarantineStore {
        QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { $0 }, home: f.root,
                        launchctl: { launch.calls.append($0); return 0 },
                        processes: { launch.running })
    }

    private func agent(_ f: Fixture, _ name: String = "bad", program: String, label: String = "com.bad.agent",
                       directory: String = "Library/LaunchAgents") throws -> PersistenceEntry {
        let path = f.dir(directory) + "/\(name).plist"
        try PropertyListSerialization.data(fromPropertyList: ["Label": label, "ProgramArguments": [program]],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: path))
        return try #require(PersistenceEnumerator(home: f.root).parseLaunchd(path: path, mechanism: .launchAgent))
    }

    private func finding(_ path: String, _ entry: PersistenceEntry, pid: Int32? = nil) -> Finding {
        Finding(path: path, displayName: (path as NSString).lastPathComponent, bytes: 1,
                threat: .suspicious, confidence: .medium, signals: entry.signals(),
                sha256: SHA256Digest.hex(ofFileAt: path),
                cdhash: CodeSignatureInspector.inspect(path: path).cdhash,
                persistence: entry, runningPID: pid)
    }

    @Test("A startup item is unloaded and moved with its program, and both come back")
    func payloadAndPlist() async throws {
        let f = Fixture("q-launch")
        let program = f.file("payload.sh", bytes: 32)
        chmod(program, 0o755)
        let item = try agent(f, program: program)
        let launch = Launch()
        launch.running = [.init(pid: 1, path: "/something/else")]
        let store = store(f, launch)

        // Running when scanned, gone once unloaded.
        let outcome = await store.quarantine(finding(program, item, pid: 77), runningPIDs: [77])
        #expect(outcome.status == .quarantined)
        #expect(launch.calls == [["bootout", "gui/\(getuid())/com.bad.agent"]])
        #expect(!FS.exists(program) && !FS.exists(item.configPath))

        let entries = await store.entries()
        #expect(entries.count == 2)
        #expect(await store.restore(entries[0]).status == .restored)
        #expect(mode(program) == 0o755)
        #expect(FS.exists(item.configPath))
        #expect(launch.calls.last == ["bootstrap", "gui/\(getuid())", item.configPath])
        #expect(await store.entries().isEmpty)
    }

    @Test("A launch item pointing at a shell or Chrome leaves that program alone",
          arguments: ["/bin/sh", "Browser/Google Chrome", "Google Chrome.app/Contents/MacOS/Google Chrome",
                      "bin/python3.12"])
    func hostStays(program relative: String) async throws {
        let f = Fixture("q-host")
        let program: String
        if relative.hasPrefix("/") {
            program = relative
        } else if relative.hasPrefix("bin/") {
            program = f.file(relative, bytes: 8)
        } else {
            // A real Apple signature, standing in for the browser's. Inside the app layout it no
            // longer validates, which must not make it fair game.
            program = f.dir((relative as NSString).deletingLastPathComponent) + "/Google Chrome"
            try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: program)
        }
        let item = try agent(f, program: program)
        let launch = Launch()
        let store = store(f, launch)

        let outcome = await store.quarantine(finding(program, item))
        #expect(outcome.status == .quarantined)
        #expect(FS.exists(program))
        #expect(!FS.exists(item.configPath))
        #expect(await store.entries().map(\.originalPath) == [item.configPath])
    }

    @Test("Only the user's own agents are unloaded or moved")
    func elsewhere() async throws {
        let f = Fixture("q-daemon")
        let program = f.file("payload.sh", bytes: 8)
        let item = try agent(f, program: program, directory: "system/LaunchDaemons")
        let launch = Launch()
        let store = store(f, launch)

        #expect(await store.quarantine(finding("/bin/sh", item)).status == .refused)
        #expect(await store.quarantine(finding(program, item)).status == .quarantined)
        #expect(FS.exists(item.configPath))
        #expect(launch.calls.isEmpty)
    }

    @Test("A label that is Apple's, malformed or shared is never given to launchctl",
          arguments: ["com.apple.Finder", "a/b", "-x", "shared.label"])
    func unsafeLabel(label: String) async throws {
        let f = Fixture("q-label")
        let program = f.file("payload.sh", bytes: 8)
        let item = try agent(f, program: program, label: label)
        if label == "shared.label" { _ = try agent(f, "other", program: "/usr/bin/true", label: label) }
        let launch = Launch()

        #expect(await store(f, launch).quarantine(finding(program, item)).status == .quarantined)
        #expect(launch.calls.isEmpty)
        #expect(!FS.exists(item.configPath))
    }

    @Test("A rewritten startup file stops everything")
    func changedPlist() async throws {
        let f = Fixture("q-rewrite")
        let program = f.file("payload.sh", bytes: 8)
        let item = try agent(f, program: program)
        _ = try agent(f, program: program, label: "com.other")
        let launch = Launch()

        #expect(await store(f, launch).quarantine(finding(program, item)).status == .refused)
        #expect(launch.calls.isEmpty && FS.exists(program))
    }

    @Test("Still running after unload: only the startup item moves")
    func stillRunning() async throws {
        let f = Fixture("q-busy")
        let program = f.file("payload.sh", bytes: 8)
        let item = try agent(f, program: program)
        let launch = Launch()
        launch.running = [.init(pid: 5, path: program)]

        #expect(await store(f, launch).quarantine(finding(program, item)).status == .needsRestart)
        #expect(FS.exists(program) && !FS.exists(item.configPath))
    }

    @Test("A running app is not moved")
    func runningApp() async {
        let f = Fixture("q-app-busy")
        let app = f.dir("X.app")
        let tool = f.file("X.app/Contents/MacOS/x", bytes: 8)
        let launch = Launch()
        launch.running = [.init(pid: 9, path: tool)]
        let finding = Finding(path: app, displayName: "X.app", bytes: 1, threat: .suspicious,
                              confidence: .medium, signals: [],
                              contentDigest: SHA256Digest.digest(ofItemAt: app))

        #expect(await store(f, launch).quarantine(finding).status == .needsRestart)
        #expect(FS.exists(tool))
    }

    @Test("A program inside an unsigned app takes the whole app")
    func outerBundle() async throws {
        let f = Fixture("q-bundle")
        let helper = f.file("X.app/Contents/Helpers/helper", bytes: 8)
        let plist = f.root + "/X.app/Contents/Info.plist"
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "x"], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: plist))
        let item = try agent(f, program: helper)
        let launch = Launch()
        let store = store(f, launch)

        #expect(await store.quarantine(finding(helper, item)).status == .quarantined)
        #expect(!FS.exists(f.root + "/X.app"))
        #expect(await store.restore(await store.entries()[0]).status == .restored)
        #expect(FS.exists(helper) && FS.exists(item.configPath))
        #expect(launch.calls.last == ["bootstrap", "gui/\(getuid())", item.configPath])
    }
}

@Suite("Protection: cloud-only files")
struct ProtectionCloudTests {

    @Test("A file, a bundle or a startup program in iCloud only is reported as not checked")
    func cloudOnly() async throws {
        let f = Fixture("q-cloud")
        let script = f.file("x/cloud.sh", bytes: 16)
        let inside = f.file("x/Bad.plugin/Contents/cloud.sh", bytes: 16)
        let program = f.file("programs/tool.sh", bytes: 16)
        let plist = f.dir("Library/LaunchAgents") + "/a.plist"
        try PropertyListSerialization.data(fromPropertyList: ["Label": "a", "Program": program],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: plist))
        let hashes = Set([script, inside, program].compactMap { SHA256Digest.hex(ofFileAt: $0) })
        let context = ProtectionContext(home: f.root, roots: [f.root + "/x"],
                                        definitions: DefinitionsStore(malwareHashes: hashes),
                                        scanSystemDomains: false,
                                        isCloudOnly: { $0.hasSuffix("cloud.sh") || $0 == program })
        let report = try await MalwareScanner().scan(context: context)

        #expect(report.findings.filter(\.threat.isThreat).isEmpty)
        #expect(report.coverage.artifactsExamined == 0)
        #expect(Set(report.coverage.unreadable.filter { $0.reason == .cloudOnly }.map(\.path))
                == [script, f.root + "/x/Bad.plugin", program])
        #expect(!report.isTrulyClean)
    }
}
