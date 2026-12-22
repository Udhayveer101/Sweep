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
    })
}

private func finding(_ path: String, hash: String? = nil) -> Finding {
    Finding(path: path, displayName: (path as NSString).lastPathComponent,
            bytes: FS.meta(path)?.bytes ?? 0, threat: .knownMalware, confidence: .high,
            signals: [Signal(kind: .knownMalwareHash, detail: "match", name: "Test.Sample",
                             source: "test")],
            sha256: hash ?? SHA256Digest.hex(ofFileAt: path))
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
        let store = QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { _ in throw No() })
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
}
