import Foundation
import Testing
@testable import SweepCore

/// The Keychain, in memory. No test here or anywhere touches the real one.
final class MemoryKeys: KeyProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String: Data] = [:]
    /// A Keychain that refuses this copy of Sweep.
    let refusing: Bool

    /// One that accepts a write and then does not give it back.
    var forgetful = false

    init(refusing: Bool = false) { self.refusing = refusing }

    func read(_ name: String) -> SecretRead {
        lock.withLock {
            if refusing { return .unreadable }
            return items[name].map(SecretRead.found) ?? .missing
        }
    }

    @discardableResult
    func write(_ data: Data, _ name: String, replacing: Bool) -> Bool {
        lock.withLock {
            guard !refusing, replacing || items[name] == nil else { return false }
            if forgetful { return true }
            items[name] = data
            return true
        }
    }

    func forget(_ name: String) { lock.withLock { items[name] = nil } }
}

private func signing(_ keys: MemoryKeys = MemoryKeys()) -> Integrity { Integrity(keys: keys) }

private func text(_ url: URL) -> String { (try? String(contentsOf: url, encoding: .utf8)) ?? "" }

private func overwrite(_ url: URL, _ string: String) {
    try? string.write(to: url, atomically: true, encoding: .utf8)
}

private func edit(_ url: URL, _ old: String, _ new: String) {
    let before = text(url)
    #expect(before.contains(old), "the edit must change something")
    overwrite(url, before.replacingOccurrences(of: old, with: new))
}

/// Every file under a fixture and its bytes, to show that a check changed nothing.
private func snapshot(_ f: Fixture) -> [String: Data] {
    var out: [String: Data] = [:]
    let all = FileManager.default.enumerator(atPath: f.root)
    while let relative = all?.nextObject() as? String {
        out[relative] = FileManager.default.contents(atPath: f.root + "/" + relative)
    }
    return out
}

@Suite("Integrity: signatures beside files")
struct IntegritySealTests {
    @Test("A signed file verifies, an edit does not, and another purpose does not")
    func roundTrip() throws {
        let f = Fixture("integrity-seal")
        let url = URL(fileURLWithPath: f.root + "/store.json")
        let integrity = signing()
        #expect(try integrity.write(Data("one".utf8), to: url, purpose: "scan-store"))
        #expect(integrity.read(url, purpose: "scan-store")?.seal == .verified)
        #expect(integrity.read(url, purpose: "settings")?.seal == .wrong)
        overwrite(url, "two")
        #expect(integrity.read(url, purpose: "scan-store")?.seal == .wrong)
        #expect(Integrity(keys: MemoryKeys()).read(url, purpose: "scan-store")?.seal == .noKey)
        try FileManager.default.removeItem(at: Integrity.signatureURL(for: url))
        #expect(integrity.read(url, purpose: "scan-store")?.seal == .unsigned)
    }

    @Test("A crash between the signature and the file does not read as tampering")
    func crashBetweenWrites() throws {
        let f = Fixture("integrity-crash")
        let url = URL(fileURLWithPath: f.root + "/store.json")
        let integrity = signing()
        try integrity.write(Data("old".utf8), to: url, purpose: "p")
        // The new signature lands and the new contents do not.
        try integrity.sign(Data("new".utf8), for: url, purpose: "p")
        #expect(integrity.read(url, purpose: "p")?.seal == .verified)
        overwrite(url, "new")
        #expect(integrity.read(url, purpose: "p")?.seal == .verified)
    }
}

@Suite("Integrity: settings")
struct IntegritySettingsTests {
    private func url(_ f: Fixture) -> URL { URL(fileURLWithPath: f.root + "/settings.json") }

    private func signed(_ f: Fixture, _ integrity: Integrity, protected: [String]) {
        var settings = Settings()
        settings.protectedPaths = protected
        #expect(settings.replaceUnreadable(at: url(f), integrity: integrity))
    }

    @Test("A new install signs its defaults; removing both files later asks")
    func newInstall() throws {
        let f = Fixture("integrity-new")
        let integrity = signing()
        #expect(!Settings.open(at: url(f), integrity: integrity).needsReview)
        #expect(!Settings.open(at: url(f), integrity: integrity).needsReview)
        try FileManager.default.removeItem(at: url(f))
        try FileManager.default.removeItem(at: Settings.lastGoodURL(for: url(f)))
        #expect(Settings.open(at: url(f), integrity: integrity).needsReview)
    }

    @Test("An edited protected list warns, and the last good copy stays in force")
    func editedList() {
        let f = Fixture("integrity-edit")
        let integrity = signing()
        signed(f, integrity, protected: ["/Users/example/Keep"])
        edit(url(f), "Keep", "Other")
        // The last good copy is verified, so it leads and the edited file only adds to it.
        let before = snapshot(f)
        let loaded = Settings.open(at: url(f), integrity: integrity)
        #expect(loaded.needsReview)
        #expect(loaded.problem?.contains("changed outside") == true)
        #expect(loaded.settings.protectedPaths.contains("/Users/example/Keep"))
        #expect(!loaded.settings.save(to: url(f), integrity: integrity), "not signed before it is confirmed")
        #expect(snapshot(f) == before)

        #expect(loaded.settings.replaceUnreadable(at: url(f), integrity: integrity))
        #expect(!Settings.open(at: url(f), integrity: integrity).needsReview)
        let kept = (try? FileManager.default.contentsOfDirectory(atPath: f.root))?.filter { $0.contains("unreadable") }
        #expect(kept?.count == 1, "the edited file is kept")
    }

    @Test("Both copies edited to shorten the list: cleaning waits, and forged ages are not used")
    func bothEdited() {
        let f = Fixture("integrity-both")
        let integrity = signing()
        signed(f, integrity, protected: ["/Users/example/Keep"])
        for target in [url(f), Settings.lastGoodURL(for: url(f))] {
            overwrite(target, #"{"protectedPaths":[],"policy":{"cacheAgeDays":0}}"#)
        }
        let loaded = Settings.open(at: url(f), integrity: integrity)
        #expect(loaded.needsReview)
        #expect(loaded.settings.policy == SafetyPolicy())
    }

    @Test("A corrupt file with an edited last-good copy warns")
    func corruptAndEdited() {
        let f = Fixture("integrity-corrupt")
        let integrity = signing()
        signed(f, integrity, protected: ["/Users/example/Keep"])
        overwrite(url(f), "{ not json")
        edit(Settings.lastGoodURL(for: url(f)), "Keep", "Other")
        let loaded = Settings.open(at: url(f), integrity: integrity)
        #expect(loaded.needsReview)
        #expect(loaded.problem?.contains("changed outside") == true)
    }

    @Test("Upgrading from 1.1 with an emptied protected list asks instead of signing")
    func upgradeEmptied() {
        let f = Fixture("integrity-upgrade")
        let integrity = signing()
        overwrite(url(f), #"{"protectedPaths":[],"showTechnicalDetail":true,"deletePermanently":false}"#)
        let before = snapshot(f)
        for _ in 0..<2 {
            let loaded = Settings.open(at: url(f), integrity: integrity)
            #expect(loaded.needsReview)
            #expect(loaded.settings.showTechnicalDetail, "old data loads intact")
            #expect(!loaded.settings.save(to: url(f), integrity: integrity))
        }
        #expect(snapshot(f) == before)
    }

    @Test("A lost key leaves the list in force and overwrites nothing until it is confirmed")
    func lostKey() {
        let f = Fixture("integrity-lost-key")
        let keys = MemoryKeys()
        signed(f, signing(keys), protected: ["/Users/example/Keep"])
        keys.forget(Integrity.keyName)
        let before = snapshot(f)
        let loaded = Settings.open(at: url(f), integrity: signing(keys))
        #expect(loaded.needsReview)
        #expect(loaded.settings.protectedPaths == ["/Users/example/Keep"])
        #expect(snapshot(f) == before)
        #expect(loaded.settings.replaceUnreadable(at: url(f), integrity: signing(keys)))
        #expect(!Settings.open(at: url(f), integrity: signing(keys)).needsReview)
    }

    /// An ad-hoc build reads its own Keychain items, so another build's data has no key here.
    @Test("Another build's data: the list stays, and confirming works without any key")
    func keyCannotBeHad() {
        let f = Fixture("integrity-adhoc")
        signed(f, signing(), protected: ["/Users/example/Keep"])
        let adHoc = signing(MemoryKeys(refusing: true))
        let before = snapshot(f)
        let loaded = Settings.open(at: url(f), integrity: adHoc)
        #expect(loaded.needsReview)
        #expect(loaded.settings.protectedPaths == ["/Users/example/Keep"])
        #expect(snapshot(f) == before)

        #expect(loaded.settings.replaceUnreadable(at: url(f), integrity: adHoc))
        var settings = loaded.settings
        settings.protectedPaths.append("/Users/example/More")
        #expect(settings.save(to: url(f), integrity: adHoc), "later changes must still save")
        #expect(Settings.open(at: url(f), integrity: adHoc).settings.protectedPaths.count == 2)
    }
}

@Suite("Integrity: baseline and definitions")
struct IntegrityDataTests {
    @Test("An unsigned or edited baseline is ignored, kept aside, and rebuilt")
    func baseline() throws {
        let f = Fixture("integrity-baseline")
        let directory = URL(fileURLWithPath: f.root)
        #expect(BaselineStore(directory: directory, integrity: nil).establish(cdhashes: ["old"]))
        let store = BaselineStore(directory: directory, integrity: signing())
        #expect(!store.exists, "an unsigned baseline is not trusted")
        #expect(store.establish(cdhashes: ["aa"]))
        #expect(store.load().knownCDHashes == ["aa"])
        #expect(store.problem() == nil)

        edit(store.fileURL, "aa", "bb")
        #expect(store.load().knownCDHashes.isEmpty)
        #expect(store.problem() != nil)
        #expect(store.establish(cdhashes: ["cc"]))
        let kept = try FileManager.default.contentsOfDirectory(atPath: f.root)
            .filter { $0.contains("unreadable") }
        #expect(kept.count == 2, "both rejected files are kept")
    }

    @Test("With no key at all, no baseline is written or trusted")
    func baselineNeedsKey() {
        let f = Fixture("integrity-baseline-nokey")
        let store = BaselineStore(directory: URL(fileURLWithPath: f.root),
                                  integrity: signing(MemoryKeys(refusing: true)))
        #expect(!store.establish(cdhashes: ["aa"]))
        #expect(snapshot(f).isEmpty)
    }

    private func definitions(_ f: Fixture, _ integrity: Integrity) async -> URL {
        let directory = URL(fileURLWithPath: f.root)
        let feed = Feed(name: "feed", kind: .sha256List,
                        url: URL(string: "https://example.invalid/list")!, licence: "test")
        let report = await DefinitionsUpdater(directory: directory, feeds: [feed],
                                              session: StubProtocol.session(),
                                              integrity: integrity).update()
        #expect(report.changedAnything)
        return directory
    }

    @Test("Each definitions file is covered, and a forged trust field is not believed")
    func definitionsSigned() async {
        for name in DefinitionsStore.files {
            let f = Fixture("integrity-defs")
            let integrity = signing()
            let directory = await definitions(f, integrity)
            let good = DefinitionsStore.load(from: directory, integrity: integrity)
            #expect(!good.malwareHashes.isEmpty)
            #expect(good.problem == nil)

            let target = directory.appendingPathComponent(name)
            overwrite(target, text(target) + "\n")
            let bad = DefinitionsStore.load(from: directory, integrity: integrity)
            #expect(bad.problem != nil, "editing \(name) is noticed")
            #expect(bad.malwareHashes.isEmpty && bad.version == nil)
            #expect(FS.exists(target.path), "nothing is deleted")
        }
    }

    @Test("`trust` is never read from disk, so forged hits stay medium")
    func forgedTrust() throws {
        let f = Fixture("integrity-forged-trust")
        overwrite(URL(fileURLWithPath: f.root + "/version.json"), """
        {"version":"v","updated":"2026-01-01T00:00:00Z","hashCount":1,"certificateCount":0,"ruleSets":[],"trust":"verified"}
        """)
        let version = try #require(DefinitionsStore.load(from: URL(fileURLWithPath: f.root), integrity: nil).version)
        #expect(version.trust == .unverified)
    }

    @Test("A forged future date does not block updates")
    func forgedDate() async {
        let f = Fixture("integrity-future")
        let integrity = signing()
        let directory = await definitions(f, integrity)
        let file = directory.appendingPathComponent("version.json")
        overwrite(file, #"{"version":"v","updated":"2999-01-01T00:00:00Z","hashCount":1,"certificateCount":0,"ruleSets":[]}"#)
        _ = await definitions(f, integrity)
        #expect(DefinitionsStore.load(from: directory, integrity: integrity).problem == nil)
    }
}

@Suite("Integrity: quarantine record")
struct IntegrityJournalTests {
    private func store(_ f: Fixture, _ integrity: Integrity?) -> QuarantineStore {
        let trash = f.dir(".Trash")
        return QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { path in
            let target = trash + "/" + (path as NSString).lastPathComponent
            try FileManager.default.moveItem(atPath: path, toPath: target)
            return target
        }, home: f.root, launchctl: { _ in 0 }, processes: { [] }, integrity: integrity)
    }

    private func finding(_ path: String) -> Finding {
        Finding(path: path, displayName: (path as NSString).lastPathComponent,
                bytes: FS.meta(path)?.bytes ?? 0, threat: .knownMalware, confidence: .high,
                signals: [Signal(kind: .knownMalwareHash, detail: "match", name: "T", source: "test")],
                sha256: SHA256Digest.hex(ofFileAt: path))
    }

    private func journal(_ f: Fixture) -> URL { URL(fileURLWithPath: f.root + "/q/journal.json") }

    /// Quarantines one file and returns where it was.
    private func hold(_ f: Fixture, _ store: QuarantineStore, _ name: String) async -> String {
        let path = f.file(name, bytes: 64)
        #expect(await store.quarantine(finding(path)).status == .quarantined)
        return path
    }

    /// Points the record at another place, as something wanting to plant a launch agent would.
    private func redirect(_ f: Fixture, from name: String, to other: String) {
        edit(journal(f), name, other)
    }

    @Test("A signed record restores as before, and Trash then Put Back stays signed")
    func verified() async throws {
        let f = Fixture("integrity-journal-ok")
        let integrity = signing()
        let path = await hold(f, store(f, integrity), "payload.sh")
        let first = store(f, integrity)
        let entry = try #require(await first.entries().first)
        #expect(await first.trust(of: entry) == .verified)
        #expect(await first.heldDigests().count == 1)
        #expect(await first.moveToTrash(entry).status == .trashed)
        let second = store(f, integrity)
        let removed = try #require(await second.removedEntries().first)
        #expect(await second.trust(of: removed) == .verified)
        #expect(await second.restore(removed).status == .restored)
        #expect(FS.exists(path))
    }

    @Test("A forged record is refused where it says, and offered only a chosen folder")
    func forged() async throws {
        let f = Fixture("integrity-journal-forged")
        let integrity = signing()
        let path = await hold(f, store(f, integrity), "payload.sh")
        f.dir("Library/LaunchAgents")
        redirect(f, from: "payload.sh", to: "Library\\/LaunchAgents\\/evil.plist")

        let store = store(f, integrity)
        let entry = try #require(await store.entries().first, "it stays listed")
        #expect(await store.trust(of: entry) == .tampered)
        #expect(await store.heldDigests().isEmpty, "a forged record hides nothing from a scan")
        #expect(await store.restore(entry, confirmed: true).status == .refused)
        #expect(await store.moveToTrash(entry).status == .refused)
        #expect(!FS.exists(f.root + "/Library/LaunchAgents/evil.plist"))

        let chosen = f.dir("Recovered")
        let outcome = await store.restore(entry, into: chosen)
        #expect(outcome.status == .restored)
        #expect(FS.exists(outcome.path))
        var st = stat()
        lstat(outcome.path, &st)
        #expect(st.st_mode & 0o111 == 0)
        #expect(!FS.exists(path))
    }

    @Test("Taking the signature off is tampering, and adding to the record does not vouch for it")
    func stripped() async throws {
        let f = Fixture("integrity-journal-stripped")
        let integrity = signing()
        _ = await hold(f, store(f, integrity), "payload.sh")
        var entries = try #require(try JSONSerialization.jsonObject(with: Data(contentsOf: journal(f))) as? [[String: Any]])
        entries[0]["mac"] = nil
        try JSONSerialization.data(withJSONObject: entries).write(to: journal(f))

        let store = store(f, integrity)
        _ = await hold(f, store, "second.sh")
        let all = await store.trust()
        let listed = await store.entries()
        let old = try #require(listed.first { $0.displayName == "payload.sh" })
        let new = try #require(listed.first { $0.displayName == "second.sh" })
        #expect(all[old.id] == .tampered)
        #expect(all[new.id] == .verified)
        #expect(await store.restore(old, confirmed: true).status == .refused)
    }

    @Test("A record from before signing loads, asks, then restores where it was")
    func legacy() async throws {
        let f = Fixture("integrity-journal-legacy")
        let path = await hold(f, store(f, nil), "payload.sh")
        let keys = MemoryKeys()
        let before = text(journal(f))
        // No key yet, as on the first launch after the upgrade.
        let first = store(f, signing(keys))
        let entry = try #require(await first.entries().first)
        #expect(await first.trust(of: entry) == .unverified)
        // Something else makes the key, and it still reads as before.
        _ = signing(keys).key(create: true)
        let second = store(f, signing(keys))
        _ = await second.trust()
        #expect(await second.trust(of: entry) == .unverified)
        let refused = await second.restore(entry)
        #expect(refused.status == .refused)
        #expect(refused.reason?.contains(path) == true, "the destination is shown")
        #expect(text(journal(f)) == before)
        #expect(await second.restore(entry, confirmed: true).status == .restored)
        #expect(FS.exists(path))
    }

    @Test("A missing or unreadable key is unverified, and a new key does not make it tampered")
    func keyGone() async throws {
        let f = Fixture("integrity-journal-nokey")
        let keys = MemoryKeys()
        _ = await hold(f, store(f, signing(keys)), "payload.sh")
        for integrity in [signing(), signing(MemoryKeys(refusing: true))] {
            let store = store(f, integrity)
            let entry = try #require(await store.entries().first)
            #expect(await store.trust(of: entry) == .unverified)
        }
        keys.forget(Integrity.keyName)
        _ = signing(keys).key(create: true)
        let store = store(f, signing(keys))
        let entry = try #require(await store.entries().first)
        #expect(await store.trust(of: entry) == .unverified)
        #expect(await store.moveToTrash(entry).status == .trashed)
        let removed = try #require(await store.removedEntries().first)
        #expect(await store.trust(of: removed) == .unverified, "Sweep's own change does not condemn it")
        #expect(await store.restore(removed, confirmed: true).status == .restored)
    }

    @Test("A held copy whose record cannot be confirmed is not quarantined twice")
    func heldTwice() async throws {
        let f = Fixture("integrity-journal-twice")
        _ = await hold(f, store(f, nil), "payload.sh")
        let store = store(f, signing())
        let entry = try #require(await store.entries().first)
        let held = f.root + "/q/items/" + entry.storedName
        #expect(await store.quarantine(finding(held)).status == .refused)
        #expect(FS.exists(held))
    }

    @Test("A stored name that leaves the store moves nothing")
    func traversal() async throws {
        let f = Fixture("integrity-journal-traversal")
        _ = await hold(f, store(f, nil), "payload.sh")
        let precious = f.file("Documents/precious.txt", bytes: 8)
        let name = try #require(await store(f, nil).entries().first).storedName
        edit(journal(f), name, "..\\/..\\/Documents")
        let store = store(f, nil)
        let entry = try #require(await store.entries().first)
        #expect(await store.moveToTrash(entry).status == .failed)
        #expect(await store.restore(entry).status == .failed)
        #expect(await store.restore(entry, into: f.dir("Out")).status == .failed)
        #expect(FS.exists(precious))
    }
}

@Suite("Integrity: threat-feed key")
struct FeedKeyTests {
    private func url(_ f: Fixture) -> URL { URL(fileURLWithPath: f.root + "/settings.json") }
    private let old = #"{"protectedPaths":["/k"],"threatFeedAuthKey":"abc123"}"#

    private func mode(_ url: URL) -> Int? {
        (try? FileManager.default.attributesOfItem(atPath: url.path))?[.posixPermissions] as? Int
    }

    @Test("Upgrading moves the key to the Keychain, out of both files, and updates still work")
    func upgrade() async {
        let f = Fixture("feed-upgrade")
        let integrity = signing()
        overwrite(url(f), old)
        overwrite(Settings.lastGoodURL(for: url(f)), old)
        let loaded = Settings.open(at: url(f), integrity: integrity)
        #expect(integrity.feedKey == "abc123")
        #expect(loaded.settings.threatFeedAuthKey == nil)
        #expect(loaded.needsReview)
        #expect(text(url(f)) == old, "nothing is rewritten before the list is confirmed")

        #expect(loaded.settings.replaceUnreadable(at: url(f), integrity: integrity))
        for file in [url(f), Settings.lastGoodURL(for: url(f))] {
            #expect(!text(file).contains("abc123"))
            #expect(mode(file) == 0o600)
        }
        #expect((try? FileManager.default.contentsOfDirectory(atPath: f.root))?
            .contains { $0.contains("unreadable") } == false, "no copy with the key is left behind")

        let feed = Feed(name: "feed", kind: .sha256List, url: URL(string: "https://example.invalid/list")!,
                        licence: "test", requiresAuthKey: true)
        let report = await DefinitionsUpdater(directory: URL(fileURLWithPath: f.dir("defs")), feeds: [feed],
                                              authKey: integrity.feedKey, session: StubProtocol.session(),
                                              integrity: integrity).update()
        #expect(report.changedAnything)
    }

    @Test("A signed settings file loses the key at once")
    func signed() {
        let f = Fixture("feed-signed")
        let integrity = signing()
        var settings = Settings()
        settings.threatFeedAuthKey = "abc123"
        #expect(settings.replaceUnreadable(at: url(f), integrity: integrity))
        let loaded = Settings.open(at: url(f), integrity: integrity)
        #expect(!loaded.needsReview)
        #expect(integrity.feedKey == "abc123")
        #expect(!text(url(f)).contains("abc123"))
        #expect(!text(Settings.lastGoodURL(for: url(f))).contains("abc123"))
        #expect(!Settings.open(at: url(f), integrity: integrity).needsReview)
    }

    @Test("A Keychain that will not take or give back the key leaves it in the settings")
    func keychainFails() {
        for refusing in [true, false] {
            let f = Fixture("feed-fails")
            let keys = MemoryKeys(refusing: refusing)
            keys.forgetful = !refusing
            overwrite(url(f), old)
            let loaded = Settings.open(at: url(f), integrity: signing(keys))
            #expect(loaded.settings.threatFeedAuthKey == "abc123")
            #expect(signing(keys).feedKey == nil, "asked for again, no crash")
        }
    }

    @Test("A key still in a file never replaces the one saved later, and an edited file's is not taken")
    func precedence() {
        let f = Fixture("feed-newer")
        let integrity = signing()
        #expect(integrity.saveFeedKey(" new \n"))
        overwrite(url(f), old)
        #expect(Settings.open(at: url(f), integrity: integrity).settings.threatFeedAuthKey == nil)
        #expect(integrity.feedKey == "new")
        #expect(integrity.saveFeedKey(""))
        #expect(integrity.feedKey == nil)

        let g = Fixture("feed-forged")
        let other = signing()
        #expect(Settings().replaceUnreadable(at: url(g), integrity: other))
        for file in [url(g), Settings.lastGoodURL(for: url(g))] { overwrite(file, old) }
        _ = Settings.open(at: url(g), integrity: other)
        #expect(other.feedKey == nil)
    }
}
