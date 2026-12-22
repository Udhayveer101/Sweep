import Foundation
import Testing
@testable import SweepCore

@Suite("S-1 scan comparison")
struct ScanStoreTests {
    private let integrity = Integrity(keys: MemoryKeys())

    private func store(_ f: Fixture) -> ScanStore {
        ScanStore(directory: URL(fileURLWithPath: f.root + "/data"), integrity: integrity)
    }

    private func item(_ path: String, _ cdhash: String? = "aa") -> ScanSnapshot.Item {
        .init(path: path, cdhash: cdhash, teamID: nil)
    }

    private func agent(_ path: String, _ arguments: [String] = ["/x"]) -> PersistenceEntry {
        PersistenceEntry(mechanism: .launchAgent, configPath: path, programPath: "/x", arguments: arguments)
    }

    private func snapshot(_ items: [ScanSnapshot.Item] = [], _ startup: [PersistenceEntry] = [],
                          unchecked: [String] = [], complete: Bool = true) -> ScanSnapshot {
        ScanSnapshot(items: items, startup: startup, unchecked: unchecked, complete: complete)
    }

    private func dated(_ f: Fixture, _ name: String, _ age: TimeInterval) throws -> String {
        let path = f.file(name, bytes: 4)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -age)],
                                              ofItemAtPath: path)
        return path
    }

    @Test("The first check has nothing to compare; the next says new, changed and removed, newest first")
    func changes() throws {
        let f = Fixture("scans")
        let kept = try dated(f, "kept", 500), changed = try dated(f, "changed", 300)
        let gone = try dated(f, "gone", 400), new = try dated(f, "new", 100)
        let first = store(f).update(with: snapshot([item(kept), item(changed), item(gone)]))
        #expect(first.since == nil && first.changes.isEmpty && first.problem == nil)

        let second = store(f).update(with: snapshot([item(kept), item(changed, "bb"), item(new)]))
        #expect(second.since != nil && second.problem == nil)
        #expect(second.changes.map(\.path) == [new, changed, gone])
        #expect(second.changes.map(\.state) == [.new, .changed, .removed])
    }

    @Test("A cancelled or cut-short check does not replace the record, and calls nothing removed")
    func incomplete() {
        let f = Fixture("scans-incomplete")
        _ = store(f).update(with: snapshot([item("/a"), item("/b")]))
        let cut = store(f).update(with: snapshot([item("/new")], complete: false))
        #expect(cut.changes.map(\.state) == [.new])
        let next = store(f).update(with: snapshot([item("/a"), item("/b"), item("/new")]))
        #expect(next.changes.map(\.path) == ["/new"], "the incomplete check was not remembered")
    }

    @Test("What could not be read is remembered, not reported as removed")
    func unreadable() {
        let f = Fixture("scans-unreadable")
        _ = store(f).update(with: snapshot([item("/folder/a")]))
        #expect(store(f).update(with: snapshot(unchecked: ["/folder"])).changes.isEmpty)
        #expect(store(f).update(with: snapshot([item("/folder/a")])).changes.isEmpty)
    }

    @Test("Each shell line is its own entry, and a changed argument list shows")
    func startup() {
        let f = Fixture("scans-startup")
        func line(_ text: String) -> PersistenceEntry {
            PersistenceEntry(mechanism: .shellInit, configPath: "/.zshrc", programPath: nil, arguments: [text])
        }
        _ = store(f).update(with: snapshot([], [agent("/a.plist"), line("curl one"), line("curl two")]))
        let next = store(f).update(with: snapshot([], [agent("/a.plist", ["/x", "-y"]), line("curl one"),
                                                       line("curl three")]))
        #expect(next.changes.filter { $0.state == .changed }.map(\.path) == ["/a.plist"])
        #expect(next.changes.first { $0.state == .new }?.entry?.arguments == ["curl three"])
        #expect(next.changes.filter { $0.state == .removed }.count == 1)
    }

    @Test("No argument, shell line or loader value is stored")
    func noSecrets() throws {
        let f = Fixture("scans-secrets")
        let entry = PersistenceEntry(mechanism: .cron, configPath: "/tab", programPath: nil,
                                     arguments: ["curl -H hunter2"],
                                     environment: ["DYLD_INSERT_LIBRARIES": "hunter3"])
        _ = store(f).update(with: snapshot([], [entry]))
        let text = try String(contentsOfFile: f.root + "/data/last-scan.json", encoding: .utf8)
        #expect(text.contains("tab") && !text.contains("hunter"))
    }

    @Test("An edited, unsigned or deleted record warns, and a new launch agent still shows")
    func tampered() throws {
        for attack in ["edit", "unsign", "delete"] {
            let f = Fixture("scans-\(attack)")
            let path = f.root + "/data/last-scan.json"
            _ = store(f).update(with: snapshot([item("/a")], [agent("/old.plist")]))
            switch attack {
            case "edit":
                let text = try String(contentsOfFile: path, encoding: .utf8)
                try text.replacingOccurrences(of: "old.plist", with: "bad.plist")
                    .write(toFile: path, atomically: true, encoding: .utf8)
            case "unsign": try FileManager.default.removeItem(atPath: path + ".mac")
            default: try FileManager.default.removeItem(atPath: path)
            }
            let next = store(f).update(with: snapshot([item("/a")], [agent("/old.plist"), agent("/bad.plist")]))
            #expect(next.problem != nil, "\(attack)")
            #expect(Set(next.changes.map(\.path)) == ["/old.plist", "/bad.plist"], "\(attack)")
            #expect(next.changes.allSatisfy { $0.state == .new })
            #expect(store(f).update(with: snapshot([item("/a")], [agent("/old.plist"), agent("/bad.plist")]))
                .problem == nil, "a fresh record was signed")
        }
    }

    @Test("With no key nothing is written, and it says why")
    func noKey() {
        let f = Fixture("scans-nokey")
        let store = ScanStore(directory: URL(fileURLWithPath: f.root + "/data"),
                              integrity: Integrity(keys: MemoryKeys(refusing: true)))
        #expect(store.update(with: snapshot([item("/a")])).problem != nil)
        #expect(!FS.exists(f.root + "/data/last-scan.json"))
    }
}
