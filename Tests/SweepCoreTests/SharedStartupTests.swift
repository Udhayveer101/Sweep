import Foundation
import Testing
@testable import SweepCore

@Suite("A program several startup items run")
struct SharedStartupTests {
    private func agent(_ f: Fixture, _ label: String, program: String) throws -> PersistenceEntry {
        _ = f.dir("Library/LaunchAgents")
        let path = f.root + "/Library/LaunchAgents/\(label).plist"
        try PropertyListSerialization.data(
            fromPropertyList: ["Label": label, "ProgramArguments": [program]], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: path))
        return try #require(PersistenceEnumerator(home: f.root).parseLaunchd(path: path, mechanism: .launchAgent))
    }

    @Test("Every startup item is listed and the extra one goes back on its own")
    func putBack() async throws {
        let f = Fixture("shared-startup")
        let program = f.file("tool", bytes: 64)
        let first = try agent(f, "com.example.one", program: program)
        let second = try agent(f, "com.example.two", program: program)
        var found = Finding(path: program, displayName: "tool", bytes: 64, threat: .knownMalware,
                            confidence: .high,
                            signals: [Signal(kind: .knownMalwareHash, detail: "match", source: "test")],
                            sha256: SHA256Digest.hex(ofFileAt: program), persistence: first)
        found.otherPersistence = [second]
        let store = QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { $0 },
                                    home: f.root, launchctl: { _ in 1 }, processes: { [] }, integrity: nil)

        #expect(await store.quarantine(found).status == .quarantined)
        let held = await store.entries()
        #expect(Set(held.map(\.originalPath)) == [program, first.configPath, second.configPath])
        let extra = try #require(held.first { $0.originalPath == second.configPath })
        #expect(extra.linked == nil)

        #expect(await store.restore(extra, confirmed: true).status == .restored)
        #expect(FS.exists(second.configPath))
        #expect(!FS.exists(program))
        #expect(await store.entries().count == 2)
    }
}
