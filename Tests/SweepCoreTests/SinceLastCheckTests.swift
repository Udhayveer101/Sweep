import Foundation
import Testing
@testable import SweepCore

@Suite("Since the last check, in words")
struct SinceLastCheckTests {
    @Test("Rows name what happened and never carry arguments")
    func rows() {
        var comparison = ScanComparison()
        comparison.since = Date(timeIntervalSince1970: 0)
        let entry = PersistenceEntry.Mechanism.launchAgent
        comparison.changes = [
            .init(id: "a", state: .new, path: "/tmp/a.plist", program: "/tmp/a", mechanism: entry,
                  entry: nil, modified: nil),
            .init(id: "b", state: .removed, path: "/tmp/b", program: nil, mechanism: nil,
                  entry: nil, modified: nil),
        ]
        let shown = SinceLastCheck(comparison, complete: true)
        #expect(shown.rows.map(\.title) == ["New startup item", "Removed program"])
        #expect(shown.rows.first?.program == "/tmp/a")
        #expect(shown.note.hasPrefix("Compared with"))
        #expect(!shown.note.contains("did not finish"))
    }

    @Test("Nothing to compare, and a check cut short, are said")
    func notes() {
        var comparison = ScanComparison()
        let first = SinceLastCheck(comparison, complete: false)
        #expect(first.note.hasPrefix("There is no earlier check"))
        #expect(first.note.contains("removed items are not listed"))
        comparison.problem = "changed"
        let rejected = SinceLastCheck(comparison, complete: true)
        #expect(rejected.problem == "changed")
        #expect(rejected.note.isEmpty)
        comparison.since = Date(timeIntervalSince1970: 0)
        #expect(SinceLastCheck(comparison, complete: true).note.hasPrefix("Nothing new or changed"))
    }
}
