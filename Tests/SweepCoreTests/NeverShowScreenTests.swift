import Foundation
import Testing
@testable import SweepCore

@Suite("Never show this, on screen")
struct NeverShowScreenTests {
    private func settings(_ paths: [String]) -> Settings {
        var settings = Settings()
        settings.neverShow = paths
        return settings
    }

    private let result = CategoryResult(category: .userCaches, items: ["/tmp/a", "/tmp/b"].map {
        Item(category: .userCaches, path: $0, displayName: $0, bytes: 10, modified: Date(), risk: .safe, rationale: [])
    })

    @Test("Nothing is hidden while the settings await confirmation, and the note counts")
    func review() {
        let report = ScanReport(categories: [result], started: Date(), finished: Date(),
                                cancelled: false, limitedByPermissions: false)
        #expect(NeverShow.apply(settings(["/tmp/a"]), needsReview: true, to: report).hidden == 0)
        #expect(NeverShow.apply(settings(["/tmp/a"]), needsReview: false, to: result).items.map(\.path) == ["/tmp/b"])
        #expect(NeverShow.note(hidden: 0) == nil)
        #expect(NeverShow.note(hidden: 2)?.hasPrefix("2 item(s) hidden") == true)
    }

    @Test("A path is listed once")
    func adding() {
        #expect(NeverShow.adding("/tmp/a", to: nil) == ["/tmp/a"])
        #expect(NeverShow.adding("/tmp/a", to: ["/tmp/a"]) == ["/tmp/a"])
        #expect(NeverShow.adding("/tmp/b", to: ["/tmp/a"]) == ["/tmp/a", "/tmp/b"])
    }

    @Test("An emptied list says the rows are hidden, not that nothing was found")
    func emptied() {
        let items = result.items
        #expect(NeverShow.hidden(from: items, to: []) == [.userCaches: 2])
        #expect(NeverShow.hidden(from: items, to: items).isEmpty)
        #expect(NeverShow.emptied(hidden: 0) == nil)
        #expect(NeverShow.emptied(hidden: 2)?.contains("2 item(s) here, hidden") == true)
        #expect(NeverShow.emptied(hidden: 2, readInFull: false)?.contains("could be checked") == true)
        for complete in [true, false] {
            let words = NeverShow.emptyResults(checkedEverything: complete, hidden: 1)
            #expect(words.detail.contains("hidden"))
            #expect(!words.detail.contains("found nothing"))
        }
        #expect(NeverShow.emptyResults(checkedEverything: true, hidden: 0).title == "Nothing worth cleaning")
    }
}
