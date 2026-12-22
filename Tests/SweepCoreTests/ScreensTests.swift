import Foundation
import Testing
@testable import SweepCore

@Suite("Screen wording")
struct ScreensTests {
    @Test("Put Back headline says what was deleted for good")
    func headline() {
        func report(_ statuses: [ItemOutcome.Status]) -> CleanupReport {
            CleanupReport(started: Date(), finished: Date(), outcomes: statuses.enumerated().map {
                ItemOutcome(path: "/x/\($0.offset)", displayName: "x", category: .trash, bytes: 1, status: $0.element)
            }, verifiedBytesFreed: 0, cancelled: false)
        }
        #expect(report([.trashed]).putBackHeadline == "1 item(s) went to the Trash")
        #expect(report([.trashed, .deleted]).putBackHeadline.contains("1 deleted for good cannot be put back"))
    }

    @Test("Hidden line appears only when something was hidden")
    func hidden() {
        var category = CategoryResult(category: .userCaches)
        func report() -> ScanReport {
            ScanReport(categories: [category], started: Date(), finished: Date(),
                       cancelled: false, limitedByPermissions: false)
        }
        #expect(report().hiddenLine == nil)
        category.hiddenCount = 3
        #expect(report().hiddenLine?.hasPrefix("3 protected item(s)") == true)
    }
}
