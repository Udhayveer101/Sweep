import Foundation
import Testing
@testable import SweepCore

@Suite("Uninstall screen")
struct UninstallChoicesTests {
    @Test("Lists apps one folder down, by name, and searches them")
    func list() {
        let f = Fixture()
        f.dir("Apps/Zed.app/Contents/Helpers/Inner.app")
        f.dir("Apps/Utilities/alpha.app")
        f.dir("Apps/Vendor/Deeper/Hidden.app")
        f.file("Apps/readme.txt", bytes: 1)
        f.dir("Mine/Mid.app")
        let apps = ListedApp.inFolders([f.root + "/Apps", f.root + "/Mine", f.root + "/missing"])
        #expect(apps.map(\.name) == ["alpha", "Mid", "Zed"])
        #expect(ListedApp.matching(" ZE ", in: apps).map(\.name) == ["Zed"])
        #expect(ListedApp.matching("", in: apps) == apps)
    }

    @Test("The button counts the app and the ticked files")
    func confirm() {
        func item(_ path: String, ticked: Bool) -> Item {
            Item(category: .appLeftovers, path: path, displayName: path, bytes: 10, modified: Date(),
                 risk: ticked ? .safe : .review, rationale: [], autoSelected: ticked)
        }
        let cache = item("/c", ticked: true), data = item("/d", ticked: false)
        let plan = UninstallPlan(name: "Tool", bundleID: "com.maker.Tool", app: item("/Tool.app", ticked: true),
                                 files: [cache, data], leftBehind: [], refusal: nil, showInFinder: false, ownIDs: [])
        #expect(plan.initiallyTicked == [cache.id])
        #expect(plan.moving(plan.initiallyTicked) == (2, 20))
        #expect(plan.confirmTitle([]) == "Move 1 Item(s) to Trash")
        #expect(plan.confirmTitle([cache.id, data.id]) == "Move 3 Item(s) to Trash")
    }

    @Test("The heading and the Trash list follow Put Back")
    func result() {
        let app = Item(category: .appLeftovers, path: "/Tool.app", displayName: "Tool", bytes: 10,
                       modified: Date(), risk: .safe, rationale: [], autoSelected: true)
        let plan = UninstallPlan(name: "Tool", bundleID: "com.maker.Tool", app: app, files: [],
                                 leftBehind: [], refusal: nil, showInFinder: false, ownIDs: [])
        func report(_ status: ItemOutcome.Status) -> CleanupReport {
            CleanupReport(started: Date(), finished: Date(), outcomes: [ItemOutcome(
                path: app.path, displayName: "Tool", category: .appLeftovers, bytes: 10, status: status)],
                verifiedBytesFreed: 0, cancelled: false)
        }
        let back = Restorer.Result(restored: ["/Tool.app"])
        let stuck = Restorer.Result(failed: [(path: "/Tool.app", reason: "No longer in the Trash.")])
        #expect(plan.resultTitle(report(.trashed), undo: nil) == "Tool was uninstalled")
        #expect(plan.resultTitle(report(.failed), undo: nil) == "Tool was not uninstalled")
        #expect(plan.resultTitle(report(.trashed), undo: back) == "Tool is back")
        #expect(plan.resultTitle(report(.trashed), undo: stuck) == "Tool was uninstalled")
        #expect(report(.trashed).stillMoved(after: back).isEmpty)
        #expect(report(.trashed).stillMoved(after: stuck).map(\.path) == ["/Tool.app"])
    }

    @Test("Blocked while anything else is working, or the protected list is unconfirmed")
    func blocked() {
        #expect(UninstallBlock.reason(busy: false, settingsNeedReview: false, recoveryFinished: true) == nil)
        #expect(UninstallBlock.reason(busy: true, settingsNeedReview: false, recoveryFinished: true) != nil)
        #expect(UninstallBlock.reason(busy: false, settingsNeedReview: true, recoveryFinished: true) != nil)
        #expect(UninstallBlock.reason(busy: false, settingsNeedReview: false, recoveryFinished: false) != nil)
    }
}
