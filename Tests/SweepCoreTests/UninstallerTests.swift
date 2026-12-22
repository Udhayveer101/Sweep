import Foundation
import Testing
@testable import SweepCore

/// A home, and an Applications folder outside it, as on a real Mac.
private struct Mac {
    let home = Fixture()
    let apps = Fixture()

    var safety: SafetyEngine { SafetyEngine(home: home.root, applicationsRoot: apps.root) }

    var uninstaller: Uninstaller {
        let folders = [apps.root, home.root + "/Applications"]
        let installed: @Sendable () -> [(id: String, path: String)] = {
            folders.flatMap { folder -> [(id: String, path: String)] in
                guard case .success(let entries) = FS.children(of: folder) else { return [] }
                return entries.compactMap { path in
                    InstalledApps.bundleID(atAppPath: path).map { ($0, path) }
                }
            }
        }
        let lookup = AppLookup(spotlightApps: installed,
                               locate: { id in installed().filter { $0.id == id }.map(\.path) })
        return Uninstaller(safety: safety, catalog: AppCatalog(
            home: home.root, roots: folders,
            launchdFolders: [home.root + "/Library/LaunchAgents", apps.root + "/LaunchDaemons"], lookup: lookup))
    }

    @discardableResult
    func app(_ file: String, id: String, info: [String: Any] = [:]) -> String {
        plist(apps.root + "/\(file).app/Contents/Info.plist",
              info.merging(["CFBundleIdentifier": id, "CFBundleName": file]) { given, _ in given })
        apps.file("\(file).app/Contents/MacOS/run", bytes: 4096)
        return apps.root + "/\(file).app"
    }

    func plist(_ path: String, _ values: [String: Any]) {
        try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent,
                                                 withIntermediateDirectories: true)
        let data = try! PropertyListSerialization.data(fromPropertyList: values, format: .xml, options: 0)
        FileManager.default.createFile(atPath: path, contents: data)
    }

    func library(_ relative: String) -> String {
        home.file("Library/" + relative, bytes: 4096)
    }

    func relative(_ items: [Item]) -> Set<String> {
        Set(items.map { String($0.path.dropFirst(home.root.count + "/Library/".count)) })
    }

    func exists(_ relative: String) -> Bool { FS.exists(home.root + "/Library/" + relative) }

    func run(_ plan: UninstallPlan, all: Bool = true, executor: CleanupExecutor? = nil) -> CleanupReport {
        let selected = Set((all ? plan.files : plan.files.filter(\.autoSelected)).map(\.id))
        return uninstaller.run(plan, selected: selected, executor: executor ?? home.executor(safety))
    }
}

private let id = "com.maker.Tool"

@Suite("Uninstaller")
struct UninstallerTests {
    private func installed() -> (Mac, String) {
        let mac = Mac()
        let app = mac.app("Tool", id: id)
        mac.app("Other", id: "com.maker.Other")
        for file in ["Caches/\(id)/a", "Logs/\(id)/a", "Saved Application State/\(id).savedState/a",
                     "Application Support/Tool/notes", "Preferences/\(id).plist",
                     "Containers/\(id)/Data/Documents/essay", "HTTPStorages/\(id).binarycookies",
                     "Preferences/\(id).helper.plist", "Caches/com.maker.Other/a",
                     "Preferences/com.maker.Other.plist", "Group Containers/ABCDE12345.com.maker.Tool/shared"] {
            _ = mac.library(file)
        }
        return (mac, app)
    }

    @Test("Lists the app and only its own files, ticking the app, caches and logs")
    func plan() {
        let (mac, app) = installed()
        let plan = mac.uninstaller.plan(app: app, runningApps: .none)
        #expect(plan.refusal == nil)
        #expect(plan.app?.path == app)
        #expect(plan.app?.autoSelected == true)
        #expect(mac.relative(plan.files) == [
            "Caches/\(id)", "Logs/\(id)", "Saved Application State/\(id).savedState",
            "Application Support/Tool", "Preferences/\(id).plist", "Containers/\(id)",
            "HTTPStorages/\(id).binarycookies",
        ])
        #expect(mac.relative(plan.files.filter(\.autoSelected)) == ["Caches/\(id)", "Logs/\(id)"])
        #expect(plan.items.allSatisfy { !$0.rationale.isEmpty && $0.bytes > 0 })
        #expect(plan.leftBehind.map { ($0.path as NSString).lastPathComponent } == ["ABCDE12345.com.maker.Tool"])
        // The general gate stays shut.
        #expect(mac.safety.eligibility(of: app) == .outsideHome)
        #expect(mac.safety.eligibility(of: mac.home.root + "/Library/Preferences/\(id).plist") == .protectedLocation)
    }

    @Test("Moves the app first, as one cleanup that one Undo puts back")
    func runAndUndo() async {
        let (mac, app) = installed()
        let plan = mac.uninstaller.plan(app: app, runningApps: .none)
        let report = mac.run(plan)
        #expect(report.problems.isEmpty)
        #expect(report.outcomes.first?.path == app)
        #expect(!plan.appStayed(report))
        #expect(plan.items.allSatisfy { !FS.exists($0.path) })
        #expect(mac.exists("Preferences/\(id).helper.plist"))
        #expect(mac.exists("Caches/com.maker.Other/a"))
        #expect(mac.exists("Group Containers/ABCDE12345.com.maker.Tool/shared"))
        let undone = await Restorer().restore(report)
        #expect(undone.failed.isEmpty)
        #expect(plan.items.allSatisfy { FS.exists($0.path) })
    }

    @Test("A failed app move leaves its Application Support in place")
    func appStays() {
        let (mac, app) = installed()
        let plan = mac.uninstaller.plan(app: app, runningApps: .none)
        let executor = CleanupExecutor(safety: mac.safety, disposal: .init(
            trash: { _ in throw CocoaError(.fileWriteNoPermission) }, remove: { _ in }), journal: mac.home.journal)
        let report = mac.run(plan, executor: executor)
        #expect(plan.appStayed(report))
        #expect(report.outcomes.first?.status == .failed)
        #expect(report.outcomes.first?.reason == Uninstaller.appManagementReason)
        #expect(report.outcomes.dropFirst().allSatisfy { $0.status == .skipped })
        #expect(mac.exists("Application Support/Tool/notes"))
        #expect(mac.exists("Caches/\(id)/a"))
    }

    @Test("Uninstalling Google Chrome beside Google Drive moves only Google/Chrome")
    func sharedMakerFolder() {
        let mac = Mac()
        let chrome = mac.app("Google Chrome", id: "com.google.Chrome", info: ["CFBundleName": "Chrome"])
        mac.app("Google Drive", id: "com.google.drivefs")
        _ = mac.library("Application Support/Google/Chrome/Default/Bookmarks")
        _ = mac.library("Application Support/Google/DriveFS/state")
        let plan = mac.uninstaller.plan(app: chrome, runningApps: .none)
        #expect(mac.relative(plan.files) == ["Application Support/Google/Chrome"])
        #expect(plan.files.first?.autoSelected == false)
        let report = mac.run(plan)
        #expect(report.problems.isEmpty)
        #expect(!mac.exists("Application Support/Google/Chrome"))
        #expect(mac.exists("Application Support/Google/DriveFS/state"))
    }

    @Test("A container's Documents arrives unticked")
    func container() {
        let (mac, app) = installed()
        let plan = mac.uninstaller.plan(app: app, runningApps: .none)
        let container = plan.files.first { $0.path.hasSuffix("Containers/\(id)") }
        #expect(container?.autoSelected == false)
        #expect(container?.risk == .review)
    }

    @Test("An app with a system extension, its own uninstaller or a listed maker is not offered")
    func vendorUninstaller() {
        let mac = Mac()
        let vpn = mac.app("Tunnel", id: "com.maker.Tunnel")
        mac.apps.file("Tunnel.app/Contents/Library/SystemExtensions/x.systemextension/a", bytes: 10)
        let own = mac.app("Suite", id: "com.maker.Suite")
        mac.apps.file("Suite.app/Contents/Resources/Uninstall Suite.app/a", bytes: 10)
        let adobe = mac.app("Draw", id: "com.adobe.draw")
        let daemon = mac.app("Guard", id: "com.maker.Guard")
        mac.plist(mac.apps.root + "/LaunchDaemons/com.maker.Guard.helper.plist", ["Label": "com.maker.Guard.helper"])
        for app in [vpn, own, adobe, daemon] {
            let plan = mac.uninstaller.plan(app: app, runningApps: .none)
            #expect(plan.refusal == Uninstaller.vendorUninstallerReason, "\(app)")
            #expect(plan.items.isEmpty)
            #expect(plan.showInFinder)
        }
    }

    @Test("A running app or helper, and an Apple app, are refused with a reason")
    func refusals() {
        let mac = Mac()
        let app = mac.app("Tool", id: id)
        mac.plist(app + "/Contents/Library/LoginItems/Menu.app/Contents/Info.plist",
                  ["CFBundleIdentifier": id + ".menu"])
        let apple = mac.app("Pages", id: "com.apple.Pages")
        for running in [id, id + ".menu"] {
            let plan = mac.uninstaller.plan(app: app, runningApps: RunningApps(bundleIDs: [running]))
            #expect(plan.refusal == SafetyEngine.Refusal.inUse.rawValue)
            #expect(plan.items.isEmpty)
        }
        #expect(mac.uninstaller.plan(app: apple, runningApps: .none).refusal
                    == SafetyEngine.Refusal.appleSoftware.rawValue)
    }

    @Test("A second copy of the app keeps its files; another app keeps a folder it may use")
    func shared() {
        let (mac, app) = installed()
        mac.app("Tool Beta", id: "com.maker.ToolBeta")
        let plan = mac.uninstaller.plan(app: app, runningApps: .none)
        // "Tool Beta" starts like "Tool", so the folder named Tool may be either's.
        #expect(!mac.relative(plan.files).contains("Application Support/Tool"))
        #expect(plan.leftBehind.contains { $0.path.hasSuffix("Application Support/Tool") })
        mac.app("Tool copy", id: id)
        let both = mac.uninstaller.plan(app: app, runningApps: .none)
        #expect(both.app != nil)
        #expect(both.files.isEmpty)
        #expect(!both.leftBehind.isEmpty)
    }

    @Test("An app with framework links inside is measured and moved")
    func links() {
        let mac = Mac()
        let app = mac.app("Tool", id: id)
        mac.apps.file("Tool.app/Contents/Frameworks/F.framework/Versions/A/F", bytes: 100)
        mac.apps.symlink("Tool.app/Contents/Frameworks/F.framework/Versions/Current", to: "A")
        let report = mac.run(mac.uninstaller.plan(app: app, runningApps: .none))
        #expect(report.problems.isEmpty)
        #expect(!FS.exists(app))
    }

    @Test("An app moved to the Trash offers its leftovers, unless it is installed again")
    func trashed() throws {
        let (mac, app) = installed()
        let trashed = mac.home.dir(".Trash") + "/Tool.app"
        #expect(mac.uninstaller.leftovers(ofTrashedApp: trashed, runningApps: .none) == nil)
        try FileManager.default.moveItem(atPath: app, toPath: trashed)
        let plan = try #require(mac.uninstaller.leftovers(ofTrashedApp: trashed, runningApps: .none))
        #expect(plan.app == nil)
        #expect(mac.relative(plan.files).contains("Caches/\(id)"))
        #expect(mac.relative(plan.files).contains("Application Support/Tool"))
        #expect(mac.uninstaller.leftovers(ofTrashedApp: trashed, runningApps: RunningApps(bundleIDs: [id])) == nil)

        // An update leaves the old one in the Trash: those files are the new one's.
        mac.app("Tool", id: id)
        #expect(mac.uninstaller.leftovers(ofTrashedApp: trashed, runningApps: .none) == nil)
        #expect(mac.run(plan).outcomes.isEmpty)
        #expect(mac.exists("Caches/\(id)/a"))

        try FileManager.default.removeItem(atPath: app)
        let report = mac.run(plan, all: false)
        #expect(report.problems.isEmpty)
        #expect(!mac.exists("Caches/\(id)"))
        #expect(mac.exists("Application Support/Tool/notes"))
    }

    @Test("A login agent pointing at the app is named, and does not hide the leftovers once it is gone")
    func loginAgent() throws {
        let (mac, app) = installed()
        let agent = mac.home.root + "/Library/LaunchAgents/\(id).plist"
        mac.plist(agent, ["Label": id, "Program": app + "/Contents/MacOS/run"])
        let plan = mac.uninstaller.plan(app: app, runningApps: .none)
        #expect(plan.leftBehind.contains { $0.path == agent })
        #expect(mac.relative(plan.files).contains("Application Support/Tool"))

        let trashed = mac.home.dir(".Trash") + "/Tool.app"
        try FileManager.default.moveItem(atPath: app, toPath: trashed)
        let offer = try #require(mac.uninstaller.leftovers(ofTrashedApp: trashed, runningApps: .none))
        #expect(mac.relative(offer.files).contains("Application Support/Tool"))
        #expect(offer.leftBehind.contains { $0.path == agent })
    }

    @Test("A folder that cannot be read is named, never taken as empty")
    func unreadable() throws {
        let (mac, app) = installed()
        let folder = mac.home.root + "/Library/Containers"
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: folder)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: folder) }
        let plan = mac.uninstaller.plan(app: app, runningApps: .none)
        #expect(plan.leftBehind.contains { $0.path == folder })
    }

    @Test("Another user's app falls back to Finder")
    func notOwned() {
        let (mac, app) = installed()
        var uninstaller = mac.uninstaller
        uninstaller.userID = getuid() + 1
        let plan = uninstaller.plan(app: app, runningApps: .none)
        #expect(plan.items.isEmpty)
        #expect(plan.refusal != nil)
        #expect(plan.showInFinder)
    }
}
