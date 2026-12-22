import Foundation
import Testing
@testable import SweepCore

@Suite("Scan locations")
struct LocationsTests {

    private func large(_ f: Fixture, _ metadata: MetadataReader = Fixture.indexed) async -> CategoryResult {
        let result = await LargeFileScanner(minimumBytes: 1_000_000).scan(f.context(metadata: metadata))
        return RecommendationEngine().apply(to: [result])[0]
    }

    @Test("A dotted folder is walked; packages, libraries and disks are not")
    func dottedFolders() async {
        let f = Fixture()
        f.file("Documents/Project.v2/big.bin", age: 400 * days)
        for inside in ["Some.app/Contents/big", "Cut.fcpbundle/big", "Pics.photoslibrary/big", "Disk.sparsebundle/big"] {
            f.file("Documents/" + inside, age: 400 * days)
        }
        let result = await large(f)
        #expect(result.items.map(\.displayName) == ["big.bin"])
        #expect(result.items.allSatisfy { $0.category == .largeOldFiles && $0.risk == .review && !$0.autoSelected })
    }

    @Test("A recorded open date takes a file off the list; an unindexed file's invented one does not count")
    func openedDate() async {
        let f = Fixture()
        f.file("Documents/old.bin", age: 400 * days)
        let recent = Date().addingTimeInterval(-2 * days)
        let opened = MetadataReader(spotlight: { _ in
            ["kMDItemContentType": "public.data", "kMDItemLastUsedDate": recent] })
        #expect(await large(f, opened).items.isEmpty)
        let invented = MetadataReader(spotlight: { _ in ["kMDItemLastUsedDate": recent] })
        #expect(await large(f, invented).items.map(\.risk) == [.review])
    }

    @Test("A blocked folder is reported by both scanners")
    func blocked() async throws {
        let f = Fixture()
        let desktop = f.dir("Desktop")
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: desktop)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: desktop) }
        #expect(await large(f).unreadableRoots == [desktop])
        #expect(await ScreenCaptureScanner().scan(f.context()).unreadableRoots == [desktop])
    }

    @Test("Screenshots are found by Spotlight's mark or by name, also in the chosen folder")
    func screenshots() async throws {
        let f = Fixture()
        f.file("Desktop/Captura.png")
        f.file("Desktop/holiday.png")
        f.file("Pictures/Shots/Screenshot 1.png")
        let plist = try PropertyListSerialization.data(fromPropertyList: ["location": "~/Pictures/Shots"],
                                                       format: .xml, options: 0)
        f.dir("Library/Preferences")
        try plist.write(to: URL(fileURLWithPath: f.root + "/Library/Preferences/com.apple.screencapture.plist"))
        let marked = MetadataReader(spotlight: { path in
            ["kMDItemContentType": "public.png", "kMDItemIsScreenCapture": path.hasSuffix("Captura.png")] })
        let result = RecommendationEngine().apply(
            to: [await ScreenCaptureScanner().scan(f.context(metadata: marked))])[0]
        #expect(Set(result.items.map(\.displayName)) == ["Captura.png", "Screenshot 1.png"])
        #expect(result.items.allSatisfy { $0.category == .screenRecordings && $0.risk == .review && !$0.autoSelected })
    }

    private func app(_ f: Fixture, _ name: String, _ id: String) throws -> String {
        let app = f.dir("Apps/\(name).app")
        f.dir("Apps/\(name).app/Contents/Frameworks/Electron Framework.framework")
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": id], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: app + "/Contents/Info.plist"))
        return app
    }

    private func plist(_ f: Fixture, _ relative: String, _ value: [String: Any]) throws {
        f.file(relative, bytes: 1)
        try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: f.root + "/" + relative))
    }

    /// Scanned two months on, so age alone would tick anything that may be ticked.
    private func later(_ scanner: any CleanupScanner, _ ctx: ScanContext) async -> [Item] {
        RecommendationEngine().apply(to: [await scanner.scan(ctx)])[0].items
    }

    private var future: Date { Date().addingTimeInterval(60 * days) }

    @Test("Electron and container caches are offered for review, only while the app is closed")
    func appCaches() async throws {
        let f = Fixture()
        let slack = try app(f, "Slack", "com.tinyspeck.slackmacgap")
        for dir in ["Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage", "Service Worker/ScriptCache",
                    "Service Worker/Database", "Local Storage"] {
            f.file("Library/Application Support/Slack/\(dir)/blob")
        }
        f.file("Library/Application Support/Other/Cache/blob")
        f.file("Library/Containers/com.tinyspeck.slackmacgap/Data/Library/Caches/blob")
        f.file("Library/Containers/com.tinyspeck.slackmacgap/Data/Documents/mine")
        let installed = InstalledApps(bundleIDs: ["com.tinyspeck.slackmacgap"], names: ["slack"], appPaths: [slack])
        let items = await later(CacheScanner(), f.context(now: future, installed: installed))
        #expect(Set(items.map(\.displayName)) == [
            "Slack: Cache", "Slack: Code Cache", "Slack: GPUCache", "Slack: Service Worker/CacheStorage",
            "Slack: Service Worker/ScriptCache", "com.tinyspeck.slackmacgap cache"])
        #expect(items.allSatisfy { $0.category == .userCaches && $0.risk == .review && !$0.autoSelected })
        let open = f.context(installed: installed, running: RunningApps(bundleIDs: ["com.tinyspeck.slackmacgap"]))
        #expect(await later(CacheScanner(), open).isEmpty)
    }

    @Test("Developer and model caches are review only, and Hugging Face's token is left alone")
    func developerCaches() async throws {
        let f = Fixture()
        for path in ["Library/Developer/Xcode/iOS DeviceSupport/17.0/sym", "Library/Developer/Xcode/Archives/day/a",
                     ".ollama/models/blobs/m", ".cache/huggingface/hub/models--a--b/w", "Library/Caches/go-build/x"] {
            f.file(path)
        }
        f.file(".cache/huggingface/token")
        let items = await later(DeveloperJunkScanner(), f.context(now: future))
        #expect(items.count == 5)
        #expect(items.allSatisfy { $0.category == .developerJunk && $0.risk == .review && !$0.autoSelected })
        #expect(!items.contains { $0.path.hasSuffix("token") || $0.path.hasSuffix("huggingface") })
        #expect(await later(CacheScanner(), f.context(now: future)).isEmpty)
    }

    @Test("Only simulators whose runtime is missing are offered, and none when no runtime can be read")
    func simulators() async throws {
        let f = Fixture()
        let devices = "Library/Developer/CoreSimulator/Devices/"
        try plist(f, devices + "A/device.plist", ["name": "Old", "runtime": "com.apple.CoreSimulator.SimRuntime.iOS-15-0"])
        try plist(f, devices + "B/device.plist", ["name": "New", "runtime": "com.apple.CoreSimulator.SimRuntime.iOS-26-0"])
        try plist(f, "sim/Images/images.plist",
                  ["images": [["runtimeInfo": ["bundleIdentifier": "com.apple.CoreSimulator.SimRuntime.iOS-26-0"]]]])
        var ctx = f.context()
        #expect(await later(DeveloperJunkScanner(), ctx).isEmpty)
        ctx.outside = OutsideRoots(simulators: f.root + "/sim")
        // The runtimes folder itself also gets a display-only row.
        let items = await later(DeveloperJunkScanner(), ctx).filter { $0.displayOnly != true }
        #expect(items.map(\.displayName) == ["Simulator: Old (iOS-15-0)"])
        #expect(items.map(\.risk) == [.review])
    }

    @Test("xip and iso, and web data of removed apps, are never ticked")
    func archivesAndWebData() async {
        let f = Fixture()
        f.markDownloaded(f.file("Downloads/Xcode.xip"))
        f.markDownloaded(f.file("Downloads/linux.iso"))
        let installers = await later(InstallerScanner(), f.context(now: future))
        #expect(installers.map(\.risk) == [.review, .review])
        f.file("Library/HTTPStorages/com.gone.app/httpstorages.sqlite")
        f.file("Library/HTTPStorages/com.gone.other.binarycookies")
        f.file("Library/WebKit/com.gone.app/WebsiteData/x")
        f.file("Library/HTTPStorages/com.example.keep.binarycookies")
        let left = await later(LeftoverScanner(), f.context(now: future))
        #expect(left.count == 3)
        #expect(left.allSatisfy { $0.category == .appLeftovers && $0.risk == .review && !$0.autoSelected })
    }

    @Test("Old or superseded firmware may be ticked; a recent newest one is for review")
    func firmware() async {
        let f = Fixture()
        let folder = "Library/iTunes/iPhone Software Updates/"
        f.file(folder + "iPhone15,2_17.9_21A1_Restore.ipsw")
        f.file(folder + "iPhone15,2_17.10_21B2_Restore.ipsw")
        let now = await later(InstallerScanner(), f.context())
        #expect(Set(now.map { "\($0.displayName.split(separator: "_")[1]) \($0.risk.rawValue)" })
            == ["17.9 safe", "17.10 review"])
        #expect(now.allSatisfy { $0.category == .staleInstallers && $0.autoSelected == ($0.risk == .safe) })
        #expect(await later(InstallerScanner(), f.context(now: future)).map(\.risk) == [.safe, .safe])
    }

    @Test("Chat media and the Office cache are shown with a size, cannot be ticked, and are not removed")
    func showOnly() async {
        let f = Fixture()
        let media = [
            "Library/Group Containers/group.net.whatsapp.WhatsApp.shared/Message/Media/a",
            "Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/stable/account-1/postbox/media/a",
        ]
        media.forEach { f.file($0) }
        f.file("Library/Group Containers/UBF8T346G9.Office/Library/Caches/a")
        let chat = await later(LargeFileScanner(), f.context(now: future))
        #expect(Set(chat.map(\.displayName)) == ["WhatsApp media", "Telegram media"])
        let office = await later(CacheScanner(), f.context(now: future))
        #expect(office.map(\.category) == [.userCaches])
        for item in chat + office {
            #expect(item.displayOnly == true && item.risk == .unknown && !item.isSelectable && !item.autoSelected)
            #expect(item.bytes > 0)
        }
        #expect(CategoryResult(category: .largeOldFiles, items: chat).totalBytes == 0)
    }

    @Test("The executor refuses a display-only row whatever its risk says")
    func displayOnlyRefused() {
        let f = Fixture()
        let path = f.file("Documents/shown.bin")
        let item = Item(category: .largeOldFiles, path: path, displayName: "shown.bin", bytes: 1,
                        modified: .distantFuture, risk: .review, rationale: [], displayOnly: true)
        #expect(!item.isSelectable)
        let report = f.executor().run(items: [item])
        #expect(report.outcomes.map(\.status) == [.skipped])
        #expect(FS.exists(path))
    }

    @Test("Large stores in home are review; those outside are shown only and refused")
    func largeStores() async {
        let f = Fixture(), outside = Fixture()
        for path in [".android/avd/a", "Library/Android/sdk/system-images/a", "go/pkg/mod/a",
                     ".rustup/toolchains/stable/a", ".nvm/versions/node/v20/a", ".pyenv/versions/3.12/a",
                     "Library/Containers/com.docker.docker/Data/vm"] {
            f.file(path)
        }
        ["tmp/a", "sim/a", "Shared/a", "GarageBand/a"].forEach { outside.file($0) }
        var ctx = f.context(now: future, installed: InstalledApps(bundleIDs: ["com.docker.docker"], names: ["docker"]))
        ctx.outside = OutsideRoots(simulators: outside.root + "/sim", temporary: outside.root + "/tmp",
                                   shared: outside.root + "/Shared", soundLibraries: [outside.root + "/GarageBand"])
        let developer = await later(DeveloperJunkScanner(), ctx)
        let kept = developer.filter { $0.displayOnly != true }
        #expect(kept.count == 6)
        #expect(kept.allSatisfy { $0.category == .developerJunk && $0.risk == .review && !$0.autoSelected })
        let shown = developer.filter { $0.displayOnly == true } + (await later(LargeFileScanner(), ctx))
        #expect(Set(shown.map(\.displayName)) == ["Temporary files", "Simulator runtimes", "Docker data",
                                                  "Shared folder", "Sound library: GarageBand"])
        #expect(shown.allSatisfy { $0.displayOnly == true && !$0.isSelectable && !$0.autoSelected })
        let report = f.executor().run(items: shown)
        #expect(report.outcomes.allSatisfy { $0.status == .skipped })
        #expect(shown.allSatisfy { FS.exists($0.path) })
    }

    @Test("What iCloud syncs is for review and says so; what has not uploaded is not offered")
    func synced() async {
        let f = Fixture()
        f.markDownloaded(f.file("Desktop/App.dmg"))
        f.file("Desktop/Screenshot 1.png")
        f.file("Documents/big.bin", age: 400 * days)
        f.file("Documents/uploading.bin", age: 400 * days)
        let cloud: @Sendable (String) -> CloudState? = { path in
            if path.hasSuffix("uploading.bin") { return CloudState(isUploaded: false) }
            return path.hasSuffix("/Desktop") || path.hasSuffix("/Documents") ? CloudState() : nil
        }
        let ctx = ScanContext(home: f.root, safety: SafetyEngine(home: f.root, cloudState: cloud),
                              installed: InstalledApps(bundleIDs: ["com.example.keep"], names: []),
                              now: future, metadata: Fixture.indexed)
        var items: [Item] = []
        for scanner: any CleanupScanner in [InstallerScanner(), ScreenCaptureScanner(),
                                            LargeFileScanner(minimumBytes: 1_000_000)] {
            items += await later(scanner, ctx)
        }
        #expect(Set(items.map(\.displayName)) == ["App.dmg", "Screenshot 1.png", "big.bin"])
        #expect(items.allSatisfy { $0.risk == .review && !$0.autoSelected && $0.removesEverywhere })
    }

    @Test("Only a startup item whose program is really gone is listed, for review")
    func startupItems() async throws {
        let f = Fixture()
        let tool = f.file("bin/tool")
        let agents = "Library/LaunchAgents/"
        try plist(f, agents + "com.gone.agent.plist", ["Label": "com.gone.agent", "ProgramArguments": [f.root + "/bin/gone"]])
        try plist(f, agents + "com.here.agent.plist", ["Program": tool])
        try plist(f, agents + "com.disk.agent.plist", ["Program": "/Volumes/sweep-no-such-disk/tool"])
        try plist(f, agents + "com.bare.agent.plist", ["ProgramArguments": ["python3"]])
        let items = await later(LeftoverScanner(), f.context(now: future))
        #expect(items.map(\.displayName) == ["com.gone.agent (program missing)"])
        #expect(items.allSatisfy { $0.category == .appLeftovers && $0.risk == .review && !$0.autoSelected })
    }

    @Test("An old media library is one review item; a photo library is not offered")
    func mediaLibrary() async {
        let f = Fixture()
        f.file("Movies/Cut.fcpbundle/event/clip.mov")
        f.file("Movies/Family.photoslibrary/originals/a")
        f.ageTree("Movies", age: 400 * days)
        let items = await large(f).items
        #expect(items.map(\.displayName) == ["Cut.fcpbundle"])
        #expect(items.allSatisfy { $0.category == .largeOldFiles && $0.risk == .review && !$0.autoSelected })
        #expect(items.first?.rationale.contains { $0.rule == "Media library" } == true)
    }

    @Test("A cache too big to measure is only shown, since it could not be cleaned")
    func tooBig() async {
        let f = Fixture()
        f.file(".cache/uv/a")
        f.file(".cache/uv/b")
        let ctx = ScanContext(home: f.root, installed: InstalledApps(bundleIDs: [], names: []),
                              limits: FS.WalkLimits(maxEntries: 1), metadata: Fixture.indexed)
        let items = await later(DeveloperJunkScanner(), ctx)
        #expect(items.map(\.displayOnly) == [true])
        #expect(items.map(\.isSelectable) == [false])
    }

    @Test("Firmware for different devices named with underscores never supersedes each other")
    func underscoreFirmware() async {
        let f = Fixture()
        let folder = "Library/iTunes/iPhone Software Updates/"
        f.file(folder + "iPhone_4.7_P3_14.0_18A373_Restore.ipsw")
        f.file(folder + "iPhone_5.5_P3_15.0_19A346_Restore.ipsw")
        #expect(await later(InstallerScanner(), f.context()).map(\.risk) == [.review, .review])
    }

    @Test("Another account's folder in Shared is not reported as a permission problem")
    func unreadableOutside() async throws {
        let f = Fixture(), outside = Fixture()
        outside.file("Shared/a")
        let closed = outside.dir("Shared/closed")
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: closed)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: closed) }
        var ctx = f.context()
        ctx.outside = OutsideRoots(shared: outside.root + "/Shared")
        let result = await LargeFileScanner().scan(ctx)
        #expect(result.items.count == 1 && result.skipped.isEmpty)
    }

    @Test("A link to a disk that is not connected is not a missing program")
    func unpluggedLink() async throws {
        let f = Fixture()
        let link = f.symlink("bin/tool", to: "/Volumes/sweep-no-such-disk/tool")
        try plist(f, "Library/LaunchAgents/com.link.agent.plist", ["Program": link])
        #expect(await later(LeftoverScanner(), f.context()).isEmpty)
    }
}
