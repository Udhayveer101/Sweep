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
        let items = await later(DeveloperJunkScanner(), ctx)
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
}
