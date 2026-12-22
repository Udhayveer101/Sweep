import Foundation
import Testing
@testable import SweepCore

/// A working lookup that knows nothing beyond what it is given.
private func lookup(known: [(id: String, path: String)] = [], located: [String: String] = [:],
                    teams: [String: String] = [:]) -> AppLookup {
    AppLookup(spotlightApps: { known },
              locate: { id in located[id].map { [$0] } ?? [] },
              team: { teams[($0 as NSString).lastPathComponent] })
}

private extension Fixture {
    func path(_ relative: String) -> String { root + "/" + relative }

    func plist(_ relative: String, _ keys: [String: Any]) {
        dir((relative as NSString).deletingLastPathComponent)
        let data = try! PropertyListSerialization.data(fromPropertyList: keys, format: .xml, options: 0)
        try! data.write(to: URL(fileURLWithPath: path(relative)))
    }

    func app(_ relative: String, id: String) {
        plist(relative + "/Contents/Info.plist", ["CFBundleIdentifier": id])
    }

    /// Apps under Apps/, which stands in for /Applications.
    func catalog(_ lookup: AppLookup) -> InstalledApps {
        AppCatalog(home: root, roots: [path("Apps")], launchdFolders: [path("LaunchAgents")], lookup: lookup).build()
    }

    /// A Spotlight that lists every app the fixture holds.
    func indexed(_ apps: [(id: String, path: String)], located: [String: String] = [:],
                 teams: [String: String] = [:]) -> AppLookup {
        lookup(known: apps.map { (id: $0.id, path: path($0.path)) }, located: located, teams: teams)
    }

    func oldContainer(_ folder: String, owner: String) {
        plist("Library/Containers/\(folder)/.com.apple.containermanagerd.metadata.plist",
              ["MCMMetadataIdentifier": owner])
        file("Library/Containers/\(folder)/Data/blob.bin", bytes: 5_000_000)
        ageTree("Library/Containers/\(folder)", age: 400 * days)
    }

    func leftovers(_ installed: InstalledApps) async -> [Item] {
        await LeftoverScanner().scan(context(installed: installed)).items
    }
}

@Suite("App ownership")
struct AppCatalogTests {

    @Test("Data of nested apps, helpers, extensions, wrapped apps and background jobs is never a leftover")
    func installedDataIsNotLeftover() async {
        let f = Fixture()
        f.app("Apps/Vendor/X.app", id: "org.vendorx.X")
        f.app("Apps/Vendor/X.app/Contents/PlugIns/Share.appex", id: "net.other.share")
        f.app("Apps/Vendor/X.app/Contents/Library/LoginItems/Start.app", id: "io.starter.login")
        f.plist("Apps/Phone.app/Wrapper/Phone.app/Info.plist",
                ["CFBundleIdentifier": "co.phone.ios", "CFBundleName": "PhoneThing"])
        f.plist("LaunchAgents/job.plist",
                ["Label": "dev.quiet.agentjob", "ProgramArguments": ["/usr/local/bin/quietd"]])
        let installed = f.catalog(f.indexed(
            [("org.vendorx.X", "Apps/Vendor/X.app"), ("co.phone.ios", "Apps/Phone.app")],
            teams: ["X.app": "AB12CD34EF"]))
        #expect(installed.doubt == nil)

        for id in ["org.vendorx.X", "net.other.share", "io.starter.login", "co.phone.ios", "dev.quiet.agentjob"] {
            f.oldContainer(id, owner: id)
        }
        f.oldContainer("group", owner: "group.org.vendorx.shared")
        f.oldContainer("team", owner: "AB12CD34EF.Office")
        f.file("Library/Application Support/PhoneThing/x.bin", bytes: 5_000_000, age: 400 * days)
        f.file("Library/Application Support/vendorx/x.bin", bytes: 5_000_000, age: 400 * days)
        #expect(await f.leftovers(installed).isEmpty)
    }

    @Test("A folder spelled with hyphens belongs to the app spelled with spaces")
    func spelling() async {
        let f = Fixture()
        f.app("Apps/Some English Test.app", id: "org.some.test")
        let installed = f.catalog(f.indexed([("org.some.test", "Apps/Some English Test.app")]))
        for name in ["some-english-test", "SomeEnglishTest", "some_english"] {
            f.file("Library/Application Support/\(name)/x.bin", bytes: 5_000_000)
        }
        // Neither a stray file nor a container Sweep cannot read the owner of is a leftover.
        f.file("Library/Containers/.DS_Store", bytes: 10_000)
        f.file("Library/Containers/6B38CC92-D312-419C-9755-F97BD9F0E516/Data/x.bin", bytes: 5_000_000)
        #expect(await f.leftovers(installed).isEmpty)
    }

    @Test("An app found elsewhere keeps its data, and only a truly absent one is offered as safe")
    func elsewhere() async {
        let f = Fixture()
        f.app("Apps/Keep.app", id: "org.keeper.Keep")
        let installed = f.catalog(f.indexed([("org.keeper.Keep", "Apps/Keep.app")],
                                            located: ["org.far.Away": "/Volumes/x/Away.app"]))
        f.oldContainer("org.far.Away", owner: "org.far.Away")
        f.oldContainer("com.gone.Tool", owner: "com.gone.Tool")
        f.oldContainer("org.keeper.Other", owner: "org.keeper.Other")

        let items = await f.leftovers(installed)
        #expect(items.map(\.displayName).sorted() == ["com.gone.Tool", "org.keeper.Other"])
        #expect(items.first { $0.displayName == "com.gone.Tool" }?.risk == .safe)
        // Another app by the same maker is installed, so this is not certain.
        #expect(items.first { $0.displayName == "org.keeper.Other" }?.risk == .review)
    }

    @Test("Spotlight off, missing an app, or an unreadable app list selects no leftover")
    func blindSpots() async {
        let f = Fixture()
        f.app("Apps/Keep.app", id: "org.keeper.Keep")
        f.oldContainer("com.gone.Tool", owner: "com.gone.Tool")
        let blind = [
            f.catalog(AppLookup(spotlightApps: { nil })),
            f.catalog(lookup(known: [])),
            InstalledApps(bundleIDs: ["org.keeper.Keep"], names: ["keep"]),
        ]
        f.app("Apps/Locked/Y.app", id: "org.y.Y")
        chmod(f.path("Apps/Locked"), 0)
        defer { chmod(f.path("Apps/Locked"), 0o755) }
        let unreadable = f.catalog(f.indexed([("org.keeper.Keep", "Apps/Keep.app")]))

        for installed in blind + [unreadable] {
            #expect(installed.doubt != nil)
            let items = await f.leftovers(installed)
            #expect(!items.isEmpty)
            #expect(items.allSatisfy { $0.risk != .safe })
        }
    }

    @Test("A made-up last-used date from an unindexed file never makes a leftover safe")
    func inventedDate() async {
        let f = Fixture()
        f.oldContainer("com.gone.Tool", owner: "com.gone.Tool")
        let old = Date(timeIntervalSinceNow: -900 * days)
        let ctx = ScanContext(home: f.root, installed: InstalledApps(bundleIDs: ["a.b.c"], names: [], lookup: lookup()),
                              metadata: MetadataReader(spotlight: { _ in
                                  ["kMDItemLastUsedDate": old, "kMDItemFSName": "x"]
                              }))
        let items = await LeftoverScanner().scan(ctx).items
        #expect(!items.isEmpty && items.allSatisfy { $0.risk != .safe && $0.evidence?.lastUsed == nil })
    }

    @Test("A scan given no app list builds one, once, off the main actor")
    @MainActor
    func builtByTheScan() async throws {
        final class Count: @unchecked Sendable { var calls = 0; var onMain = false }
        let count = Count()
        let f = Fixture()
        let ctx = ScanContext(home: f.root, catalog: { _ in
            count.calls += 1
            count.onMain = Thread.isMainThread
            return InstalledApps(bundleIDs: ["a.b.c"], names: [])
        })
        _ = try await ScanOrchestrator().scan(context: ctx)
        #expect(count.calls == 1)
        #expect(!count.onMain)
    }
}

@Suite("Weak matches and Apple data")
struct WeakMatchTests {
    /// Everything can be checked, so only the rule under test holds an item back.
    private let clear = InstalledApps(bundleIDs: ["org.keeper.Keep"], names: ["keep"], lookup: lookup())

    @Test("A name nothing declares is never safe, however much it looks like an identifier")
    func undeclaredNames() async {
        let f = Fixture()
        f.file("Library/Application Support/com.gone.Tool/x.bin", bytes: 5_000_000)
        f.ageTree("Library/Application Support", age: 400 * days)
        let items = await f.leftovers(clear)
        #expect(items.first?.risk == .review)
        #expect(items.first?.attribution == .pathConvention)
    }

    @Test("macOS folders are never listed, and daemon-like names are never safe")
    func appleAndDaemons() async {
        let f = Fixture()
        for name in ["AddressBook", "CloudDocs", "contactsd", "App Store", "group.com.apple.notes"] {
            f.file("Library/Application Support/\(name)/x.bin", bytes: 5_000_000)
        }
        f.ageTree("Library/Application Support", age: 400 * days)
        f.oldContainer("com.gone.helperd", owner: "com.gone.helperd")
        f.oldContainer("com.gone.updateagent", owner: "com.gone.updateagent")
        let items = await f.leftovers(clear)
        #expect(items.map(\.displayName).sorted() == ["com.gone.helperd", "com.gone.updateagent"])
        #expect(items.allSatisfy { $0.risk == .review })
    }

    @Test("Apple's caches are hidden and counted, and Xcode's still shows")
    func appleCaches() async throws {
        let f = Fixture()
        for name in ["com.apple.bird", "CloudKit", "com.apple.dt.Xcode", "com.other.app"] {
            f.file("Library/Caches/\(name)/blob.bin", bytes: 3_000_000)
        }
        f.ageTree("Library/Caches", age: 90 * days)
        let report = try await ScanOrchestrator().scan(context: f.context())
        let names = report.allItems.map { ($0.path as NSString).lastPathComponent }
        #expect(!names.contains("com.apple.bird") && !names.contains("CloudKit"))
        #expect(names.contains("com.other.app"))
        #expect(report.hiddenCount == 2)
        #expect(report.hiddenBytes >= 6_000_000)
    }
}

@Suite("User data in leftovers")
struct LeftoverDataTests {
    private let clear = InstalledApps(bundleIDs: ["org.keeper.Keep"], names: ["keep"], lookup: lookup())

    @Test("Databases, disks and wallets send a leftover to review")
    func data() async {
        let f = Fixture()
        for (owner, extra) in [("com.gone.Base", "store.sqlite"), ("com.gone.Disk", "linux.vm/disk.bin"),
                               ("com.gone.Coin", "wallet.dat"), ("com.gone.Plain", "blob.txt")] {
            f.file("Library/Containers/\(owner)/Data/\(extra)", bytes: 2_000_000)
            f.oldContainer(owner, owner: owner)
        }
        f.file("Library/Application Support/com.gone.solo.sqlite", bytes: 5_000_000, age: 400 * days)
        let items = await f.leftovers(clear)
        let risks = Dictionary(uniqueKeysWithValues: items.map { ($0.displayName, $0.risk) })
        #expect(risks["com.gone.Base"] == .review)
        #expect(risks["com.gone.Disk"] == .review)
        #expect(risks["com.gone.Coin"] == .review)
        #expect(risks["com.gone.Plain"] == .safe)
        let solo = items.first { $0.displayName == "com.gone.solo.sqlite" }
        #expect(solo?.rationale.contains { $0.rule == "Holds your data" } == true)
    }

    @Test("A leftover the walk could not finish is never safe")
    func unfinished() async {
        let f = Fixture()
        f.file("Library/Containers/com.gone.Shut/Data/private/x.bin")
        f.oldContainer("com.gone.Shut", owner: "com.gone.Shut")
        let locked = f.root + "/Library/Containers/com.gone.Shut/Data/private"
        chmod(locked, 0)
        defer { chmod(locked, 0o755) }
        let shut = await f.leftovers(clear)
        #expect(shut.first?.risk == .review)
    }

    @Test("A cache with a database inside is still an ordinary cache")
    func cachesKeepTheirRule() async {
        let f = Fixture()
        f.file("Library/Caches/com.other.app/Cache.db", bytes: 3_000_000)
        f.ageTree("Library/Caches", age: 90 * days)
        let items = await CacheScanner().scan(f.context()).items
        #expect(items.first?.risk == .safe)
    }
}

/// Reports fixed items, so overlap removal can be tested through the real orchestrator.
private struct Fixed: CleanupScanner {
    let category: SweepCategory
    let items: [Item]
    func scan(_ ctx: ScanContext) async -> CategoryResult { CategoryResult(category: category, items: items) }
}

private func item(_ category: SweepCategory, _ path: String, _ risk: Risk, bytes: Int64 = 10) -> Item {
    Item(category: category, path: path, displayName: (path as NSString).lastPathComponent,
         bytes: bytes, modified: Date(), risk: risk,
         rationale: [Rationale(rule: "r", detail: "why \(risk.rawValue)")])
}

@Suite("Overlap removal")
struct OverlapTests {
    private func run(_ scanners: [Fixed]) async throws -> ScanReport {
        try await ScanOrchestrator(scanners: scanners).scan(context: Fixture().context())
    }

    @Test("A safe parent takes its review child's verdict, in either scanner order")
    func reviewChild() async throws {
        let parent = Fixed(category: .userCaches, items: [item(.userCaches, "/h/a", .safe, bytes: 30)])
        let child = Fixed(category: .userLogs, items: [item(.userLogs, "/h/a/b/c", .review)])
        for order in [[parent, child], [child, parent]] {
            let report = try await run(order)
            #expect(report.allItems.map(\.path) == ["/h/a"])
            #expect(report.allItems.first?.risk == .review)
            #expect(report.allItems.first?.autoSelected == false)
            #expect(report.totalBytes == 30)
        }
    }

    @Test("A parent holding something protected is not offered")
    func protectedChild() {
        let out = ScanOrchestrator.deduplicate([
            CategoryResult(category: .userLogs, items: [item(.userLogs, "/h/a/keys", .protected)]),
            CategoryResult(category: .userCaches, items: [item(.userCaches, "/h/a", .safe, bytes: 30)]),
        ])
        #expect(out.allSatisfy { $0.items.isEmpty })
        #expect(out[1].hiddenCount == 1 && out[1].hiddenBytes == 30)
    }

    @Test("A real folder holding a Photos library or keys is not offered")
    func realProtectedChild() async {
        let f = Fixture()
        f.file("Library/Caches/com.other.a/Old.photoslibrary/x", bytes: 3_000_000)
        f.file("Library/Caches/com.other.b/.ssh/id", bytes: 3_000_000)
        f.ageTree("Library/Caches", age: 90 * days)
        let result = await CacheScanner().scan(f.context())
        #expect(result.items.isEmpty)
    }

    @Test("What must never be pre-ticked stays so through its parent, and siblings are not children")
    func neverPreselected() async throws {
        let report = try await run([
            Fixed(category: .userCaches, items: [item(.userCaches, "/h/a", .safe), item(.userCaches, "/h/b", .safe)]),
            Fixed(category: .trash, items: [item(.trash, "/h/a/old", .safe)]),
            Fixed(category: .userLogs, items: [item(.userLogs, "/h/b-x", .review)]),
        ])
        let risks = Dictionary(uniqueKeysWithValues: report.allItems.map { ($0.path, $0.risk) })
        #expect(risks == ["/h/a": .review, "/h/b": .safe, "/h/b-x": .review])
    }

    @Test("The same file in two categories keeps the first one's verdict")
    func samePath() {
        let out = ScanOrchestrator.deduplicate([
            CategoryResult(category: .staleInstallers, items: [item(.staleInstallers, "/h/x.dmg", .safe)]),
            CategoryResult(category: .largeOldFiles, items: [item(.largeOldFiles, "/h/x.dmg", .review)]),
        ])
        // "Your own file" is that category's rule, not something found wrong with the installer.
        #expect(out[0].items.first?.risk == .safe)
        #expect(out[1].items.isEmpty)
    }
}

@Suite("Not the user's, and developer caches")
struct OwnershipAndDeveloperTests {

    @Test("Items owned by someone else are hidden and counted")
    func otherUsers() async {
        let f = Fixture()
        f.file("Library/Caches/com.other.app/blob.bin", bytes: 3_000_000)
        var ctx = f.context()
        ctx.userID = getuid() + 1
        let result = await CacheScanner().scan(ctx)
        #expect(result.items.isEmpty)
        #expect(result.hiddenCount == 1 && result.hiddenBytes >= 3_000_000)
    }

    @Test("Items macOS restricts are not offered")
    func restricted() {
        let ctx = Fixture().context()
        func meta(_ flags: UInt32) -> FS.Meta {
            FS.Meta(isDirectory: true, isSymlink: false, bytes: 0, modified: Date(), deviceID: 1,
                    inode: 1, owner: getuid(), linkCount: 1, flags: flags)
        }
        #expect(ctx.mayOffer(meta(0)))
        #expect(!ctx.mayOffer(meta(0x0008_0000)))
    }

    @Test("Every cache the app cache scanner leaves to the developer scanner is listed there")
    func developerCaches() async {
        let f = Fixture()
        for name in developerOwnedCacheNames {
            f.file("Library/Caches/\(name)/blob.bin", bytes: 3_000_000)
        }
        let paths = await DeveloperJunkScanner().scan(f.context()).items.map(\.path)
        #expect(Set(paths.map { ($0 as NSString).lastPathComponent }) == developerOwnedCacheNames)
        #expect(await CacheScanner().scan(f.context()).items.isEmpty)

        let open = await DeveloperJunkScanner().scan(f.context(running: RunningApps(bundleIDs: ["com.apple.dt.Xcode"])))
        #expect(!open.items.contains { $0.path.hasSuffix("com.apple.dt.Xcode") })
    }
}
