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

    @Test("An app found elsewhere keeps its data, and only a truly absent one is offered as safe")
    func elsewhere() async {
        let f = Fixture()
        f.app("Apps/Keep.app", id: "org.keeper.Keep")
        let installed = f.catalog(f.indexed([("org.keeper.Keep", "Apps/Keep.app")],
                                            located: ["org.far.away": "/Volumes/x/Away.app"]))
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
        let ctx = ScanContext(home: f.root, installed: InstalledApps(bundleIDs: ["a.b.c"], names: []),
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
