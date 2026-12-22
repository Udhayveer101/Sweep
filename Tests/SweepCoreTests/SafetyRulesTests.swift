import Foundation
import Testing
@testable import SweepCore

@Suite("Safety rules: Spotlight evidence")
struct SpotlightEvidenceTests {

    /// What macOS returns for a path it never indexed: file-system attributes and an invented
    /// last-used date equal to the write time.
    let unindexed = MetadataReader(spotlight: { _ in
        ["kMDItemFSName": "App.dmg", "kMDItemFSSize": 1,
         "kMDItemLastUsedDate": Date().addingTimeInterval(-900 * days)]
    })

    @Test("File-system attributes alone are not evidence, so an old installer is not safe")
    func unindexedIsUnknown() {
        let f = Fixture()
        let path = f.file("Downloads/App.dmg", bytes: 5_000_000, age: 900 * days)
        let evidence = unindexed.evidence(for: path)
        #expect(evidence.lastUsed == nil)
        #expect(evidence.metadataUnavailable)
        let v = f.engine.classify(path: path, category: .staleInstallers, evidence: evidence,
                                  bytes: 5_000_000, attribution: nil)
        #expect(v.risk == .review)
    }

    @Test("The real reader calls a never-indexed file unknown")
    func realReader() {
        let f = Fixture()
        let path = f.file("Downloads/App.dmg", age: 900 * days)
        let evidence = MetadataReader().evidence(for: path)
        #expect(evidence.metadataUnavailable)
        #expect(evidence.lastUsed == nil)
    }

    @Test("The last-used attribute is read directly, but cannot make an unindexed item high confidence")
    func lastUsedAttribute() {
        let f = Fixture()
        let path = f.file("Downloads/App.dmg")
        var words = [Int64(1_700_000_000).littleEndian, Int64(0).littleEndian]
        _ = setxattr(path, "com.apple.lastuseddate#PS", &words, 16, 0, 0)
        let evidence = unindexed.evidence(for: path)
        #expect(evidence.lastUsed == Date(timeIntervalSince1970: 1_700_000_000))
        #expect(evidence.confidence(for: .staleInstallers) == .low)
    }
}

/// Stands in for iCloud: everything at or under `root` syncs.
func syncing(_ root: String, _ state: CloudState = CloudState()) -> @Sendable (String) -> CloudState? {
    { $0 == root || FS.isDescendant($0, of: root) ? state : nil }
}

@Suite("Safety rules: iCloud sync")
struct CloudSyncTests {
    let old = UsageEvidence(modified: Date().addingTimeInterval(-400 * days),
                            added: Date().addingTimeInterval(-400 * days))

    @Test("A synced item is never pre-ticked in any category, and says why")
    func neverPreTicked() {
        let f = Fixture()
        let desktop = f.dir("Desktop")
        // Only the folder answers: the item inherits it from its ancestor.
        let engine = SafetyEngine(home: f.root, cloudState: { $0 == desktop ? CloudState() : nil })
        let path = f.file("Desktop/App.dmg")
        for category in SweepCategory.allCases {
            let v = engine.classify(path: path, category: category, evidence: old, bytes: 500_000_000,
                                    attribution: .exactBundleID)
            #expect(v.risk != .safe, "\(category)")
            #expect(v.rationale.contains { $0.detail.contains("on all devices") }, "\(category)")
        }
    }

    @Test("A file that is not uploaded, or is in conflict, is never offered")
    func notUploaded() {
        let f = Fixture()
        let path = f.file("Desktop/draft.mov")
        for state in [CloudState(isUploaded: false), CloudState(hasConflicts: true)] {
            let engine = SafetyEngine(home: f.root, cloudState: syncing(path, state))
            #expect(engine.eligibility(of: path) == .cloudNotReady)
        }
        #expect(SafetyEngine(home: f.root, cloudState: syncing(path)).eligibility(of: path) == nil)
    }
}

@Suite("Safety rules: Trash")
struct TrashRuleTests {
    let now = Date()

    func verdict(_ evidence: UsageEvidence) -> SafetyEngine.Verdict {
        let f = Fixture()
        return f.engine.classify(path: f.root + "/.Trash/x", category: .trash, evidence: evidence,
                                 bytes: 5_000_000, attribution: nil, now: now)
    }

    @Test("Age in the Trash comes from the date added, not the edit date")
    func dateAdded() {
        let justTrashed = verdict(UsageEvidence(modified: now.addingTimeInterval(-730 * days), added: now))
        #expect(justTrashed.risk == .review)
        #expect(justTrashed.rationale.contains { $0.rule == "Recently trashed" })
        let longAgo = verdict(UsageEvidence(modified: now, added: now.addingTimeInterval(-90 * days)))
        #expect(longAgo.risk == .safe)
        #expect(verdict(UsageEvidence(modified: now.addingTimeInterval(-730 * days))).risk == .review)
    }

    @Test("A two-year-old file trashed just now is read as trashed just now")
    func realReader() async throws {
        let f = Fixture()
        f.file(".Trash/old.bin", age: 730 * days)
        f.file(".Trash/folder/inner.bin")
        f.ageTree(".Trash/folder", age: 730 * days)
        let result = await TrashScanner().scan(f.context())
        #expect(result.items.count == 2)
        #expect(result.items.allSatisfy { $0.rationale.contains { $0.rule == "Recently trashed" } })
    }

    @Test("Trash items never arrive ticked, even when safe")
    func neverTicked() {
        let item = Item(category: .trash, path: "/u/.Trash/x", displayName: "x", bytes: 5_000_000,
                        modified: now, risk: .safe, rationale: [])
        let out = RecommendationEngine().apply(to: [CategoryResult(category: .trash, items: [item])])
        #expect(out[0].items.map(\.autoSelected) == [false])
    }
}

@Suite("Safety rules: protected places")
struct ProtectedPlaceTests {

    @Test("Refuses each place on the list", arguments: [
        "Library/CloudStorage/OneDrive-Personal/a", "Dropbox/a", "Dropbox (Work)/a", "OneDrive/a",
        "OneDrive - Acme/a", "Google Drive/a", "Box/a", "box sync/a",
        "Library/Application Support/Sweep/settings.json", "Library/Caches/com.sweep.app/updates",
        "Library/Caches/Sweep", "Library/Application Support/Google/Chrome/Default/History",
        "Library/Application Support/Firefox/Profiles/x", "Library/Application Support/Code/User/settings.json",
        "Pictures/Other.photoslibrary", "Pictures/Old.photolibrary/x", "Pictures/A.migratedphotolibrary",
        "Movies/Trip.imovielibrary/clip.mov", "Movies/Cut.fcpbundle/a/b", "Music/Song.logicx/Alternatives",
        "Music/Jam.band/projectData", "Pictures/Catalog Previews.lrdata/x",
        "Documents/project/.ssh/id", ".password-store/a.gpg", ".netrc", ".git-credentials", ".npmrc",
        "Library/Application Support/1Password 4", "Library/Containers/com.1password.1password",
        "Library/Application Support/Bitcoin", "Library/Application Support/Electrum",
        "Library/Application Support/Exodus", "Library/Application Support/Ledger Live", "library/keychains/x",
    ])
    func listed(_ relative: String) {
        let f = Fixture()
        #expect(f.engine.eligibility(of: f.root + "/" + relative) == .protectedLocation)
    }

    @Test("Look-alike names stay eligible")
    func lookAlikes() {
        let f = Fixture()
        for relative in ["Documents/Boxes", "Documents/Dropbox notes.txt", "Library/Caches/com.example.app",
                         "Developer/project/.npmrc", "Movies/Trip.imovielibrary"] {
            #expect(f.engine.eligibility(of: f.root + "/" + relative) == nil, "\(relative)")
        }
    }

    @Test("A moved Dropbox folder is read from info.json")
    func movedDropbox() {
        let f = Fixture()
        f.file("Documents/Sync/Team/a.txt")
        let info = f.root + "/.dropbox/info.json"
        f.dir(".dropbox")
        try? Data("{\"personal\":{\"path\":\"\(f.root)/Documents/Sync\"}}".utf8)
            .write(to: URL(fileURLWithPath: info))
        #expect(f.engine.eligibility(of: f.root + "/Documents/Sync/Team/a.txt") == .protectedLocation)
        #expect(f.engine.eligibility(of: f.root + "/Documents") == .containsProtected)
    }

    @Test("A broken info.json fails closed", arguments: ["not json", "{}", "{\"personal\":{}}"])
    func brokenDropbox(_ contents: String) {
        let f = Fixture()
        f.dir(".dropbox")
        try? Data(contents.utf8).write(to: URL(fileURLWithPath: f.root + "/.dropbox/info.json"))
        #expect(f.engine.eligibility(of: f.root + "/Documents/a") == .dropboxUnreadable)
        #expect(f.engine.eligibility(of: f.root + "/Downloads/a.dmg") == .dropboxUnreadable)
        #expect(f.engine.eligibility(of: f.root + "/Library/Caches/com.example.app") == nil)
    }

    @Test("A Dropbox settings folder that cannot be opened fails closed")
    func unsearchableDropbox() throws {
        let f = Fixture()
        f.file(".dropbox/info.json", bytes: 1)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: f.root + "/.dropbox")
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: f.root + "/.dropbox") }
        guard getuid() != 0 else { return }
        #expect(f.engine.eligibility(of: f.root + "/Documents/a") == .dropboxUnreadable)
    }

    @Test("Only the named caches of a profile are eligible, and only for review")
    func profileCaches() {
        let f = Fixture()
        let chrome = f.root + "/Library/Application Support/Google/Chrome/Default/"
        let code = f.root + "/Library/Application Support/Code/"
        let old = UsageEvidence(modified: Date().addingTimeInterval(-400 * days))
        for path in [chrome + "Cache", chrome + "Code Cache", chrome + "GPUCache",
                     chrome + "Service Worker/CacheStorage", chrome + "Service Worker/ScriptCache", code + "Cache"] {
            #expect(f.engine.eligibility(of: path) == nil, "\(path)")
            let v = f.engine.classify(path: path, category: .userCaches, evidence: old,
                                      bytes: 500_000_000, attribution: .pathConvention)
            #expect(v.risk == .review, "\(path)")
        }
        for path in [chrome + "Service Worker", chrome + "Service Worker/Database", chrome + "Cookies",
                     chrome + "cache", code + "User/globalStorage/Cache", chrome + "Storage/ext/id/Cache"] {
            #expect(f.engine.eligibility(of: path) == .protectedLocation, "\(path)")
        }
    }
}

@Suite("Safety rules: parents of protected things")
struct ContainingFolderTests {

    @Test("A folder holding something protected or listed is refused", arguments: [
        "Documents/p/deep/.ssh/id", "Documents/p/deep/Family.photoslibrary/db", "Documents/p/.gnupg/key",
    ])
    func nested(_ child: String) {
        let f = Fixture()
        f.file(child)
        #expect(f.engine.eligibility(of: f.root + "/Documents/p") == .containsProtected)
    }

    @Test("A user-listed path protects its parents")
    func userListed() {
        let f = Fixture()
        var policy = SafetyPolicy()
        policy.userProtectedPaths = [f.root + "/Library/Caches/app/keep"]
        let engine = SafetyEngine(home: f.root, policy: policy)
        #expect(engine.eligibility(of: f.root + "/Library/Caches/app") == .containsProtected)
        #expect(engine.eligibility(of: f.root + "/Library") == .containsProtected)
        #expect(engine.eligibility(of: f.root + "/Library/Caches/other") == nil)
    }

    @Test("A scanner does not open a folder holding a listed path")
    func listedIsNeverWalked() async throws {
        let f = Fixture()
        f.file("Library/Caches/app/blob", bytes: 5_000_000)
        let keep = f.dir("Library/Caches/app/keep")
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: keep)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: keep) }
        var policy = SafetyPolicy()
        policy.userProtectedPaths = [keep]
        let result = await CacheScanner().scan(f.context(policy: policy))
        #expect(result.items.isEmpty)
        #expect(result.skipped.isEmpty)
    }

    @Test("A folder that cannot be fully read is refused")
    func unreadable() throws {
        let f = Fixture()
        f.file("Documents/p/sub/a")
        let sub = f.root + "/Documents/p/sub"
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: sub)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: sub) }
        guard getuid() != 0 else { return }
        #expect(f.engine.eligibility(of: f.root + "/Documents/p") == .notFullyChecked)
    }

    @Test("A folder holding a media library takes its review verdict")
    func reviewChild() async {
        let f = Fixture()
        f.file("Library/Caches/com.example.gone/Trip.imovielibrary/clip.mov", bytes: 20_000_000)
        f.ageTree("Library/Caches/com.example.gone", age: 90 * days)
        let result = await CacheScanner().scan(f.context())
        #expect(result.items.map(\.risk) == [.review])
    }

    @Test("Scanners drop a folder holding a key, and do not walk into protected folders")
    func walks() async {
        let f = Fixture()
        f.file("Library/Caches/com.example.gone/.ssh/id", bytes: 20_000_000)
        #expect(await CacheScanner().scan(f.context()).items.isEmpty)

        f.file("Documents/.password-store/big.bin", bytes: 3_000_000, age: 400 * days)
        f.file("Documents/mine/big.bin", bytes: 3_000_000, age: 400 * days)
        f.file("Documents/listed/big.bin", bytes: 3_000_000, age: 400 * days)
        var policy = SafetyPolicy()
        policy.userProtectedPaths = [f.root + "/Documents/listed"]
        let result = await LargeFileScanner(minimumBytes: 1_000_000).scan(f.context(policy: policy))
        #expect(result.items.map(\.path) == [f.root + "/Documents/mine/big.bin"])
    }
}

@Suite("Safety rules: narrow exceptions")
struct ExceptionTests {

    @Test("General eligibility still refuses apps, iCloud Drive and Group Containers")
    func generalGateUnchanged() {
        let f = Fixture()
        let cloud = f.file("Library/Mobile Documents/com~apple~CloudDocs/a.txt")
        let group = f.file("Library/Group Containers/TEAM.example/Caches/a")
        let engine = SafetyEngine(home: f.root, cloudState: syncing(f.root + "/Library/Mobile Documents"))
        #expect(engine.eligibility(of: "/Applications/Test.app") == .outsideHome)
        #expect(engine.eligibility(of: cloud) == .protectedLocation)
        #expect(engine.eligibility(of: group) == .protectedLocation)
    }

    func app(_ f: Fixture, _ relative: String, id: String = "com.example.test") -> String {
        let path = f.dir(relative)
        f.dir(relative + "/Contents")
        let data = try! PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": id],
                                                       format: .xml, options: 0)
        FileManager.default.createFile(atPath: path + "/Contents/Info.plist", contents: data)
        return path
    }

    @Test("Apps are eligible only through the uninstaller, at most one folder down")
    func uninstall() {
        let f = Fixture()
        let system = Fixture("applications")
        let engine = SafetyEngine(home: f.root, applicationsRoot: system.root)
        for path in [app(system, "Test.app"), app(system, "Vendor/Test.app"), app(f, "Applications/Test.app")] {
            #expect(engine.uninstallEligibility(of: path, runningApps: .none) == nil, "\(path)")
            #expect(engine.eligibility(of: path) != nil, "\(path)")
            #expect(engine.uninstallEligibility(of: path, runningApps: RunningApps(bundleIDs: ["com.example.test"])) == .inUse)
            #expect(engine.uninstallEligibility(of: path, runningApps: RunningApps(bundlePaths: [path])) == .inUse)
        }
        let others = [system.file("Vendor/other-file"), app(system, "a/b/Deep.app"),
                      app(system, "Test.app/Contents/Inner.app"), system.root, f.file("Documents/a")]
        for path in others {
            #expect(engine.uninstallEligibility(of: path, runningApps: .none) == .notAnApp, "\(path)")
        }
        let apple = app(system, "Safari.app", id: "com.apple.Safari")
        #expect(engine.uninstallEligibility(of: apple, runningApps: .none) == .appleSoftware)
        let link = system.symlink("Link.app", to: system.root + "/Test.app")
        #expect(engine.uninstallEligibility(of: link, runningApps: .none) == .containsSymlink)
    }

    @Test("iCloud allows only an uploaded, unconflicted, synced file")
    func icloud() {
        let f = Fixture()
        let drive = "Library/Mobile Documents/com~apple~CloudDocs/"
        let file = f.file(drive + "a.txt")
        let desktop = f.file("Desktop/b.txt")
        let synced = SafetyEngine(home: f.root, cloudState: { _ in CloudState() })
        #expect(synced.icloudEligibility(of: file, runningApps: .none) == nil)
        #expect(synced.icloudEligibility(of: desktop, runningApps: .none) == nil)
        #expect(synced.icloudEligibility(of: f.root + "/" + drive, runningApps: .none) == .notSynced)
        for trashed in [f.file(drive + ".Trash/c"), f.file("Library/Mobile Documents/.Trash/d")] {
            #expect(synced.icloudEligibility(of: trashed, runningApps: .none) == .cloudTrash)
            #expect(synced.isCloudTrash(trashed))
        }
        for state in [CloudState(isUploaded: nil), CloudState(hasConflicts: nil), CloudState(isUploaded: false)] {
            let engine = SafetyEngine(home: f.root, cloudState: { _ in state })
            #expect(engine.icloudEligibility(of: file, runningApps: .none) == .cloudNotReady)
        }
        let local = SafetyEngine(home: f.root, cloudState: { _ in nil })
        #expect(local.icloudEligibility(of: file, runningApps: .none) == .notSynced)
    }

    @Test("Emptying the Trash never deletes from iCloud Drive's Trash")
    func cloudTrashNeverRemoved() {
        let f = Fixture()
        let path = f.file("Library/Mobile Documents/.Trash/d")
        let item = Item(category: .trash, path: path, displayName: "d", bytes: 1, modified: Date(),
                        risk: .safe, rationale: [])
        let report = f.executor().run(items: [item])
        #expect(report.succeeded.isEmpty)
        #expect(FS.exists(path))
    }

    @Test("Only an allow-listed Group Containers folder can be cleaned")
    func groupContainers() {
        let f = Fixture()
        let base = "Library/Group Containers/TEAM.example/"
        let allowed = f.file(base + "Library/Caches/blob")
        let sibling = f.file(base + "Library/database.sqlite")
        let notes = f.file("Library/Group Containers/group.com.apple.notes/Library/Caches/blob")
        let owners: Set<String> = ["com.example.chat"]
        let rules = [
            GroupContainerRule(group: "TEAM.example", subfolder: "Library/Caches", ownerBundleIDs: owners),
            GroupContainerRule(group: "group.com.apple.notes", subfolder: "Library/Caches", ownerBundleIDs: owners),
        ]
        func check(_ path: String, _ running: RunningApps = .none) -> SafetyEngine.Refusal? {
            f.engine.groupContainerEligibility(of: path, allowList: rules, runningApps: running)
        }
        #expect(check(allowed) == nil)
        #expect(check(sibling) == .notAllowListed)
        #expect(check(notes) == .notAllowListed)
        #expect(check(f.root + "/" + base + "Library/Caches/../database.sqlite") == .notAllowListed)
        #expect(check(allowed, RunningApps(bundleIDs: owners)) == .inUse)
    }
}

@Suite("Safety rules: installers")
struct InstallerRuleTests {

    @Test("Only a downloaded, unencrypted installer arrives ticked")
    func ticked() async {
        let f = Fixture()
        f.markDownloaded(f.file("Downloads/plain.dmg", bytes: 5_000_000, age: 90 * days))
        f.file("Downloads/mine.dmg", bytes: 5_000_000, age: 90 * days)
        let from = f.file("Downloads/from.pkg", bytes: 5_000_000, age: 90 * days)
        _ = setxattr(from, "com.apple.metadata:kMDItemWhereFroms", "x", 1, 0, 0)
        let secret = f.file("Downloads/vault.dmg")
        try? (Data("encrcdsa".utf8) + Data(count: 5_000_000)).write(to: URL(fileURLWithPath: secret))
        f.markDownloaded(secret)
        f.touch(secret, age: 90 * days)

        var result = await InstallerScanner().scan(f.context())
        result = RecommendationEngine().apply(to: [result])[0]
        #expect(result.items.count == 4)
        #expect(Set(result.items.filter(\.autoSelected).map(\.displayName)) == ["plain.dmg", "from.pkg"])
    }
}
