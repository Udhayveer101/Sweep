import Foundation

/// What uninstalling one app would move to the Trash, and what it would leave.
public struct UninstallPlan: Sendable {
    public struct LeftBehind: Sendable, Hashable {
        public let path: String
        public let reason: String
    }

    public let name: String
    public let bundleID: String?
    /// The app itself. Nil when it is refused, or is already in the Trash.
    public let app: Item?
    /// Its files. `autoSelected` says which arrive ticked, `rationale` why each one belongs.
    public let files: [Item]
    public let leftBehind: [LeftBehind]
    /// Why Sweep will not uninstall this.
    public let refusal: String?
    /// Sweep cannot or should not move it, so the screen offers "Show in Finder".
    public let showInFinder: Bool
    /// The identifiers the app and its own helpers go by. Lowercased.
    let ownIDs: Set<String>

    public var items: [Item] { (app.map { [$0] } ?? []) + files }

    /// The app is still there, so its files were left and the screen offers "Show in Finder".
    public func appStayed(_ report: CleanupReport) -> Bool {
        app != nil && report.outcomes.first?.status != .trashed
    }
}

/// Uninstalls one app, to the Trash only. Reads many files, so not for the main actor.
public struct Uninstaller: Sendable {
    public let safety: SafetyEngine
    let catalog: AppCatalog
    var userID = getuid()

    public init(safety: SafetyEngine, catalog: AppCatalog? = nil) {
        self.safety = safety
        self.catalog = catalog ?? AppCatalog(home: safety.home)
    }

    static let vendorUninstallerReason = "Use the maker's own uninstaller for this one. It installs parts that Sweep does not remove."
    static let appManagementReason = "macOS did not let Sweep move this app. Allow Sweep under System Settings › Privacy & Security › App Management, or move it to the Trash in Finder."
    private static let vendorPrefixes = ["com.adobe.", "com.docker.", "com.microsoft."]
    /// Folders several apps of one maker share. Never claimed as one app's own.
    private static let vendorFolders: Set<String> = [
        "adobe", "apple", "bravesoftware", "google", "jetbrains", "microsoft", "mozilla",
    ]

    // MARK: - Plan

    public func plan(app rawPath: String, runningApps: RunningApps) -> UninstallPlan {
        let path = FS.lexical(rawPath)
        let name = Self.appName(path)
        func refused(_ reason: String, finder: Bool = false) -> UninstallPlan {
            UninstallPlan(name: name, bundleID: InstalledApps.bundleID(atAppPath: path), app: nil, files: [],
                          leftBehind: [], refusal: reason, showInFinder: finder, ownIDs: [])
        }
        if let refusal = safety.uninstallEligibility(of: path, runningApps: runningApps) {
            return refused(refusal.rawValue)
        }
        guard let bundle = Self.read(path), let id = bundle.id, Self.isPlain(id),
              let meta = FS.meta(path) else { return refused(SafetyEngine.Refusal.notAnApp.rawValue) }
        let jobs = self.jobs(of: path, id: id)
        if needsVendorUninstaller(path, id: id) || jobs.privileged {
            return refused(Self.vendorUninstallerReason, finder: true)
        }
        let ownIDs = Self.ownIDs(bundle)
        if runningApps.bundleIDs.contains(where: { ownIDs.contains($0.lowercased()) }) {
            return refused(SafetyEngine.Refusal.inUse.rawValue)
        }
        if meta.owner != userID || meta.isLocked || meta.isRestricted {
            return refused("Sweep is not allowed to move this app. Move it to the Trash in Finder.", finder: true)
        }

        let installed = catalog.build()
        let others = inventory(without: path, listed: installed.appPaths, jobs: jobs.others)
        var found = Found()
        // With Spotlight in doubt another copy could be anywhere, so only the app arrives ticked.
        let app = measure(path, display: (path as NSString).lastPathComponent, id: id,
                          why: "The app itself.", ticked: true, exact: true)
        claim(bundle, ownIDs: ownIDs, others: others, doubt: installed.doubt, into: &found)
        found.left += Self.startupItems(jobs.own)
        guard let app else {
            return refused("It contains something Sweep never removes. Move it to the Trash in Finder.", finder: true)
        }
        return UninstallPlan(name: name, bundleID: id, app: app, files: found.files,
                             leftBehind: found.left, refusal: nil, showInFinder: false, ownIDs: ownIDs)
    }

    /// What an app that was just moved to the Trash left behind, for an offer the user may take.
    /// Nil when there is nothing to offer: it is still installed somewhere (an update leaves the old
    /// one in the Trash), it is not an app Sweep uninstalls, or it left nothing.
    public func leftovers(ofTrashedApp rawPath: String, runningApps: RunningApps) -> UninstallPlan? {
        let path = FS.lexical(rawPath)
        guard FS.isDescendant(path, of: safety.home + "/.Trash"), path.lowercased().hasSuffix(".app"),
              !FS.containsSymlink(path, upTo: safety.home),
              let bundle = Self.read(path), let id = bundle.id, Self.isPlain(id),
              !id.lowercased().hasPrefix("com.apple."), id.lowercased() != "com.sweep.app"
        else { return nil }
        let jobs = self.jobs(of: path, id: id)
        let ownIDs = Self.ownIDs(bundle)
        guard !needsVendorUninstaller(path, id: id), !jobs.privileged,
              !runningApps.bundleIDs.contains(where: { ownIDs.contains($0.lowercased()) }) else { return nil }

        let installed = catalog.build()
        let others = inventory(without: path, listed: installed.appPaths, jobs: jobs.others)
        guard others.owner(id) == nil else { return nil }
        var found = Found()
        claim(bundle, ownIDs: ownIDs, others: others, doubt: installed.doubt, into: &found)
        found.left += Self.startupItems(jobs.own)
        guard !found.files.isEmpty || found.unread else { return nil }
        return UninstallPlan(name: Self.appName(path), bundleID: id, app: nil, files: found.files,
                             leftBehind: found.left, refusal: nil, showInFinder: false, ownIDs: ownIDs)
    }

    private static func startupItems(_ plists: [String]) -> [UninstallPlan.LeftBehind] {
        plists.map { .init(path: $0, reason: "A startup item of this app. Sweep does not remove it here.") }
    }

    // MARK: - Execute

    /// Moves the app first, then the selected files, as one cleanup with one Undo. If the app
    /// stays, its files stay.
    public func run(_ plan: UninstallPlan, selected: Set<UUID>, executor: CleanupExecutor,
                    runningApps: RunningApps = .none,
                    onEvent: @Sendable (CleanupEvent) -> Void = { _ in }) -> CleanupReport {
        var executor = executor
        let safety = executor.safety
        let appPath = plan.app?.path
        let id = plan.bundleID
        let ownIDs = plan.ownIDs
        var files = plan.files.filter { selected.contains($0.id) }
        // Installed again since the offer was made: these are its files now.
        if appPath == nil, let id, isInstalled(id) { files = [] }
        executor.gate = { item, running in
            guard item.path == appPath else {
                return safety.uninstallDataRefusal(of: item.path, ownIDs: ownIDs, runningApps: running)
            }
            return safety.uninstallEligibility(of: item.path, runningApps: running)
                ?? (InstalledApps.bundleID(atAppPath: item.path) == id ? nil : .changed)
        }
        executor.firstDecides = appPath != nil
        var report = executor.run(items: (plan.app.map { [$0] } ?? []) + files, runningApps: runningApps) {
            if case .finished = $0 { return }
            onEvent($0)
        }
        if let app = report.outcomes.first, app.path == appPath, app.status == .failed,
           app.reason == CleanupExecutor.explain(CocoaError(.fileWriteNoPermission)) {
            report.outcomes[0] = ItemOutcome(path: app.path, displayName: app.displayName, category: app.category,
                                             bytes: app.bytes, status: .failed, reason: Self.appManagementReason)
        }
        onEvent(.finished(report))
        return report
    }

    private func isInstalled(_ id: String) -> Bool {
        let listed = catalog.build().appPaths.filter {
            InstalledApps.bundleID(atAppPath: $0)?.lowercased() == id.lowercased()
        }
        return (catalog.lookup.locate(id) + listed).contains { !Self.isInTrash($0) }
    }

    // MARK: - What belongs to it

    private struct Found {
        var files: [Item] = []
        var left: [UninstallPlan.LeftBehind] = []
        var unread = false
    }

    private struct Bundle {
        var path: String
        var id: String?
        /// The file name and the names the app shows. Never the executable, which is often generic.
        var names: Set<String>
        var nestedIDs: Set<String> = []
        var nestedNames: Set<String> = []
    }

    /// Everything installed apart from this one app.
    private struct Others {
        var apps: InstalledApps
        /// Lowercased identifier to where it was found.
        var ids: [String: String]
        func owner(_ id: String) -> String? {
            ids[id.lowercased()] ?? apps.lookup?.locate(id).first
        }
    }

    private func claim(_ bundle: Bundle, ownIDs: Set<String>, others: Others, doubt: String?,
                       into found: inout Found) {
        guard let id = bundle.id else { return }
        let name = Self.appName(bundle.path)
        if let elsewhere = others.owner(id) {
            found.left.append(.init(path: elsewhere,
                                    reason: "Something else installed, here, goes by \(name)'s identifier, so its files stay."))
            return
        }
        // An identifier another installed app also carries is shared, and stays.
        let ids = ownIDs.filter { others.owner($0) == nil }
        let names = Set(bundle.names.map { $0.lowercased() }.filter(Self.isPlainName))
        let maker = id.split(separator: ".").count > 2 ? id.split(separator: ".")[1].lowercased() : nil
        let library = safety.home + "/Library/"

        func add(_ path: String, exact: Bool, ticked: Bool, data: Bool) {
            let folder = String(path.dropFirst(safety.home.count + 1))
            var why = exact ? "Named with \(name)'s identifier." : "Named like \(name). Check that it is this app's."
            if data { why += " It may hold your work." }
            guard let meta = FS.meta(path) else { return }
            if meta.isSymlink {
                found.left.append(.init(path: path, reason: "It is a link, so it was left alone."))
            } else if meta.owner != userID || meta.isRestricted {
                found.left.append(.init(path: path, reason: "It is not yours to remove."))
            } else if let refusal = safety.uninstallDataRefusal(of: path, ownIDs: ids, runningApps: .none) {
                found.left.append(.init(path: path, reason: refusal.rawValue))
            } else if let item = measure(path, display: folder, id: id, why: why,
                                         ticked: ticked && exact && doubt == nil, exact: exact) {
                found.files.append(item)
            } else {
                found.left.append(.init(path: path, reason: "It contains something Sweep never removes."))
            }
        }

        /// A folder found by name is only the app's if no other installed app could be using it.
        func byName(_ path: String, _ folder: String, ticked: Bool, data: Bool) {
            if others.apps.owner(of: folder) == .absent {
                add(path, exact: false, ticked: ticked, data: data)
            } else {
                found.left.append(.init(path: path, reason: "Another installed app may use it."))
            }
        }

        /// "Could not look" must never read as "nothing there".
        func entries(_ folder: String, reported: Bool = true) -> [(path: String, name: String)] {
            switch FS.children(of: folder) {
            case .success(let list):
                return list.sorted().map { ($0, ($0 as NSString).lastPathComponent.lowercased()) }
            case .failure(let skip):
                if reported, skip.reason != .vanished {
                    found.left.append(.init(path: folder, reason: "Sweep could not look in here."))
                    found.unread = true
                }
                return []
            }
        }

        // Where, what comes after the identifier in the file name, whether it arrives ticked,
        // whether it may hold work, and whether a folder named like the app counts.
        let places: [(folder: String, suffixes: [String], ticked: Bool, data: Bool, names: Bool)] = [
            ("Caches", [""], true, false, true),
            ("Logs", [""], true, false, true),
            ("Saved Application State", [".savedstate"], false, false, false),
            ("Application Support", [""], false, true, true),
            ("Application Scripts", [""], false, false, false),
            ("HTTPStorages", ["", ".binarycookies"], false, true, false),
            ("WebKit", [""], false, true, false),
            ("Preferences", [".plist"], false, false, false),
        ]
        for place in places {
            for entry in entries(library + place.folder) {
                if place.suffixes.contains(where: { suffix in ids.contains { entry.name == $0 + suffix } }) {
                    add(entry.path, exact: true, ticked: place.ticked, data: place.data)
                } else if place.names, names.contains(entry.name), !Self.vendorFolders.contains(entry.name) {
                    byName(entry.path, entry.name, ticked: place.ticked, data: place.data)
                } else if place.folder == "Application Support", FS.meta(entry.path)?.isDirectory == true {
                    // One level down: `Google/Chrome` for Google Chrome. The maker's folder itself stays.
                    for child in entries(entry.path, reported: entry.name == maker) {
                        let joined = entry.name + " " + child.name
                        if ids.contains(child.name) {
                            add(child.path, exact: true, ticked: false, data: true)
                        } else if names.contains(joined) || (entry.name == maker && names.contains(child.name)) {
                            byName(child.path, names.contains(joined) ? joined : child.name, ticked: false, data: true)
                        }
                    }
                }
            }
        }

        // A container records who owns it, which beats what its folder is called.
        for entry in entries(library + "Containers") {
            let owner = ContainerMetadata.owningBundleID(ofContainerAt: entry.path)?.lowercased() ?? entry.name
            if ids.contains(owner) { add(entry.path, exact: true, ticked: false, data: true) }
        }

        // Apps can share these and nothing shows that no other one does, so they are only named.
        let team = catalog.lookup.team(bundle.path)?.lowercased()
        for entry in entries(library + "Group Containers")
        where ownIDs.contains(where: { entry.name == "group." + $0 || entry.name.hasSuffix("." + $0) })
            || team.map({ entry.name.hasPrefix($0 + ".") }) == true {
            found.left.append(.init(path: entry.path,
                                    reason: "A shared container. Other apps may use it, so Sweep leaves it."))
        }
    }

    /// Nil when it is gone or holds something Sweep never removes.
    private func measure(_ path: String, display: String, id: String, why: String,
                         ticked: Bool, exact: Bool) -> Item? {
        // No caps on depth or files: the cleanup compares against this, and refuses a part view.
        let walk = FS.aggregate(path, limits: FS.WalkLimits(maxDepth: .max, maxEntries: .max, maxSeconds: 30),
                                watch: safety.contentsWatch)
        guard walk.identity != nil, walk.protectedInside == nil else { return nil }
        let ticked = ticked && walk.userDataInside == nil
        return Item(category: .appLeftovers, path: path, displayName: display, bytes: walk.bytes,
                    modified: walk.newestModification, fileCount: max(walk.fileCount, 1),
                    risk: ticked ? .safe : .review, confidence: exact ? .high : .medium,
                    rationale: [Rationale(rule: "Belongs to this app", detail: why)],
                    autoSelected: ticked, owningBundleID: id,
                    attribution: exact ? .exactBundleID : .nameHeuristic,
                    measured: Item.Measurement(walk))
    }

    // MARK: - What else is installed

    private static func isInTrash(_ path: String) -> Bool {
        path.split(separator: "/").contains(".Trash")
    }

    private func inventory(without app: String, listed: [String], jobs: [Job]) -> Others {
        let chosen = FS.normalize(app)
        let gone: @Sendable (String) -> Bool = {
            let path = FS.normalize($0)
            return path == chosen || FS.isDescendant(path, of: chosen) || Self.isInTrash(path)
        }
        let base = catalog.lookup
        let lookup = AppLookup(spotlightApps: { base.spotlightApps()?.filter { !gone($0.path) } },
                               locate: { base.locate($0).filter { !gone($0) } },
                               team: base.team)
        var ids: [String: String] = [:]
        var names = Set<String>()
        var helperNames = Set<String>()
        var apps: [String] = []
        for path in listed where !gone(path) {
            guard let bundle = Self.read(path) else { continue }
            apps.append(path)
            for id in bundle.nestedIDs.union(bundle.id.map { [$0] } ?? []) { ids[id.lowercased()] = path }
            names.formUnion(bundle.names.map { $0.lowercased() })
            helperNames.formUnion(bundle.nestedNames.map { $0.lowercased() })
        }
        for found in lookup.spotlightApps() ?? [] {
            ids[found.id.lowercased()] = found.path
            names.insert(Self.appName(found.path).lowercased())
        }
        for job in jobs {
            ids[job.label.lowercased()] = job.plist
            if let program = job.program { helperNames.insert((program as NSString).lastPathComponent.lowercased()) }
        }
        return Others(apps: InstalledApps(bundleIDs: Set(ids.keys), names: names, helperNames: helperNames,
                                          appPaths: apps, lookup: lookup),
                      ids: ids)
    }

    private struct Job {
        var plist: String
        var label: String
        var program: String?
    }

    /// Background jobs: everyone else's, and the app's own startup items. A system daemon of its own
    /// is a privileged helper.
    private func jobs(of app: String, id: String) -> (others: [Job], own: [String], privileged: Bool) {
        var others: [Job] = []
        var own: [String] = []
        var privileged = false
        let id = id.lowercased()
        for folder in catalog.launchdFolders {
            guard case .success(let entries) = FS.children(of: folder) else { continue }
            for entry in entries where entry.hasSuffix(".plist") {
                guard let job = Self.plist(entry), let label = job["Label"] as? String else { continue }
                let program = job["Program"] as? String ?? (job["ProgramArguments"] as? [String])?.first
                let inside = program.map { FS.isDescendant(FS.lexical($0), of: app) } == true
                // What it starts is gone, so it keeps nothing installed. A disk that is away is not.
                let dead = program.map { $0.hasPrefix("/") && !$0.hasPrefix("/Volumes/") && !FS.exists($0) } == true
                let named = label.lowercased() == id || label.lowercased().hasPrefix(id + ".")
                if folder.hasSuffix("/LaunchDaemons"), inside || named {
                    privileged = true
                } else if inside || (dead && named) {
                    own.append(entry)
                } else if !dead {
                    others.append(Job(plist: entry, label: label, program: program))
                }
            }
        }
        return (others, own, privileged)
    }

    private func needsVendorUninstaller(_ app: String, id: String) -> Bool {
        if Self.vendorPrefixes.contains(where: { id.lowercased().hasPrefix($0) }) { return true }
        func list(_ folder: String) -> [String] {
            if case .success(let entries) = FS.children(of: folder) { return entries }
            return []
        }
        let contents = app + "/Contents"
        // System and network extensions, privileged helpers and daemons.
        if ["SystemExtensions", "LaunchServices", "LaunchDaemons"]
            .contains(where: { !list(contents + "/Library/" + $0).isEmpty }) { return true }
        if (list(contents + "/Library/Extensions") + list(contents + "/Extensions"))
            .contains(where: { $0.lowercased().hasSuffix(".kext") }) { return true }
        if Self.plist(contents + "/Info.plist")?["SMPrivilegedExecutables"] != nil { return true }
        for plugin in list(contents + "/PlugIns") {
            let extensionInfo = Self.plist(plugin + "/Contents/Info.plist")?["NSExtension"] as? [String: Any]
            let point = extensionInfo?["NSExtensionPointIdentifier"] as? String
            if point?.hasPrefix("com.apple.networkextension") == true { return true }
        }
        // Its own uninstaller, inside it or beside it in the maker's folder.
        var places = list(contents + "/Resources") + list(contents + "/MacOS")
        let parent = (app as NSString).deletingLastPathComponent
        if !parent.hasSuffix("/Applications"), !parent.hasSuffix("/Utilities") { places += list(parent) }
        return places.contains { entry in
            let file = (entry as NSString).lastPathComponent.lowercased()
            return file.contains("uninstall") && entry != app
                && ["", "app", "sh", "command", "pkg", "tool"].contains((file as NSString).pathExtension)
        }
    }

    // MARK: - Reading bundles

    private static let nestedFolders = [
        "PlugIns", "Extensions", "XPCServices", "Helpers", "MacOS", "Frameworks",
        "Library/LoginItems", "Library/SystemExtensions",
    ]

    private static func read(_ app: String) -> Bundle? {
        var bundle = Bundle(path: app, id: nil, names: [appName(app)])
        var roots = [app]
        // iPhone and iPad apps sit inside a wrapper.
        if case .success(let wrapped) = FS.children(of: app + "/Wrapper") {
            roots += wrapped.filter { $0.hasSuffix(".app") }
        }
        for root in roots {
            guard let info = plist(root + "/Contents/Info.plist") ?? plist(root + "/Info.plist") else { continue }
            bundle.id = bundle.id ?? info["CFBundleIdentifier"] as? String
            for key in ["CFBundleName", "CFBundleDisplayName"] {
                if let name = info[key] as? String { bundle.names.insert(name) }
            }
            readNested(in: root, depth: 0, into: &bundle)
        }
        return bundle.id == nil ? nil : bundle
    }

    private static func readNested(in root: String, depth: Int, into bundle: inout Bundle) {
        guard depth < 3 else { return }
        let base = FS.exists(root + "/Contents") ? root + "/Contents" : root
        for folder in nestedFolders {
            guard case .success(let entries) = FS.children(of: base + "/" + folder) else { continue }
            for entry in entries
            where ["app", "appex", "xpc", "systemextension"].contains((entry as NSString).pathExtension.lowercased()) {
                guard let info = plist(entry + "/Contents/Info.plist") ?? plist(entry + "/Info.plist") else { continue }
                if let id = info["CFBundleIdentifier"] as? String { bundle.nestedIDs.insert(id) }
                bundle.nestedNames.insert(appName(entry))
                readNested(in: entry, depth: depth + 1, into: &bundle)
            }
        }
    }

    /// The app's identifier, and those of the helpers inside it that extend it. A bundled
    /// framework's own identifier belongs to every app that carries the framework.
    private static func ownIDs(_ bundle: Bundle) -> Set<String> {
        guard let id = bundle.id?.lowercased() else { return [] }
        return Set([id] + bundle.nestedIDs.map { $0.lowercased() }.filter { $0.hasPrefix(id + ".") && isPlain($0) })
    }

    /// An identifier is matched against file names, so only ordinary ones count.
    private static func isPlain(_ id: String) -> Bool {
        let parts = id.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count >= 2 && parts.allSatisfy { part in
            !part.isEmpty && part.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }
        }
    }

    private static func isPlainName(_ name: String) -> Bool {
        name.count >= 2 && !name.contains("/") && !name.hasPrefix(".")
    }

    private static func appName(_ path: String) -> String {
        ((path as NSString).lastPathComponent as NSString).deletingPathExtension
    }

    private static func plist(_ path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path),
              let object = try? PropertyListSerialization.propertyList(from: data, format: nil) else { return nil }
        return object as? [String: Any]
    }
}
