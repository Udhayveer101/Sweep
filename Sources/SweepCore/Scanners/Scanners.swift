import Foundation

// MARK: - Shared item construction

extension ScanContext {
    /// Measures a candidate path, gathers macOS usage evidence for it, and runs both through
    /// the safety engine. Returns nil when the path vanished, the engine refuses it outright, or it is
    /// not the user's to remove, which is counted as hidden.
    func makeItem(path: String,
                  category: SweepCategory,
                  displayName: String? = nil,
                  attribution: Attribution? = nil,
                  owningBundleID: String? = nil,
                  doubt: String? = nil,
                  limits walkLimits: FS.WalkLimits? = nil,
                  unlessHolding: (@Sendable (String) -> Bool)? = nil,
                  into result: inout CategoryResult) -> Item? {
        guard let meta = FS.meta(path) else {
            result.skipped.append(SkipRecord(path: path, reason: .vanished))
            return nil
        }
        if meta.isSymlink {
            result.skipped.append(SkipRecord(path: path, reason: .symlink))
            return nil
        }
        // Before the walk for the verdict, so a refused folder is only ever sized.
        if let refusal = safety.pathRefusal(of: path, runningApps: runningApps) {
            withhold(path, refusal, app: refusal == .inUse ? runningName(in: path) : nil, into: &result)
            return nil
        }
        if !mayOffer(meta) {
            hide(path, .notYours, into: &result)
            return nil
        }
        var watch = safety.contentsWatch(for: category)
        if let unlessHolding { watch.isUserDataName = unlessHolding }
        let agg = FS.aggregate(path, limits: walkLimits ?? limits, watch: watch)
        result.skipped.append(contentsOf: agg.skipped)
        if unlessHolding != nil && agg.userDataInside != nil { return nil }
        guard agg.bytes > 0 else { return nil }

        // Reuse the newest modification date the size walk already computed rather than
        // re-reading it: one traversal, not two.
        let bundleID = owningBundleID ?? (attribution == .exactBundleID
            ? (path as NSString).lastPathComponent : nil)
        let running = bundleID.map { runningApps.bundleIDs.contains($0) } ?? false
        let evidence = metadata.evidence(for: path, treeModified: agg.newestModification, isRunning: running)

        let verdict = safety.classify(
            path: path, category: category, evidence: evidence, bytes: agg.bytes,
            attribution: attribution, now: now, runningApps: runningApps, contents: agg, doubt: doubt)
        guard verdict.risk != .protected else {
            withhold(path, .containsProtected, bytes: agg.bytes, into: &result)
            return nil
        }

        return Item(category: category,
                    path: path,
                    displayName: displayName ?? (path as NSString).lastPathComponent,
                    bytes: agg.bytes,
                    modified: agg.newestModification,
                    fileCount: max(agg.fileCount, 1),
                    risk: verdict.risk,
                    confidence: verdict.confidence,
                    evidence: evidence,
                    rationale: verdict.rationale,
                    autoSelected: false,
                    owningBundleID: bundleID,
                    attribution: attribution,
                    measured: Item.Measurement(agg))
    }

    /// Another user's files, and what System Integrity Protection guards, could not be removed.
    func mayOffer(_ meta: FS.Meta) -> Bool { meta.owner == userID && !meta.isRestricted }

    /// Something never offered whoever is running: Apple's own, or not the user's to remove.
    func hide(_ path: String, _ why: SafetyEngine.Refusal = .appleSoftware, into result: inout CategoryResult) {
        let refusal = safety.pathRefusal(of: path, runningApps: runningApps)
        // Quitting an app would not get it offered, so "in use" is not the reason to give.
        withhold(path, refusal == nil || refusal == .inUse ? why : refusal!, into: &result)
    }

    /// Records why something is not offered. A refused folder is only sized, briefly: nothing in
    /// it is read. Links and paths that are gone are neither protected nor in use.
    func withhold(_ path: String, _ reason: SafetyEngine.Refusal, app: String? = nil, bytes: Int64? = nil,
                  into result: inout CategoryResult) {
        switch reason {
        case .containsSymlink, .notFound, .isHomeRoot, .outsideHome, .changed: return
        default: break
        }
        guard !FS.isSymlink(path) else { return }
        var size = bytes ?? 0
        if bytes == nil {
            var capped = limits
            capped.maxSeconds = 1
            let walk = FS.aggregate(path, limits: capped, watch: safety.contentsWatch)
            // Something that could not be read is still counted, at whatever size was seen.
            guard walk.bytes > 0 || walk.truncated else { return }
            size = walk.bytes
        }
        let left = LeftOut(path: path, bytes: size, reason: reason, app: app)
        result.leftOut.append(left)
        if left.isProtected {
            result.hiddenCount += 1
            result.hiddenBytes += size
        }
    }

    /// The open app's name, or its identifier when no running bundle says.
    func runningName(_ bundleID: String) -> String {
        let bundle = runningApps.bundlePaths.first { InstalledApps.bundleID(atAppPath: $0) == bundleID }
        return bundle.map { (($0 as NSString).lastPathComponent as NSString).deletingPathExtension } ?? bundleID
    }

    private func runningName(in path: String) -> String? {
        path.split(separator: "/").map(String.init).last(where: runningApps.bundleIDs.contains).map(runningName)
    }

    /// Lists a scanner root, recording an unreadable root distinctly from an empty one.
    func rootChildren(_ path: String, into result: inout CategoryResult) -> [String] {
        switch FS.children(of: path) {
        case .success(let entries):
            return entries
        case .failure(let skip):
            // Absent is fine (the folder simply does not exist here); unreadable is not, because
            // it silently turns into "nothing found".
            if skip.reason != .vanished && FS.exists(path) {
                result.unreadableRoots.append(path)
                result.skipped.append(skip)
            }
            return []
        }
    }
}

/// Names under `~/Library/Caches` owned by the developer-junk scanner, so the two scanners
/// never both report the same bytes.
let developerOwnedCacheNames: Set<String> = [
    "CocoaPods", "org.swift.swiftpm", "Homebrew", "com.apple.dt.Xcode", "node-gyp", "Yarn", "pip",
    "go-build", "ms-playwright",
]

/// Plain-named folders that belong to macOS itself. Lowercased.
let appleFolderNames: Set<String> = Set([
    "AccessibilityUIServer", "AddressBook", "Animoji", "App Store", "Apple", "appplaceholdersyncd",
    "AskPermission", "Automator", "CallHistoryDB", "CallHistoryTransactions", "CampoUIInternal",
    "CloudDocs", "CloudKit", "contactsd", "ControlCenter", "DifferentialPrivacy", "DiskImages", "Dock",
    "FaceTime", "FamilyCircle", "familycircled", "FamilySettings", "FileProvider", "GeoServices",
    "homeenergyd", "icdd", "iCloud", "icloudmailagent", "identityservicesd", "IDSN",
    "iLifeMediaBrowser", "Instruments", "IntelligenceFlow", "Knowledge", "locationaccessstored",
    "Music", "networkserviceproxy", "PassKit", "privatecloudcomputed", "Spotlight", "stickersd", "tipsd",
].map { $0.lowercased() })

/// Apple's own, including shared containers like `group.com.apple.notes`.
func isApples(_ name: String) -> Bool {
    let lower = name.lowercased()
    return ".\(lower)".contains(".com.apple.") || appleFolderNames.contains(lower)
}

// MARK: - Caches

public struct CacheScanner: CleanupScanner {
    public let category = SweepCategory.userCaches
    public init() {}

    public func scan(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        for entry in ctx.rootChildren(ctx.path("Library/Caches"), into: &result) {
            if Task.isCancelled { return result }
            let name = (entry as NSString).lastPathComponent
            if developerOwnedCacheNames.contains(name) { continue }
            // Background services never show as running apps, so their caches are not offered.
            if isApples(name) {
                ctx.hide(entry, into: &result)
                continue
            }
            let match = ctx.installed.attribute(folderName: name)
            if let item = ctx.makeItem(path: entry, category: category,
                                       attribution: match.attribution,
                                       owningBundleID: match.bundleID, into: &result) {
                result.items.append(item)
            }
        }
        containerCaches(ctx, into: &result)
        electronCaches(ctx, into: &result)
        officeSharedCache(ctx, into: &result)
        return result
    }
}

// MARK: - Logs

public struct LogScanner: CleanupScanner {
    public let category = SweepCategory.userLogs
    public init() {}

    public func scan(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        for entry in ctx.rootChildren(ctx.path("Library/Logs"), into: &result) {
            if Task.isCancelled { return result }
            let match = ctx.installed.attribute(folderName: (entry as NSString).lastPathComponent)
            if let item = ctx.makeItem(path: entry, category: category,
                                       attribution: match.attribution,
                                       owningBundleID: match.bundleID, into: &result) {
                result.items.append(item)
            }
        }
        return result
    }
}

// MARK: - Trash

public struct TrashScanner: CleanupScanner {
    public let category = SweepCategory.trash
    public init() {}

    public func scan(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        // ~/.Trash is TCC-protected: without Full Disk Access this listing fails, and reporting
        // that as "nothing found" would tell the user their Trash is empty when it is not.
        for entry in ctx.rootChildren(ctx.path(".Trash"), into: &result) {
            if Task.isCancelled { return result }
            if let item = ctx.makeItem(path: entry, category: category, into: &result) {
                result.items.append(item)
            }
        }
        // iCloud Drive keeps Trash of its own. Shown only: emptying it reaches every device.
        for (folder, name) in [(".Trash", "iCloud Trash"), ("com~apple~CloudDocs/.Trash", "iCloud Drive Trash")] {
            ctx.showOnly(ctx.path("Library/Mobile Documents/" + folder), category: category, name: name,
                         how: "Empty it from Recently Deleted in the Files app or on iCloud.com.", into: &result)
        }
        return result
    }
}

// MARK: - Developer junk

public struct DeveloperJunkScanner: CleanupScanner {
    public let category = SweepCategory.developerJunk
    public init() {}

    /// Locations whose contents are, by the tool vendor's own design, reproducible.
    /// `expandChildren` reports each child separately so a user can keep one project's
    /// derived data while clearing another's.
    static let locations: [(relative: String, label: String, expandChildren: Bool)] = [
        ("Library/Developer/Xcode/DerivedData", "Xcode derived data", true),
        ("Library/Developer/CoreSimulator/Caches", "Simulator caches", false),
        ("Library/Caches/CocoaPods", "CocoaPods cache", false),
        ("Library/Caches/org.swift.swiftpm", "Swift Package Manager cache", false),
        ("Library/Caches/Homebrew", "Homebrew download cache", false),
        ("Library/Caches/com.apple.dt.Xcode", "Xcode cache", false),
        ("Library/Caches/pip", "pip cache", false),
        ("Library/Caches/Yarn", "Yarn cache", false),
        ("Library/Caches/node-gyp", "node-gyp headers", false),
        (".npm/_cacache", "npm cache", false),
        (".gradle/caches", "Gradle cache", false),
        (".cargo/registry/cache", "Cargo registry cache", false),
        (".cache/pip", "pip cache", false),
        (".pub-cache/hosted", "Dart/Flutter package cache", false),
        (".yarn/cache", "Yarn cache", false),
    ]

    public func scan(_ ctx: ScanContext) async -> CategoryResult {
        // Side by side with the list below: both are long walks over different folders.
        async let more = reviewOnly(ctx)
        async let projects = projectFolders(ctx)
        var result = CategoryResult(category: category)
        for loc in Self.locations {
            if Task.isCancelled { return result }
            let root = ctx.path(loc.relative)
            guard FS.exists(root) else { continue }
            if loc.expandChildren, case .success(let entries) = FS.children(of: root) {
                for entry in entries {
                    let name = (entry as NSString).lastPathComponent
                    if let item = ctx.makeItem(path: entry, category: category,
                                               displayName: "\(loc.label): \(name)",
                                               attribution: .pathConvention, into: &result) {
                        result.items.append(item)
                    }
                }
            } else if let item = ctx.makeItem(path: root, category: category,
                                              displayName: loc.label,
                                              attribution: .pathConvention,
                                              // So an open Xcode keeps its cache.
                                              owningBundleID: loc.relative.hasSuffix("com.apple.dt.Xcode")
                                                  ? "com.apple.dt.Xcode" : nil, into: &result) {
                result.items.append(item)
            }
        }
        result.add(await more)
        result.add(await projects)
        return result
    }
}

// MARK: - Stale installers

public struct InstallerScanner: CleanupScanner {
    public let category = SweepCategory.staleInstallers
    public init() {}

    /// `xip` and `iso` can be someone's own copy, so they are never ticked.
    static let extensions: Set<String> = ["dmg", "pkg", "mpkg", "xip", "iso"]

    public func scan(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        for folder in ["Downloads", "Desktop"] {
            for entry in ctx.rootChildren(ctx.path(folder), into: &result) {
                if Task.isCancelled { return result }
                let ext = (entry as NSString).pathExtension.lowercased()
                guard Self.extensions.contains(ext) else { continue }
                if let item = ctx.makeItem(path: entry, category: category, into: &result) {
                    result.items.append(ext == "xip" || ext == "iso"
                        ? item.forReview("An archive or disc image like this can be your own copy.") : item)
                }
            }
        }
        firmwareFiles(ctx, into: &result)
        return result
    }
}

// MARK: - Leftovers from removed apps

/// Finds support data whose owning application is no longer installed.
///
/// Matching is deliberately tiered and disclosed rather than a single opaque score:
/// an exact bundle identifier is trusted, a documented folder convention is trusted less,
/// and a bare name resemblance is reported but never pre-selected.
/// (Vault: Architecture Proposal decision #4; Nektony/PureMac as reference points.)
public struct LeftoverScanner: CleanupScanner {
    public let category = SweepCategory.appLeftovers
    public init() {}

    /// `Library/Caches` is deliberately absent: `CacheScanner` already owns it, and claiming it
    /// here would report the same bytes in two categories and queue the same path for deletion
    /// twice.
    static let roots = ["Library/Application Support", "Library/Containers", "Library/Saved Application State"]
        + webRoots
    /// Cookies and website data an app kept. Only identifier-named entries, never ticked.
    static let webRoots = ["Library/HTTPStorages", "Library/WebKit"]

    /// Vendor prefixes that belong to the OS itself or to frameworks with no user-visible app.
    /// Reporting these as "leftovers" would be a false positive with real consequences.
    static let systemPrefixes = ["com.microsoft.autoupdate", "CrashReporter", "MobileSync"]

    public func scan(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        // Needs no app list: the plist names its own program.
        brokenStartupItems(ctx, into: &result)
        // An empty inventory means we could not read the Applications folders. Reporting every
        // support folder as orphaned in that case would be dangerously wrong, so bail out loudly.
        guard !ctx.installed.bundleIDs.isEmpty || !ctx.installed.names.isEmpty else {
            result.failure = ScanFailure("Could not read the Applications folders, so Sweep cannot tell which apps are still installed. Leftover detection was skipped.")
            return result
        }

        for root in Self.roots {
            if Task.isCancelled { return result }
            let base = ctx.path(root)
            for entry in ctx.rootChildren(base, into: &result) {
                if Task.isCancelled { return result }
                let folderName = (entry as NSString).lastPathComponent
                // The folder name is a hint, not the answer: a container records the bundle
                // identifier that actually owns it, which survives renames and UUID-named folders.
                let declared = ContainerMetadata.owningBundleID(ofContainerAt: entry)
                // Hidden files are not an app's folder. A UUID-named container whose owner macOS
                // will not let Sweep read is somebody's, often an installed iPhone app's.
                if folderName.hasPrefix(".") || (declared == nil && UUID(uuidString: folderName) != nil) { continue }
                var identity = declared ?? folderName
                let isWeb = Self.webRoots.contains(root)
                if isWeb {
                    if identity.hasSuffix(".binarycookies") { identity = String(identity.dropLast(14)) }
                    guard InstalledApps.looksLikeBundleID(identity) else { continue }
                }
                guard !isApples(identity), !isApples(folderName),
                      !Self.systemPrefixes.contains(where: { identity.hasPrefix($0) || folderName.hasPrefix($0) })
                else { continue }
                guard let match = orphanMatch(identity: identity, folderName: folderName,
                                              declared: declared != nil, installed: ctx.installed)
                else { continue }
                if let item = ctx.makeItem(path: entry, category: category,
                                           displayName: displayName(folder: folderName, declared: declared),
                                           attribution: match.attribution,
                                           owningBundleID: match.bundleID, doubt: match.doubt,
                                           into: &result) {
                    result.items.append(isWeb
                        ? item.forReview("Sign-ins and website data the app kept.") : item)
                }
            }
        }
        return result
    }

    private func displayName(folder: String, declared: String?) -> String {
        guard let declared, declared != folder else { return folder }
        return "\(folder) (\(declared))"
    }

    /// Nil when the folder is *not* an orphan (its app is installed, or we cannot tell).
    /// `doubt` says why absence is uncertain, which keeps the item unselected.
    func orphanMatch(identity: String, folderName: String, declared: Bool,
                     installed: InstalledApps) -> (attribution: Attribution, bundleID: String?, doubt: String?)? {
        var owner = installed.owner(of: identity)
        // A container keeps its folder name when its declared owner changes.
        if owner != .installed, folderName != identity {
            let byName = installed.owner(of: folderName)
            if byName != .absent { owner = byName }
        }
        guard owner != .installed else { return nil }
        let doubt = installed.doubt
            ?? (owner == .unsure ? "Something from the same maker may still use it." : nil)
            ?? (Self.looksLikeService(identity) || Self.looksLikeService(folderName)
                    ? "This looks like a background service, which has no app to find." : nil)
        if InstalledApps.looksLikeBundleID(identity) {
            // Only a container that names its owner is proof of whose it was.
            return (declared ? .exactBundleID : .pathConvention, identity, doubt)
        }
        return (.nameHeuristic, nil, doubt)
    }

    /// `contactsd`, `com.vendor.updateagent`: a lowercase name ending like a daemon's.
    static func looksLikeService(_ name: String) -> Bool {
        let leaf = String(name.split(separator: ".").last ?? "")
        return leaf == leaf.lowercased() && (leaf.hasSuffix("d") || leaf.hasSuffix("agent"))
    }
}

/// Reads the identifier a sandbox container declares for itself.
///
/// A container directory is not reliably named after its owner: it can be renamed, and the
/// owning app can be renamed independently. `containermanagerd` writes the real bundle
/// identifier into the container, which is why this beats matching on the folder name.
public enum ContainerMetadata {
    static let metadataFile = ".com.apple.containermanagerd.metadata.plist"

    public static func owningBundleID(ofContainerAt path: String) -> String? {
        let plist = path + "/" + metadataFile
        guard let data = FileManager.default.contents(atPath: plist),
              let obj = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = obj as? [String: Any] else { return nil }
        return dict["MCMMetadataIdentifier"] as? String
    }
}

// MARK: - Large & unopened files

public struct LargeFileScanner: CleanupScanner {
    public let category = SweepCategory.largeOldFiles
    public init() {}

    public var minimumBytes: Int64 = 200_000_000
    public var unopenedDays: Int = 180

    public init(minimumBytes: Int64 = 200_000_000, unopenedDays: Int = 180) {
        self.minimumBytes = minimumBytes
        self.unopenedDays = unopenedDays
    }

    /// Deliberately excludes ~/Music and ~/Pictures: their contents are managed by Music and
    /// Photos, walking them makes macOS prompt for media-library access Sweep has no need for,
    /// and library bundles are protected by the safety engine anyway. Asking for a permission
    /// the feature does not require is exactly the least-privilege failure to avoid.
    static let searchRoots = ["Downloads", "Desktop", "Documents", "Movies"]

    public func scan(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        let cutoff = ctx.now.addingTimeInterval(-Double(unopenedDays) * 86_400)
        for root in Self.searchRoots {
            if Task.isCancelled { return result }
            let base = ctx.path(root)
            guard FS.exists(base) else { continue }
            walk(base, depth: 0, cutoff: cutoff, ctx: ctx, into: &result)
        }
        chatMedia(ctx, into: &result)
        sharedStores(ctx, into: &result)
        result.items.sort { $0.bytes > $1.bytes }
        return result
    }

    /// Bundles, libraries and disks are one thing to the user: nothing inside is offered.
    static func isOneObject(_ dir: String) -> Bool {
        let ext = (dir as NSString).pathExtension.lowercased()
        if ext.isEmpty { return false }
        // Not every Mac has the app that declares these as packages.
        if SafetyEngine.isDataName(dir)
            || ["git", "backupbundle", "backupdb"].contains(ext) { return true }
        // A folder macOS cannot be asked about is left closed.
        return (try? URL(fileURLWithPath: dir).resourceValues(forKeys: [.isPackageKey]))?.isPackage ?? true
    }

    private func walk(_ dir: String, depth: Int, cutoff: Date, ctx: ScanContext, into result: inout CategoryResult) {
        guard depth < ctx.limits.maxDepth, !Task.isCancelled else { return }
        if depth == 0, ctx.safety.blocksWalk(dir) {
            if let refusal = ctx.safety.pathRefusal(of: dir) { ctx.withhold(dir, refusal, into: &result) }
            return
        }
        let entries: [String]
        if depth == 0 {
            // A blocked search folder must never read as "Nothing found".
            entries = ctx.rootChildren(dir, into: &result)
        } else {
            switch FS.children(of: dir) {
            case .success(let found): entries = found
            case .failure(let skip):
                result.skipped.append(skip)
                return
            }
        }
        for entry in entries {
            if Task.isCancelled { return }
            guard !FS.isSymlink(entry), let m = FS.meta(entry) else { continue }
            if m.isDirectory {
                if ctx.safety.blocksWalk(entry) {
                    if let refusal = ctx.safety.pathRefusal(of: entry) { ctx.withhold(entry, refusal, into: &result) }
                    continue
                }
                // A media or project library is offered whole, and nothing inside it is looked for.
                if SafetyEngine.isMediaLibrary(entry) {
                    if let item = ctx.makeItem(path: entry, category: category, into: &result),
                       item.bytes >= minimumBytes, item.modified < cutoff,
                       item.evidence?.lastUsed.map({ $0 < cutoff }) ?? true {
                        result.items.append(item)
                    }
                } else if !Self.isOneObject(entry) {
                    walk(entry, depth: depth + 1, cutoff: cutoff, ctx: ctx, into: &result)
                }
                continue
            }
            guard m.bytes >= minimumBytes, m.modified < cutoff else { continue }
            // An open date is only reported when it can be trusted, and can only take a file off the list.
            if let opened = ctx.metadata.evidence(for: entry).lastUsed, opened >= cutoff { continue }
            if let item = ctx.makeItem(path: entry, category: category, into: &result) {
                result.items.append(item)
            }
        }
    }
}

// MARK: - Screenshots and screen recordings

/// A category no researched competitor except one covers, and a real accumulation source.
/// (Vault: Improvement Opportunities #9.)
public struct ScreenCaptureScanner: CleanupScanner {
    public let category = SweepCategory.screenRecordings
    public init() {}

    static let prefixes = ["screenshot", "screen shot", "screen recording", "simulator screen shot",
                           "simulator screenshot", "cleanshot"]
    static let extensions: Set<String> = ["png", "jpg", "jpeg", "mov", "mp4", "heic"]

    /// The `location` set for screenshots, when it is a folder inside home.
    static func captureFolder(_ ctx: ScanContext) -> String? {
        let plist = ctx.path("Library/Preferences/com.apple.screencapture.plist")
        guard let data = FileManager.default.contents(atPath: plist),
              let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              var folder = dict["location"] as? String else { return nil }
        if folder.hasPrefix("~/") { folder = ctx.home + folder.dropFirst() }
        guard folder.hasPrefix("/") else { return nil }
        folder = FS.lexical(folder)
        return FS.isDescendant(folder, of: ctx.home) && !ctx.safety.blocksWalk(folder) ? folder : nil
    }

    public func scan(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        // ~/Pictures omitted for the same least-privilege reason as LargeFileScanner, unless the
        // user saves captures there.
        var roots = ["Desktop", "Downloads", "Documents", "Movies"].map(ctx.path)
        if let chosen = Self.captureFolder(ctx), !roots.contains(chosen) { roots.append(chosen) }
        for root in roots {
            if Task.isCancelled { return result }
            for entry in ctx.rootChildren(root, into: &result) {
                if Task.isCancelled { return result }
                let name = (entry as NSString).lastPathComponent.lowercased()
                // The name still counts: Spotlight may not have indexed the file, and records nothing
                // of the kind for recordings.
                guard Self.extensions.contains((entry as NSString).pathExtension.lowercased()),
                      Self.prefixes.contains(where: { name.hasPrefix($0) })
                        || ctx.metadata.isScreenCapture(entry) else { continue }
                if let item = ctx.makeItem(path: entry, category: category, into: &result) {
                    result.items.append(item)
                }
            }
        }
        result.items.sort { $0.modified > $1.modified }
        return result
    }
}

public let defaultScanners: [any CleanupScanner] = [
    CacheScanner(), LogScanner(), TrashScanner(), DeveloperJunkScanner(),
    InstallerScanner(), LeftoverScanner(), ScreenCaptureScanner(), LargeFileScanner(),
]
