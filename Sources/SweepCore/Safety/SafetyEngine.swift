import Foundation

/// Snapshot of what is currently running, supplied by the app layer (AppKit) so that
/// `SweepCore` stays Foundation-only and fully testable without a GUI session.
public struct RunningApps: Sendable, Hashable {
    public var bundleIDs: Set<String>
    /// Resolved bundle paths, e.g. `/Applications/Xcode.app`.
    public var bundlePaths: Set<String>
    public init(bundleIDs: Set<String> = [], bundlePaths: Set<String> = []) {
        self.bundleIDs = bundleIDs
        self.bundlePaths = bundlePaths
    }
    public static let none = RunningApps()
}

/// Tunable thresholds. Every value here is an age-in-days used as the auto-selection proxy.
///
/// Age-as-safety-proxy is the one heuristic the research found holding consistently across
/// every mature product in this space; it is used only to decide *pre-selection*, never to
/// decide whether something may be deleted at all. (Vault: Safety Architecture.)
public struct SafetyPolicy: Sendable, Hashable, Codable {
    public var cacheAgeDays: Int = 30
    public var logAgeDays: Int = 14
    public var developerJunkAgeDays: Int = 7
    public var installerAgeDays: Int = 30
    public var leftoverAgeDays: Int = 30
    public var trashAgeDays: Int = 30
    /// Items below this size are still reported but never pre-selected: the risk/reward is poor.
    public var minimumAutoSelectBytes: Int64 = 1_000_000
    /// User-extensible protection tier. Anything at or under these paths is refused outright.
    /// (Vault: Architecture Proposal decision #3: two-tier ignore list.)
    public var userProtectedPaths: Set<String> = []

    public init() {}

    /// Lenient for the same reason as `Settings`: a file written by an older version lacks newer
    /// keys, and a throw here would take the user's protected list down with it.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = SafetyPolicy()
        cacheAgeDays = try c.decodeIfPresent(Int.self, forKey: .cacheAgeDays) ?? d.cacheAgeDays
        logAgeDays = try c.decodeIfPresent(Int.self, forKey: .logAgeDays) ?? d.logAgeDays
        developerJunkAgeDays = try c.decodeIfPresent(Int.self, forKey: .developerJunkAgeDays) ?? d.developerJunkAgeDays
        installerAgeDays = try c.decodeIfPresent(Int.self, forKey: .installerAgeDays) ?? d.installerAgeDays
        leftoverAgeDays = try c.decodeIfPresent(Int.self, forKey: .leftoverAgeDays) ?? d.leftoverAgeDays
        trashAgeDays = try c.decodeIfPresent(Int.self, forKey: .trashAgeDays) ?? d.trashAgeDays
        minimumAutoSelectBytes = try c.decodeIfPresent(Int64.self, forKey: .minimumAutoSelectBytes) ?? d.minimumAutoSelectBytes
        userProtectedPaths = try c.decodeIfPresent(Set<String>.self, forKey: .userProtectedPaths) ?? d.userProtectedPaths
    }
}

/// How a synced item stands with iCloud. Nil from the provider means the item does not sync.
/// A nil field means macOS did not say.
public struct CloudState: Sendable, Equatable {
    public var isUploaded: Bool?
    public var hasConflicts: Bool?
    public init(isUploaded: Bool? = true, hasConflicts: Bool? = false) {
        self.isUploaded = isUploaded
        self.hasConflicts = hasConflicts
    }

    /// Asked per item, never guessed from the path: Desktop and Documents sync too.
    public static func system(of path: String) -> CloudState? {
        let keys: Set<URLResourceKey> = [.isUbiquitousItemKey, .ubiquitousItemIsUploadedKey,
                                         .ubiquitousItemHasUnresolvedConflictsKey]
        let v: URLResourceValues
        do {
            v = try URL(fileURLWithPath: path).resourceValues(forKeys: keys)
        } catch {
            // Something there that cannot be asked about is treated as possibly synced.
            return FS.exists(path) ? CloudState(isUploaded: nil, hasConflicts: nil) : nil
        }
        guard v.isUbiquitousItem == true else { return nil }
        return CloudState(isUploaded: v.ubiquitousItemIsUploaded, hasConflicts: v.ubiquitousItemHasUnresolvedConflicts)
    }
}

/// One cache or media folder inside `Library/Group Containers` that may be cleaned.
public struct GroupContainerRule: Sendable, Hashable {
    /// The folder directly under `Library/Group Containers`.
    public let group: String
    /// The exact folder inside it.
    public let subfolder: String
    /// The apps that use the container. None of them may be running.
    public let ownerBundleIDs: Set<String>
    public init(group: String, subfolder: String, ownerBundleIDs: Set<String>) {
        self.group = group
        self.subfolder = subfolder
        self.ownerBundleIDs = ownerBundleIDs
    }

    /// The only Group Containers folder Sweep cleans. Fixed here, never read from anywhere.
    public static let officeCaches = [GroupContainerRule(
        group: "UBF8T346G9.Office", subfolder: "Library/Caches",
        ownerBundleIDs: ["com.microsoft.Word", "com.microsoft.Excel", "com.microsoft.Powerpoint",
                         "com.microsoft.Outlook", "com.microsoft.onenote.mac",
                         "com.microsoft.OneDrive", "com.microsoft.OneDrive-mac"])]

    /// Apple's containers stay closed, and a rule must name a real subfolder and its owners.
    var isUsable: Bool {
        !group.isEmpty && !group.contains("/") && !group.lowercased().contains("com.apple")
            && !ownerBundleIDs.isEmpty && !subfolder.isEmpty
            && !subfolder.split(separator: "/", omittingEmptySubsequences: false)
                .contains(where: { ["", ".", ".."].contains($0) })
    }
}

/// Decides what may be deleted, and separately, what may be pre-selected for the user.
///
/// Two hard guarantees this type is responsible for:
///  1. Nothing outside the user's home directory is ever eligible. Sweep performs no
///     privileged operations at all, so system locations are out of scope by construction.
///  2. A path is only eligible if it is symlink-free, on the home volume, and clear of every
///     protection rule. Re-checked immediately before deletion, not just at scan time.
public struct SafetyEngine: Sendable {
    public let home: String
    public let policy: SafetyPolicy
    private let homeVolumeID: String?
    private let cloudState: @Sendable (String) -> CloudState?
    /// Lowercased, home-relative. Nil when `~/.dropbox/info.json` cannot be understood.
    private let dropboxFolders: [String]?
    private let applicationsRoot: String

    public init(home: String = NSHomeDirectory(), policy: SafetyPolicy = SafetyPolicy(),
                cloudState: @escaping @Sendable (String) -> CloudState? = CloudState.system,
                applicationsRoot: String = "/Applications") {
        self.applicationsRoot = FS.normalize(applicationsRoot)
        self.home = FS.normalize(home)
        self.policy = policy
        self.cloudState = cloudState
        self.homeVolumeID = FS.volumeIdentifier(of: self.home)
        self.dropboxFolders = Self.readDropboxFolders(home: self.home)
    }

    // MARK: - Immutable protection tier

    /// Paths, relative to home, that Sweep refuses to touch under any circumstance.
    /// Redundant with macOS protections in places; kept as defence in depth.
    static let protectedRelativePaths: [String] = [
        "Library/Keychains",
        "Library/Mobile Documents",          // iCloud Drive
        "Library/Application Support/MobileSync", // iOS device backups
        "Library/Messages",
        "Library/Mail",
        "Library/Safari",
        "Library/Cookies",
        "Library/Calendars",
        "Library/Accounts",
        "Library/IdentityServices",
        "Library/Preferences",               // out of scope for every Sweep category
        "Library/Group Containers",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker/config.json",
        "Applications",                      // Cleaning leaves apps alone; see uninstallEligibility
        // Synced by someone else's service: deleting here deletes there. See also `isCloudFolder`.
        "Library/CloudStorage",
        ".dropbox",
        // Sweep's own settings, history, quarantine, definitions and downloads.
        "Library/Application Support/Sweep",
        "Library/Caches/Sweep",
        "Library/Caches/com.sweep.app",
        "Library/HTTPStorages/com.sweep.app",
        "Library/Saved Application State/com.sweep.app.savedState",
        // Mail, and data that lives with a browser but outside its profile list.
        "Library/Thunderbird",
        "Library/Containers/com.apple.Safari",
        // Passwords, tokens and wallets.
        ".password-store",
        ".netrc",
        ".git-credentials",
        ".npmrc",
        ".config/1Password",
        ".electrum",
        ".bitcoin",
        "Library/Application Support/Bitcoin",
        "Library/Application Support/Electrum",
        "Library/Application Support/Exodus",
        "Library/Application Support/Ledger Live",
    ]

    /// Names that protect a folder, and everything in it, wherever they appear. Lowercased, as
    /// are all name matches here, because the disk usually ignores case.
    static let protectedComponents: Set<String> = [".ssh", ".gnupg", ".password-store", "keychains", ".trashes"]

    static let photoLibraryExtensions: Set<String> = [
        "photoslibrary", "photolibrary", "migratedphotolibrary", "aplibrary",
    ]

    /// A whole one of these may be offered, for review only. Nothing inside it ever is.
    static let mediaLibraryExtensions: Set<String> = [
        "imovielibrary", "theater", "fcpbundle", "logicx", "band", "lrcat", "lrlibrary", "lrdata",
        "musiclibrary", "tvlibrary",
    ]

    /// Folders whose names carry a version or a team suffix.
    static let protectedPrefixes: [(folder: String, prefix: String)] = [
        ("library/application support/", "1password"),
        ("library/containers/", "com.1password"),
        ("library/containers/", "com.agilebits"),
    ]

    /// Browser and editor profiles. The only way in is `isProfileCache`.
    static let profilePaths: [String] = [
        "Google", "Chromium", "BraveSoftware", "Microsoft Edge", "Microsoft Edge Beta",
        "Microsoft Edge Dev", "Microsoft Edge Canary", "Vivaldi", "Arc", "com.operasoftware.Opera",
        "com.operasoftware.OperaGX", "Firefox", "zen", "Waterfox", "LibreWolf", "Orion", "Code",
        "Code - Insiders", "VSCodium", "Cursor", "Windsurf", "Zed", "Sublime Text", "Sublime Text 3",
        "JetBrains",
    ].map { "Library/Application Support/" + $0 } + [
        "Library/Containers/com.duckduckgo.macos.browser", ".vscode", ".cursor",
    ]

    static func isProtectedName(_ name: String) -> Bool {
        let lower = name.lowercased()
        return protectedComponents.contains(lower)
            || photoLibraryExtensions.contains((lower as NSString).pathExtension)
    }

    static func isMediaLibrary(_ name: String) -> Bool {
        mediaLibraryExtensions.contains((name as NSString).pathExtension.lowercased())
    }

    /// A folder directly in home that another company's sync client mirrors. Lowercased.
    static func isCloudFolder(_ name: String) -> Bool {
        name == "dropbox" || name.hasPrefix("dropbox ") || name.hasPrefix("onedrive")
            || name.hasPrefix("google drive") || name == "box" || name == "box sync"
    }

    /// Where Dropbox says it lives, for people who moved it. Nil means the file is there but cannot
    /// be understood, so any folder could be Dropbox.
    static func readDropboxFolders(home: String) -> [String]? {
        let info = home + "/.dropbox/info.json"
        // Only "there is no such file" means no Dropbox. Not being allowed to look does not.
        var st = stat()
        if lstat(info, &st) != 0 { return errno == ENOENT || errno == ENOTDIR ? [] : nil }
        guard let data = FileManager.default.contents(atPath: info),
              let accounts = try? JSONSerialization.jsonObject(with: data) as? [String: [String: Any]],
              !accounts.isEmpty else { return nil }
        var folders: [String] = []
        for account in accounts.values {
            guard let raw = account["path"] as? String, raw.hasPrefix("/") else { return nil }
            let path = FS.normalize(raw)
            if path == home { return nil }
            if FS.isDescendant(path, of: home) { folders.append(String(path.dropFirst(home.count + 1)).lowercased()) }
        }
        return folders
    }

    /// True for the only things inside a browser or editor profile that may be removed: its
    /// caches, at most two levels down (`Chrome/Default/Cache`). Never pre-selected.
    public func isProfileCache(_ path: String) -> Bool {
        let path = FS.normalize(path)
        guard FS.isDescendant(path, of: home) else { return false }
        let relative = String(path.dropFirst(home.count + 1))
        let lower = relative.lowercased()
        guard let profile = Self.profilePaths.first(where: { lower.hasPrefix($0.lowercased() + "/") }) else { return false }
        let rest = relative.dropFirst(profile.count + 1).split(separator: "/").map(String.init)
        return (0..<min(rest.count, 3)).contains { i in
            guard !rest[..<i].contains("User") else { return false } // an editor's own data
            if ["Cache", "Code Cache", "GPUCache"].contains(rest[i]) { return true }
            return rest[i] == "Service Worker" && i + 1 < rest.count
                && ["CacheStorage", "ScriptCache"].contains(rest[i + 1])
        }
    }

    // MARK: - Eligibility (the hard gate)

    public enum Refusal: String, Sendable, Error {
        case outsideHome = "Outside your home folder. Cleaning stays inside it."
        case protectedLocation = "In a protected location."
        case userProtected = "You added this path to Sweep's protected list."
        case containsSymlink = "Path contains a symbolic link."
        case differentVolume = "On a different volume than your home folder."
        case isHomeRoot = "This is your home folder itself."
        case inUse = "In use by a running application."
        case notFound = "No longer exists."
        case changed = "Changed since it was scanned."
        case cloudNotReady = "iCloud has not finished uploading this, or it is in conflict."
        case containsProtected = "Contains something protected, so the folder is left alone."
        case notFullyChecked = "Sweep could not look at everything inside."
        case dropboxUnreadable = "Sweep cannot read the Dropbox settings, so it cannot tell which folder is Dropbox."
        case notAnApp = "Not an app Sweep can uninstall."
        case appleSoftware = "Part of macOS or made by Apple."
        case notSynced = "Not a single file that syncs through iCloud."
        case cloudTrash = "In iCloud Drive's Trash. Empty it from Recently Deleted in Finder."
        case notAllowListed = "Not one of the cache folders Sweep knows how to clean."
        case notYours = "Belongs to another user, or macOS guards it, so it could not be removed."
    }

    // MARK: - Narrow exceptions
    //
    // Each answers for one feature only. `eligibility` refuses all of these paths and stays so.

    /// May this app bundle be moved to the Trash by the uninstaller? Accepts `X.app` in
    /// /Applications or ~/Applications, or one folder down (`Utilities/X.app`, `Vendor/X.app`).
    /// Trash only, never pre-ticked.
    public func uninstallEligibility(of rawPath: String, runningApps: RunningApps) -> Refusal? {
        let path = FS.lexical(rawPath)
        let userApps = home + "/Applications"
        guard let root = [applicationsRoot, userApps].first(where: { FS.isDescendant(path, of: $0) }) else {
            return .notAnApp
        }
        let parts = path.dropFirst(root.count + 1).split(separator: "/").map { $0.lowercased() }
        guard (1...2).contains(parts.count), parts.last?.hasSuffix(".app") == true,
              !parts.dropLast().contains(where: { $0.hasSuffix(".app") }) else { return .notAnApp }
        if FS.isSymlink(root) || FS.containsSymlink(path, upTo: root) { return .containsSymlink }
        if root == userApps {
            if let refusal = pathRefusal(of: path, lifting: "Applications") { return refusal }
        } else if let refusal = userListRefusal(path) {
            return refusal
        }
        guard let meta = FS.meta(path) else { return .notFound }
        if let homeVolumeID, FS.volumeIdentifier(of: path) != homeVolumeID { return .differentVolume }
        // No readable identifier means Sweep cannot tell whose it is or whether it is running.
        guard meta.isDirectory, let id = InstalledApps.bundleID(atAppPath: path) else { return .notAnApp }
        if id.lowercased().hasPrefix("com.apple.") { return .appleSoftware }
        if id == "com.sweep.app" { return .protectedLocation }
        let running = runningApps.bundleIDs.contains(id) || runningApps.bundlePaths.contains {
            let other = FS.normalize($0)
            return other == path || FS.isDescendant(other, of: path)
        }
        return running ? .inUse : nil
    }

    /// May the uninstaller move this file of an app it has claimed? Opens two things `eligibility`
    /// keeps shut: a preference file named exactly after one of the app's identifiers, and a folder
    /// among the browser and editor profiles. Only the uninstaller's own claims may be passed.
    func uninstallDataRefusal(of rawPath: String, ownIDs: Set<String>, runningApps: RunningApps) -> Refusal? {
        let path = FS.lexical(rawPath)
        let preference = ownIDs.contains { path.lowercased() == "\(home)/Library/Preferences/\($0).plist".lowercased() }
        return pathRefusal(of: path, runningApps: runningApps, lifting: preference ? "Library/Preferences" : nil,
                           liftingProfiles: FS.isDescendant(path, of: home + "/Library/Application Support"))
    }

    /// True for iCloud Drive's own Trash, which is shown read-only. Deleting from it would remove
    /// items on every device with no Put Back.
    public func isCloudTrash(_ path: String) -> Bool {
        let path = FS.normalize(path).lowercased()
        let mobile = (home + "/Library/Mobile Documents").lowercased()
        guard FS.isDescendant(path, of: mobile) else { return false }
        return path.dropFirst(mobile.count + 1).split(separator: "/").contains(".trash")
    }

    /// May this synced file be taken out of iCloud? Allows two actions only: "Remove download"
    /// (eviction, the default), and delete everywhere, which goes to the Trash, is never
    /// pre-ticked and never `removeItem`. Covers iCloud Drive and synced Desktop and Documents.
    /// Single files only, and only once macOS says they are uploaded without conflicts.
    public func icloudEligibility(of rawPath: String, runningApps: RunningApps) -> Refusal? {
        if isCloudTrash(rawPath) { return .cloudTrash }
        if let refusal = pathRefusal(of: rawPath, runningApps: runningApps,
                                     lifting: "Library/Mobile Documents") { return refusal }
        let path = FS.normalize(rawPath)
        guard let meta = FS.meta(path) else { return .notFound }
        guard !meta.isDirectory, let state = cloudState(path) else { return .notSynced }
        return state.isUploaded == true && state.hasConflicts == false ? nil : .cloudNotReady
    }

    /// May this Group Containers path be cleaned? Only at or inside a folder on `allowList`, while
    /// none of its owners is running.
    public func groupContainerEligibility(of rawPath: String, allowList: [GroupContainerRule],
                                          runningApps: RunningApps) -> Refusal? {
        let path = FS.lexical(rawPath)
        let containers = home + "/Library/Group Containers/"
        // Apps can share a container, so every matching rule's owners count.
        let rules = allowList.filter {
            let allowed = containers + $0.group + "/" + $0.subfolder
            return $0.isUsable && (path == allowed || FS.isDescendant(path, of: allowed))
        }
        if rules.isEmpty { return .notAllowListed }
        if rules.contains(where: { !$0.ownerBundleIDs.isDisjoint(with: runningApps.bundleIDs) }) { return .inUse }
        return pathRefusal(of: path, runningApps: runningApps, lifting: "Library/Group Containers")
            ?? contentsRefusal(of: path) ?? linkRefusal(of: path)
    }

    /// Another app's container is left alone if anything in it is a link.
    private func linkRefusal(of path: String) -> Refusal? {
        // A single file has nothing inside, and `pathRefusal` has already refused a link.
        guard FS.meta(path)?.isDirectory == true else { return nil }
        var unread = false
        guard let inside = FileManager.default.enumerator(
            at: URL(fileURLWithPath: path), includingPropertiesForKeys: [.isSymbolicLinkKey], options: [],
            errorHandler: { _, _ in unread = true; return false })
        else { return .notFullyChecked }
        for case let url as URL in inside where FS.isSymlink(url.path) { return .containsSymlink }
        return unread ? .notFullyChecked : nil
    }

    /// True when the item, or a folder it sits in, syncs through iCloud. Removing it removes it
    /// on every device, so it is never pre-selected.
    public func isSynced(_ path: String) -> Bool {
        var current = FS.normalize(path)
        while FS.isDescendant(current, of: home) {
            if cloudState(current) != nil { return true }
            current = (current as NSString).deletingLastPathComponent
        }
        return false
    }

    /// The single authority on "may this path be deleted at all". Called at scan time *and*
    /// again immediately before every deletion. For a folder it looks at everything inside.
    public func eligibility(of rawPath: String, runningApps: RunningApps = .none) -> Refusal? {
        pathRefusal(of: rawPath, runningApps: runningApps) ?? contentsRefusal(of: rawPath)
    }

    /// True when a walk looking for files must not open this folder. One that merely holds
    /// something protected is still walked, to reach the rest of it.
    public func blocksWalk(_ path: String) -> Bool {
        switch pathRefusal(of: path, checkingCloud: false) {
        case nil, .containsProtected: false
        default: true
        }
    }

    /// What a size walk should look out for: protected names, which it must not open, and media
    /// libraries, reported as `userDataInside`.
    public var contentsWatch: FS.Watch {
        FS.Watch(isProtectedName: { Self.isProtectedName($0) }, isUserDataName: { Self.isMediaLibrary($0) })
    }

    /// For a removed app's data, databases, disks and wallets count as user data too. Caches are
    /// full of databases, so no other category looks for them.
    public func contentsWatch(for category: SweepCategory) -> FS.Watch {
        var watch = contentsWatch
        if category == .appLeftovers {
            watch.isUserDataName = { Self.isMediaLibrary($0) || Self.isDataName($0) }
        }
        return watch
    }

    /// A leftover bigger than this is looked at before it goes.
    static let leftoverReviewBytes: Int64 = 500_000_000

    static let dataExtensions: Set<String> = [
        "sqlite", "sqlite3", "sqlitedb", "db", "realm", "ldb", "kdbx", "wallet",
        "vm", "vmdk", "vdi", "vhd", "vhdx", "qcow2", "raw", "img", "dsk", "pvm", "vmwarevm", "utm",
        "sparsebundle", "sparseimage",
    ]

    static func isDataName(_ name: String) -> Bool {
        let lower = name.lowercased()
        return dataExtensions.contains((lower as NSString).pathExtension)
            || lower.hasPrefix("wallet") || lower == "indexeddb"
    }

    private func measureContents(of path: String, watch: FS.Watch? = nil) -> FS.Aggregate? {
        guard FS.meta(path)?.isDirectory == true else { return nil }
        return FS.aggregate(path, limits: FS.WalkLimits(maxDepth: 512, maxEntries: 2_000_000, maxSeconds: 60),
                            watch: watch ?? contentsWatch)
    }

    static func sawEverything(_ walk: FS.Aggregate) -> Bool {
        !walk.truncated && !walk.skipped.contains { $0.reason == .cloudOnly }
    }

    private func contentsRefusal(of rawPath: String) -> Refusal? {
        guard let inside = measureContents(of: FS.normalize(rawPath)) else { return nil }
        if inside.protectedInside != nil { return .containsProtected }
        return Self.sawEverything(inside) ? nil : .notFullyChecked
    }

    /// Everything that can be decided without opening a folder. `lifting` is for the narrow
    /// exceptions, which each set aside exactly one protected entry.
    func pathRefusal(of rawPath: String, runningApps: RunningApps = .none, lifting: String? = nil,
                     checkingCloud: Bool = true, liftingProfiles: Bool = false) -> Refusal? {
        // Check for symlinks on the *lexical* path first. `FS.normalize` resolves symlinks away,
        // which would silently turn "a link inside my home" into whatever it points at: and a
        // link pointing back inside the home folder would then look perfectly ordinary.
        let lexical = FS.lexical(rawPath)
        if lexical != home, FS.isDescendant(lexical, of: home), FS.containsSymlink(lexical, upTo: home) {
            return .containsSymlink
        }

        let path = FS.normalize(rawPath)

        guard path != home else { return .isHomeRoot }
        guard FS.isDescendant(path, of: home) else { return .outsideHome }

        let listed = userListRefusal(path)
        if listed == .userProtected { return listed }

        let relative = String(path.dropFirst(home.count + 1)).lowercased()
        let components = relative.split(separator: "/").map(String.init)
        let protected = (Self.protectedRelativePaths.filter { $0 != lifting }).map { $0.lowercased() }
            + (dropboxFolders ?? [])
        if protected.contains(where: { relative == $0 || FS.isDescendant(relative, of: $0) })
            || components.contains(where: Self.isProtectedName)
            || components.dropLast().contains(where: Self.isMediaLibrary)
            || components.first.map(Self.isCloudFolder) == true
            || Self.protectedPrefixes.contains(where: { relative.hasPrefix($0.folder + $0.prefix) }) {
            return .protectedLocation
        }
        if dropboxFolders == nil, let top = components.first, top != "library", !top.hasPrefix(".") {
            return .dropboxUnreadable
        }
        let profiles = liftingProfiles ? [] : Self.profilePaths.map { $0.lowercased() }
        if profiles.contains(where: { relative == $0 || FS.isDescendant(relative, of: $0) }), !isProfileCache(path) {
            return .protectedLocation
        }
        if listed != nil || (protected + profiles).contains(where: { FS.isDescendant($0, of: relative) }) {
            return .containsProtected
        }

        // Reject if any component of the path is a symlink. `FS.normalize` resolves symlinks, so a
        // path that survives normalization unchanged relative to its lexical form has none: but we
        // check explicitly because the caller may hand us an unnormalized path.
        if FS.containsSymlink(path, upTo: home) { return .containsSymlink }

        // A traversal that crossed onto another volume (external disk, network mount, APFS
        // sibling) must not be deleted through the home-scope assumption.
        if let homeVolumeID, let v = FS.volumeIdentifier(of: path), v != homeVolumeID {
            return .differentVolume
        }

        // Only a definite "not yet" refuses here; `icloudEligibility` demands a definite "done".
        if checkingCloud, let state = cloudState(path), state.isUploaded == false || state.hasConflicts == true {
            return .cloudNotReady
        }

        if let refusal = runningAppRefusal(path: path, runningApps: runningApps) { return refusal }

        return nil
    }

    /// A folder that holds something listed would take it along, so both directions count.
    private func userListRefusal(_ path: String) -> Refusal? {
        let lowered = path.lowercased()
        var holds = false
        for p in policy.userProtectedPaths {
            let n = FS.normalize(p).lowercased()
            if lowered == n || FS.isDescendant(lowered, of: n) { return .userProtected }
            if FS.isDescendant(n, of: lowered) { holds = true }
        }
        return holds ? .containsProtected : nil
    }

    private func runningAppRefusal(path: String, runningApps: RunningApps) -> Refusal? {
        guard !runningApps.bundleIDs.isEmpty else { return nil }
        // A cache/support directory named after a running app's bundle ID is live data.
        let last = (path as NSString).lastPathComponent
        if runningApps.bundleIDs.contains(last) { return .inUse }
        for component in path.split(separator: "/") where runningApps.bundleIDs.contains(String(component)) {
            return .inUse
        }
        return nil
    }

    // MARK: - Classification

    /// The outcome of classification: a consequence tier, an evidence-quality tier, and the
    /// full reasoning behind both.
    public struct Verdict: Sendable {
        public let risk: Risk
        public let confidence: Confidence
        public let rationale: [Rationale]
    }

    /// Assigns a risk tier, a confidence tier, and the reasoning behind them. `.protected` items
    /// are dropped by the scanners before they ever reach the UI.
    ///
    /// Two rules govern everything here and are enforced at the end regardless of category:
    ///  * `.safe` requires at least `.medium` confidence. Weak evidence can never produce a
    ///    pre-selected deletion.
    ///  * An item whose owning application is running is never `.safe`.
    public func classify(
        path: String,
        category: SweepCategory,
        evidence: UsageEvidence,
        bytes: Int64,
        attribution: Attribution?,
        now: Date = Date(),
        runningApps: RunningApps = .none,
        contents: FS.Aggregate? = nil,
        doubt: String? = nil
    ) -> Verdict {
        func refused(_ refusal: Refusal) -> Verdict {
            Verdict(risk: .protected, confidence: .high,
                    rationale: [Rationale(rule: "Protected", detail: refusal.rawValue)])
        }
        if let refusal = pathRefusal(of: path, runningApps: runningApps) { return refused(refusal) }
        // A scanner passes the walk it already did with `contentsWatch`.
        let contents = contents ?? measureContents(of: FS.normalize(path), watch: contentsWatch(for: category))
        if contents?.protectedInside != nil { return refused(.containsProtected) }

        let confidence = evidence.confidence(for: category)
        var rationale = evidence.statements(now: now, category: category)
        let threshold = ageThreshold(for: category)
        let ageDays = evidence.daysSinceModified(now: now)
        // Reasons that keep an item from being pre-selected, whatever its category.
        var holds: [Rationale] = []
        // Only the leftover scanner passes this: it could not show the owner is gone.
        if let doubt {
            holds.append(Rationale(rule: "May still be in use", detail: doubt))
        }
        // Without a Spotlight record there is no open date to rule out, only a write time.
        if category == .appLeftovers && evidence.metadataUnavailable {
            holds.append(Rationale(rule: "No usage record",
                                   detail: "Spotlight has nothing on this folder, so Sweep cannot tell that nothing uses it."))
        }
        if isSynced(path) {
            holds.append(Rationale(rule: Rationale.syncedRule, detail: "Deleting it removes it on all devices."))
        }
        // A walk never tests the name of its own root.
        let data = contents?.userDataInside
            ?? (category == .appLeftovers && Self.isDataName((path as NSString).lastPathComponent) ? path : nil)
        if Self.isMediaLibrary(path) || data.map(Self.isMediaLibrary) == true {
            holds.append(Rationale(rule: "Media library", detail: "A project or media library is your own work."))
        } else if data != nil {
            holds.append(Rationale(
                rule: "Holds your data",
                detail: "There is a database, virtual disk or wallet here. Reinstalling the app would not bring it back."))
        }
        if category == .appLeftovers && bytes > Self.leftoverReviewBytes {
            holds.append(Rationale(rule: "Large leftover", detail: "Over 500 MB, so look before removing it."))
        }
        if isProfileCache(path) {
            holds.append(Rationale(rule: "Inside an app profile", detail: "Quit the app before removing this."))
        }
        if category == .staleInstallers {
            if !Self.hasDownloadOrigin(path) {
                holds.append(Rationale(
                    rule: "No download record",
                    detail: "Nothing says this was downloaded, so it may be a file you made yourself."))
            }
            if Self.mayBeEncryptedImage(path) {
                holds.append(Rationale(
                    rule: "Encrypted or unreadable image",
                    detail: "An encrypted disk image is usually your own storage, not an installer."))
            }
        }
        if let contents, !Self.sawEverything(contents) {
            holds.append(Rationale(rule: "Not fully checked", detail: Refusal.notFullyChecked.rawValue))
        }

        func verdict(_ risk: Risk, _ rule: String, _ detail: String) -> Verdict {
            rationale.insert(Rationale(rule: rule, detail: detail), at: 0)
            // The two invariants, applied centrally so no category can forget them.
            var final = risk
            if final == .safe && confidence < .medium {
                rationale.append(Rationale(
                    rule: "Not enough evidence",
                    detail: "Sweep could not establish this well enough to select it for you."))
                final = .review
            }
            if final == .safe && evidence.isRunning {
                rationale.append(Rationale(
                    rule: "Active",
                    detail: "The owning application is running, so this is left for you to decide."))
                final = .review
            }
            rationale.append(contentsOf: holds)
            if final == .safe && !holds.isEmpty { final = .review }
            return Verdict(risk: final, confidence: confidence, rationale: rationale)
        }

        switch category {
        case .largeOldFiles, .screenRecordings:
            // User-authored content. No timestamp makes this Sweep's decision.
            return verdict(.review, "Your own file",
                           "Sweep found this but will never select it for you. Age says nothing about whether you still want it.")

        case .appLeftovers:
            guard let attribution else {
                return verdict(.unknown, "Unattributed",
                               "Could not determine which app this belonged to, so Sweep will not act on it.")
            }
            rationale.insert(Rationale(rule: "Attribution", detail: attributionDetail(attribution)), at: 0)
            if attribution != .exactBundleID {
                return verdict(.review, "Weak match",
                               "Nothing says for certain which app this belonged to, so Sweep does not select it.")
            }
            if ageDays < threshold {
                return verdict(.review, "Recently written",
                               "Something wrote to this \(ageDays) day(s) ago, which is unexpected for an app that is gone.")
            }
            return verdict(.safe, "Owner absent",
                           "The app that created this is not installed, and nothing has written to it in \(ageDays) days.")

        case .trash:
            if let days = evidence.daysSinceLastUse(now: now), days < threshold {
                return verdict(.review, "Opened recently",
                               "You opened this \(days) day(s) ago even though it is in the Trash.")
            }
            // How long it has sat in the Trash, not when it was last edited.
            guard let trashed = evidence.daysSinceAdded(now: now) else {
                return verdict(.review, "Unknown trash date",
                               "macOS does not say when this was moved to the Trash.")
            }
            if trashed < threshold {
                return verdict(.review, "Recently trashed",
                               "Trashed \(trashed) day(s) ago. Recent enough that Sweep leaves the choice to you.")
            }
            return verdict(.safe, "Already discarded",
                           "You moved this to the Trash \(trashed) days ago. Emptying it cannot be undone.")

        case .staleInstallers:
            if let days = evidence.daysSinceLastUse(now: now), days < threshold {
                return verdict(.review, "Opened recently",
                               "You opened this installer \(days) day(s) ago, so it may still be in use.")
            }
            if ageDays < threshold {
                return verdict(.review, "Recent", "Downloaded or changed \(ageDays) day(s) ago.")
            }
            if bytes < policy.minimumAutoSelectBytes {
                return verdict(.review, "Small",
                               "Under \(Format.bytes(policy.minimumAutoSelectBytes)), not worth pre-selecting.")
            }
            return verdict(.safe, "Installer already used",
                           "No record of it being opened, and it has not changed in \(ageDays) days. The installed app is unaffected.")

        case .userCaches, .userLogs, .developerJunk:
            if let attribution {
                rationale.insert(Rationale(rule: "Attribution", detail: attributionDetail(attribution)), at: 0)
            }
            if ageDays < threshold {
                return verdict(.review, "In active use",
                               "Written to \(ageDays) day(s) ago, under the \(threshold)-day threshold.")
            }
            if bytes < policy.minimumAutoSelectBytes {
                return verdict(.review, "Small",
                               "Under \(Format.bytes(policy.minimumAutoSelectBytes)), not worth pre-selecting.")
            }
            return verdict(.safe, "Regenerable",
                           "\(category.consequence) Nothing has written to it in \(ageDays) days.")
        }
    }

    /// Whether an iPhone or iPad firmware file may arrive ticked. It can be downloaded again, so it
    /// needs only to be superseded, or to have sat unused for the installer age.
    public func firmwareMayBeSelected(path: String, superseded: Bool, evidence: UsageEvidence, now: Date) -> Bool {
        guard !evidence.isRunning, evidence.confidence(for: .staleInstallers) >= .medium, !isSynced(path)
        else { return false }
        if superseded { return true }
        let age = policy.installerAgeDays
        guard let added = evidence.daysSinceAdded(now: now), added >= age,
              evidence.daysSinceModified(now: now) >= age else { return false }
        return evidence.daysSinceLastUse(now: now).map { $0 >= age } ?? true
    }

    /// Read from the file itself: browsers and Mail set these, a file made here has neither.
    static func hasDownloadOrigin(_ path: String) -> Bool {
        FS.attribute("com.apple.quarantine", of: path) != nil
            || FS.attribute("com.apple.metadata:kMDItemWhereFroms", of: path) != nil
    }

    /// An encrypted image starts with `encrcdsa`. A header that cannot be read counts too.
    static func mayBeEncryptedImage(_ path: String) -> Bool {
        guard (path as NSString).pathExtension.lowercased() == "dmg" else { return false }
        guard let head = FS.head(path, count: 8) else { return true }
        return head == Data("encrcdsa".utf8)
    }

    func ageThreshold(for category: SweepCategory) -> Int {
        switch category {
        case .userCaches: policy.cacheAgeDays
        case .userLogs: policy.logAgeDays
        case .developerJunk: policy.developerJunkAgeDays
        case .staleInstallers: policy.installerAgeDays
        case .appLeftovers: policy.leftoverAgeDays
        case .trash: policy.trashAgeDays
        case .largeOldFiles, .screenRecordings: Int.max
        }
    }

    private func attributionDetail(_ a: Attribution) -> String {
        switch a {
        case .exactBundleID: "Matched to an app by exact bundle identifier, the strongest signal Sweep uses."
        case .pathConvention: "Matched by Apple's documented per-app folder layout."
        case .nameHeuristic: "Matched by folder name resemblance only, the weakest signal Sweep uses."
        }
    }
}
