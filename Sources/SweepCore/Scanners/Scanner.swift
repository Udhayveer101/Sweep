import Foundation

/// Everything a scanner is allowed to know. Scanners never reach for global state, which is
/// what makes them testable against a fixture directory tree instead of a real home folder.
public struct ScanContext: Sendable {
    public let home: String
    public let safety: SafetyEngine
    public let runningApps: RunningApps
    public var installed: InstalledApps
    /// Set when the caller gave no list, so the scan builds one itself, off the main actor.
    let catalog: (@Sendable (String) -> InstalledApps)?
    public let now: Date
    /// Whose files may be offered.
    public var userID = getuid()
    public var outside: OutsideRoots
    public let limits: FS.WalkLimits
    /// Reads macOS usage metadata. Injected so tests can construct contexts without Spotlight.
    public let metadata: MetadataReader

    public init(home: String = NSHomeDirectory(),
                safety: SafetyEngine? = nil,
                runningApps: RunningApps = .none,
                installed: InstalledApps? = nil,
                catalog: @escaping @Sendable (String) -> InstalledApps = { AppCatalog(home: $0).build() },
                now: Date = Date(),
                limits: FS.WalkLimits = .default,
                metadata: MetadataReader = MetadataReader(),
                outside: OutsideRoots? = nil) {
        let h = FS.normalize(home)
        self.home = h
        self.safety = safety ?? SafetyEngine(home: h)
        self.runningApps = runningApps
        self.installed = installed ?? InstalledApps(bundleIDs: [], names: [])
        self.catalog = installed == nil ? catalog : nil
        self.now = now
        self.limits = limits
        self.metadata = metadata
        // A scan of some other home never looks at this Mac's own folders.
        self.outside = outside ?? (h == FS.normalize(NSHomeDirectory()) ? .system : OutsideRoots())
    }

    func path(_ relative: String) -> String { home + "/" + relative }
}

public protocol CleanupScanner: Sendable {
    var category: SweepCategory { get }
    /// Must never throw and never trap: a scanner that hits trouble reports it in the result.
    func scan(_ ctx: ScanContext) async -> CategoryResult
}

// MARK: - Installed application inventory

/// What is installed right now, used to decide whether a support folder is a leftover.
public struct InstalledApps: Sendable {
    public let bundleIDs: Set<String>
    /// Lowercased app names. A folder that starts like one of these belongs to it.
    public let names: Set<String>
    /// Lowercased names of helpers and apps elsewhere, matched whole.
    public let helperNames: Set<String>
    public let appPaths: [String]
    /// Asks about apps elsewhere. Nil means nothing can be asked.
    public let lookup: AppLookup?
    private let blindSpot: String?
    private let ids: Set<String>
    /// Names squashed to letters and digits: `some-app-name` is the folder of `Some App Name`.
    private let appKeys: Set<String>
    private let allKeys: Set<String>
    private let vendors: Set<String>
    private let teams = Teams()

    public init(bundleIDs: Set<String>, names: Set<String>, helperNames: Set<String> = [],
                appPaths: [String] = [], lookup: AppLookup? = nil, blindSpot: String? = nil) {
        self.bundleIDs = bundleIDs
        self.names = names
        self.helperNames = helperNames
        self.appPaths = appPaths
        self.lookup = lookup
        self.blindSpot = blindSpot
        ids = Set(bundleIDs.map { $0.lowercased() })
        vendors = Set(ids.compactMap(Self.vendor))
        appKeys = Set(names.map(Self.squash)).subtracting([""])
        allKeys = appKeys.union(helperNames.map(Self.squash)).subtracting([""])
    }

    /// The whole catalog for this Mac. Reads many files, so not for the main actor.
    public static func scanDisk(home: String = NSHomeDirectory()) -> InstalledApps {
        AppCatalog(home: home).build()
    }

    /// Why an app not being listed here does not show it is gone. Nil when it does.
    public var doubt: String? {
        blindSpot ?? (lookup == nil ? "Sweep could not check for apps outside the Applications folders." : nil)
    }

    public enum Ownership: Sendable, Equatable {
        case installed
        /// Might still belong to something installed: shown, never selected.
        case unsure
        case absent
    }

    /// Whose data a folder or identifier is. When in doubt, somebody's.
    public func owner(of identity: String) -> Ownership {
        var name = identity
        if name.lowercased().hasSuffix(".savedstate") { name = String(name.dropLast(11)) }
        // `group.` and team prefixes mark containers shared by one maker's apps.
        var team: String?
        var shared = false
        while true {
            let first = name.prefix { $0 != "." }
            if first.lowercased() == "group" {
                shared = true
            } else if first.count == 10, first.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }),
                      name.count > 11 {
                shared = true
                team = String(first)
            } else { break }
            name = String(name.dropFirst(first.count + 1))
        }
        let id = name.lowercased()
        let key = Self.squash(id)
        if ids.contains(id) || allKeys.contains(key) { return .installed }

        var sameMaker = false
        if Self.looksLikeBundleID(id) {
            if ids.contains(where: { id.hasPrefix($0 + ".") || $0.hasPrefix(id + ".") }) { return .installed }
            // An app whose Info.plist was never read, but whose name is the last part.
            if let leaf = id.split(separator: ".").last, appKeys.contains(Self.squash(String(leaf))) { return .installed }
            if lookup?.locate(name).isEmpty == false { return .installed }
            sameMaker = Self.vendor(id).map(vendors.contains) ?? false
            if sameMaker && shared { return .installed }
        } else {
            if appKeys.contains(where: { $0.count >= 3 && key.count >= 3 && (key.hasPrefix($0) || $0.hasPrefix(key)) }) {
                return .installed
            }
            // "Mozilla", "Google": folders named after the maker.
            if vendors.contains(where: { $0.split(separator: ".").last.map(String.init) == id }) { return .installed }
        }
        if let team, teams.all(of: appPaths, lookup?.team).contains(team) { return .installed }
        return sameMaker || shared ? .unsure : .absent
    }

    private static func squash(_ name: String) -> String {
        String(name.lowercased().filter { $0.isLetter || $0.isNumber })
    }

    /// `com.vendor` from `com.vendor.App`; code hosts need one part more.
    private static func vendor(_ id: String) -> String? {
        let parts = id.split(separator: ".")
        let hosted = parts.count > 1 && (parts[1] == "github" || parts[1] == "gitlab")
        let take = hosted ? 3 : 2
        return parts.count > take ? parts.prefix(take).joined(separator: ".") : nil
    }

    /// Signing teams are read once, and only if a folder asks.
    private final class Teams: @unchecked Sendable {
        private let lock = NSLock()
        private var found: Set<String>?
        func all(of paths: [String], _ team: (@Sendable (String) -> String?)?) -> Set<String> {
            lock.lock()
            defer { lock.unlock() }
            if let found { return found }
            let read = Set(paths.compactMap { team?($0) })
            found = read
            return read
        }
    }

    static func bundleID(atAppPath path: String) -> String? {
        let plist = path + "/Contents/Info.plist"
        guard let data = FileManager.default.contents(atPath: plist),
              let obj = try? PropertyListSerialization.propertyList(from: data, format: nil),
              let dict = obj as? [String: Any] else { return nil }
        return dict["CFBundleIdentifier"] as? String
    }

    /// Attributes a support-folder name to an application, returning both the confidence tier
    /// and the bundle identifier when one can be established.
    ///
    /// Ordering matters: an exact bundle identifier beats a folder-layout convention, which
    /// beats a name resemblance. Anything weaker than an exact identifier is reported but can
    /// never pre-select a deletion.
    public func attribute(folderName name: String) -> (attribution: Attribution, bundleID: String?) {
        if InstalledApps.looksLikeBundleID(name) {
            return (.exactBundleID, name)
        }
        if names.contains(name.lowercased()) {
            return (.pathConvention, nil)
        }
        return (.nameHeuristic, nil)
    }

    /// True when a folder name looks like a reverse-DNS bundle identifier.
    public static func looksLikeBundleID(_ name: String) -> Bool {
        let parts = name.split(separator: ".")
        guard parts.count >= 3 else { return false }
        return parts.allSatisfy { part in
            !part.isEmpty && part.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }
        }
    }
}
