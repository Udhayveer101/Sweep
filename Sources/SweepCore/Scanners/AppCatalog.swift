import CoreServices
import Foundation
import Security

/// What can be asked about apps beyond the folders Sweep lists itself. Injected, so tests never
/// reach Spotlight or LaunchServices.
public struct AppLookup: Sendable {
    /// Every app bundle Spotlight knows of, anywhere. Nil when it cannot be asked.
    public var spotlightApps: @Sendable () -> [(id: String, path: String)]?
    /// Where an app or helper with this identifier is, wherever that is. Empty when unknown.
    public var locate: @Sendable (String) -> [String]
    /// The signing team of a bundle, read only for team-prefixed folders.
    public var team: @Sendable (String) -> String?

    public init(spotlightApps: @escaping @Sendable () -> [(id: String, path: String)]?,
                locate: @escaping @Sendable (String) -> [String] = { _ in [] },
                team: @escaping @Sendable (String) -> String? = { _ in nil }) {
        self.spotlightApps = spotlightApps
        self.locate = locate
        self.team = team
    }

    public static let system = AppLookup(
        spotlightApps: { query("kMDItemContentType == 'com.apple.application-bundle'") },
        locate: { id in
            // The identifier goes into a query string, so only plain ones are asked about.
            guard !id.isEmpty, id.allSatisfy({ $0.isLetter || $0.isNumber || "-_.".contains($0) }) else { return [] }
            let registered = (LSCopyApplicationURLsForBundleIdentifier(id as CFString, nil)?
                .takeRetainedValue() as? [URL])?.map(\.path) ?? []
            let indexed = query("kMDItemCFBundleIdentifier == '\(id)'c")?.map(\.path) ?? []
            // LaunchServices remembers apps that are gone.
            return (registered + indexed).filter(FS.exists)
        },
        team: { path in
            var code: SecStaticCode?
            var info: CFDictionary?
            guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
                  let code,
                  SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess
            else { return nil }
            return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
        })

    private static func query(_ expression: String) -> [(id: String, path: String)]? {
        guard let query = MDQueryCreate(nil, expression as CFString, nil, nil),
              MDQueryExecute(query, CFOptionFlags(kMDQuerySynchronous.rawValue)) else { return nil }
        return (0..<MDQueryGetResultCount(query)).compactMap { index in
            guard let raw = MDQueryGetResultAtIndex(query, index) else { return nil }
            let item = Unmanaged<MDItem>.fromOpaque(raw).takeUnretainedValue()
            guard let id = MDItemCopyAttribute(item, kMDItemCFBundleIdentifier) as? String,
                  let path = MDItemCopyAttribute(item, kMDItemPath) as? String else { return nil }
            return (id, path)
        }
    }
}

/// Builds the list of installed apps once per scan: every app in the Applications folders, the
/// helpers and extensions inside them, background jobs, and whatever Spotlight knows elsewhere.
public struct AppCatalog: Sendable {
    public var roots: [String]
    public var launchdFolders: [String]
    public var lookup: AppLookup

    public init(home: String = NSHomeDirectory(), roots: [String]? = nil,
                launchdFolders: [String]? = nil, lookup: AppLookup = .system) {
        self.roots = roots ?? ["/Applications", "/System/Applications", home + "/Applications"]
        self.launchdFolders = launchdFolders
            ?? [home + "/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"]
        self.lookup = lookup
    }

    private static let nestedFolders = [
        "PlugIns", "Extensions", "XPCServices", "Helpers", "MacOS", "Frameworks",
        "Library/LoginItems", "Library/SystemExtensions",
    ]
    private static let nestedExtensions: Set<String> = ["app", "appex", "xpc", "systemextension"]

    private struct Found {
        var ids = Set<String>()
        var names = Set<String>()
        var helperNames = Set<String>()
        var apps: [(path: String, id: String)] = []
        var blindSpot: String?
    }

    public func build() -> InstalledApps {
        var found = Found()
        for root in roots { walk(root, depth: 0, into: &found) }
        for folder in launchdFolders { readLaunchdJobs(in: folder, into: &found) }

        if let elsewhere = lookup.spotlightApps() {
            // An index that misses an app Sweep can see may miss others, so absence proves nothing.
            let indexed = Set(elsewhere.map { $0.id.lowercased() })
            // macOS leaves some of its own apps out (by region), and hidden ones, so those do not
            // test the index. Their data is Apple's, which is never a leftover anyway.
            let probes = found.apps.filter {
                !$0.path.hasPrefix("/System/") && !($0.path as NSString).lastPathComponent.hasPrefix(".")
                    && !$0.id.lowercased().hasPrefix("com.apple.")
            }
            if probes.isEmpty {
                found.blindSpot = found.blindSpot ?? "Sweep found no app to check Spotlight against."
            } else if let missed = probes.first(where: { !indexed.contains($0.id.lowercased()) }) {
                let name = (missed.path as NSString).lastPathComponent
                found.blindSpot = found.blindSpot ?? "Spotlight does not list \(name), so it may be missing other apps too."
            }
            for app in elsewhere {
                found.ids.insert(app.id)
                found.helperNames.insert(((app.path as NSString).lastPathComponent as NSString)
                    .deletingPathExtension.lowercased())
            }
        } else {
            found.blindSpot = "Spotlight could not be asked which apps are installed."
        }

        return InstalledApps(bundleIDs: found.ids, names: found.names, helperNames: found.helperNames,
                             appPaths: found.apps.map(\.path), lookup: lookup, blindSpot: found.blindSpot)
    }

    private func walk(_ folder: String, depth: Int, into found: inout Found) {
        let entries: [String]
        switch FS.children(of: folder) {
        case .success(let list): entries = list
        case .failure(let skip):
            if skip.reason != .vanished {
                found.blindSpot = "Sweep could not read \(folder)."
            }
            return
        }
        for entry in entries {
            if entry.lowercased().hasSuffix(".app") {
                record(entry, into: &found)
            } else if depth < 2 {
                var isDirectory: ObjCBool = false
                if FileManager.default.fileExists(atPath: entry, isDirectory: &isDirectory), isDirectory.boolValue {
                    walk(entry, depth: depth + 1, into: &found)
                }
            }
        }
    }

    private func record(_ app: String, into found: inout Found) {
        let file = (app as NSString).lastPathComponent
        let fileName = String(file.dropLast(4)).lowercased()
        found.names.insert(fileName)

        // iPhone and iPad apps sit, flat, inside a wrapper.
        var bundles = [app]
        if case .success(let wrapped) = FS.children(of: app + "/Wrapper") {
            bundles += wrapped.filter { $0.hasSuffix(".app") }
        }
        var identifier: String?
        for bundle in bundles {
            guard let info = Self.info(of: bundle) else { continue }
            if let id = info["CFBundleIdentifier"] as? String {
                found.ids.insert(id)
                identifier = identifier ?? id
            }
            found.names.formUnion(Self.names(in: info))
            readNested(in: bundle, depth: 0, into: &found)
        }
        if let identifier {
            found.apps.append((app, identifier))
        } else {
            found.blindSpot = "Sweep could not read what \(file) is."
        }
    }

    private func readNested(in bundle: String, depth: Int, into found: inout Found) {
        guard depth < 3 else { return }
        let base = FS.exists(bundle + "/Contents") ? bundle + "/Contents" : bundle
        for folder in Self.nestedFolders {
            guard case .success(let entries) = FS.children(of: base + "/" + folder) else { continue }
            for entry in entries where Self.nestedExtensions.contains((entry as NSString).pathExtension.lowercased()) {
                guard let info = Self.info(of: entry) else { continue }
                if let id = info["CFBundleIdentifier"] as? String { found.ids.insert(id) }
                found.helperNames.formUnion(Self.names(in: info))
                readNested(in: entry, depth: depth + 1, into: &found)
            }
        }
    }

    /// Background tools often have no app at all, only a job that starts them.
    private func readLaunchdJobs(in folder: String, into found: inout Found) {
        guard case .success(let entries) = FS.children(of: folder) else { return }
        for entry in entries where entry.hasSuffix(".plist") {
            guard let job = Self.plist(entry), let label = job["Label"] as? String else { continue }
            found.ids.insert(label)
            if let program = job["Program"] as? String ?? (job["ProgramArguments"] as? [String])?.first {
                found.helperNames.insert((program as NSString).lastPathComponent.lowercased())
            }
        }
    }

    private static func info(of bundle: String) -> [String: Any]? {
        plist(bundle + "/Contents/Info.plist") ?? plist(bundle + "/Info.plist")
    }

    private static func plist(_ path: String) -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path),
              let object = try? PropertyListSerialization.propertyList(from: data, format: nil) else { return nil }
        return object as? [String: Any]
    }

    private static func names(in info: [String: Any]) -> [String] {
        ["CFBundleName", "CFBundleDisplayName", "CFBundleExecutable"]
            .compactMap { (info[$0] as? String)?.lowercased() }
    }
}
