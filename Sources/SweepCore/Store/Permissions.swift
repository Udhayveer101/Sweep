import Foundation

/// Detects whether Sweep currently has Full Disk Access, without ever prompting.
///
/// macOS provides no API to query TCC status, so the only honest test is to attempt a read
/// that TCC gates and observe the result. This is a read of a system-owned file, not a write,
/// and it is why the app degrades cleanly instead of assuming access it may not have.
/// (Vault: Full Disk Access. Hands-on verification confirmed these exact denials.)
public enum FullDiskAccess {
    public enum Status: Sendable, Equatable {
        case granted
        case denied
        /// The probe files were absent, so nothing can be concluded either way.
        case indeterminate
    }

    /// Files readable only with Full Disk Access on a stock macOS install.
    ///
    /// More than one, because any single path can be absent on a given machine (a user who has
    /// never opened Safari has no Bookmarks.plist) and a missing file is not a denial.
    public static let probes = [
        NSHomeDirectory() + "/Library/Application Support/com.apple.TCC/TCC.db",
        NSHomeDirectory() + "/Library/Safari/Bookmarks.plist",
        NSHomeDirectory() + "/Library/Mail",
    ]

    /// Opens each probe and reads `errno`, rather than treating any failure as a denial.
    /// TCC answers a blocked read with `EPERM`/`EACCES`; `ENOENT` means the machine simply does
    /// not have that file and proves nothing; anything else is a real error the app should not
    /// dress up as a permission verdict.
    public static func status(probes: [String] = FullDiskAccess.probes) -> Status {
        var sawDenial = false
        for path in probes {
            let fd = open(path, O_RDONLY)
            if fd >= 0 {
                close(fd)
                return .granted
            }
            switch errno {
            case EPERM, EACCES: sawDenial = true
            default: continue // ENOENT and friends: no conclusion from this path.
            }
        }
        return sawDenial ? .denied : .indeterminate
    }

    /// What the user loses without it, stated plainly rather than as a scare prompt.
    public static let explanation = """
        Sweep works without Full Disk Access, but macOS will hide some app caches and logs from \
        it, so scans will find less. Nothing else changes: Sweep still only touches files inside \
        your home folder, and still moves everything to the Trash.
        """

    public static let settingsURL = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!
}

/// User-adjustable settings. Persisted as JSON next to the history log; no defaults database,
/// no iCloud sync, nothing that leaves the machine.
public struct Settings: Codable, Sendable, Equatable {
    /// User-extensible protection tier, on top of the immutable one in `SafetyEngine`.
    public var protectedPaths: [String] = []
    public var policy = SafetyPolicy()
    /// Opt-in only, and it never relaxes any safety rule.
    public var showTechnicalDetail = false
    /// Whether a scan also runs the protection (malware) pass.
    ///
    /// Off by default and opt-in: the protection pass costs minutes on a large disk, while the
    /// cleanup scan takes seconds, so bundling it into every scan would make the ordinary case
    /// slower for a check most runs do not need. Persisted with the rest of Settings: the user
    /// should not have to re-choose this at every launch.
    public var protectionEnabled = false
    /// Where 1.2 and earlier kept the threat-feed key. It now lives in the Keychain (see
    /// `Integrity.feedKey`) and stays here only until it has been read back from there.
    ///
    /// Access key for threat-definition feeds that require one. Optional: without it those
    /// feeds are reported as not configured rather than silently skipped, and the scanner
    /// still runs every layer that needs no network at all.
    public var threatFeedAuthKey: String?
    /// What the user chose to trust. Ignore it while the settings still await confirmation.
    public var trustRules: [TrustRule]?
    /// Paths the user never wants listed again.
    public var neverShow: [String]?

    public init() {}

    /// The report without the rows the user never wants listed, and how many that was. It only
    /// hides: what is safe to clean is decided elsewhere. Apply it before anything is selected, so
    /// that nothing hidden can be cleaned.
    public func applyingNeverShow(to report: ScanReport) -> (report: ScanReport, hidden: Int) {
        let paths = Set((neverShow ?? []).map(FS.normalize))
        // A row holding a hidden path, or inside one, goes too: cleaning it would delete what
        // was hidden.
        func hides(_ path: String) -> Bool {
            let row = FS.normalize(path)
            return paths.contains { row == $0 || FS.isDescendant(row, of: $0) || FS.isDescendant($0, of: row) }
        }
        var shown = report
        var hidden = 0
        for index in shown.categories.indices {
            let before = shown.categories[index].items.count
            shown.categories[index].items.removeAll { hides($0.path) }
            // Nor is it named among what was left out.
            shown.categories[index].leftOut.removeAll { hides($0.path) }
            hidden += before - shown.categories[index].items.count
        }
        return (shown, hidden)
    }

    /// Decodes leniently: every field falls back to its default when the key is absent.
    ///
    /// Swift's synthesised decoding throws on a missing key even when the property has a default
    /// value. Without this, adding a single new setting would make every older file unreadable on
    /// first launch of the new version. Verified by `SettingsTests`. A `deletePermanently` key
    /// from 1.1 is ignored: only the Trash is ever emptied for good.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let defaults = Settings()
        protectedPaths = try container.decodeIfPresent([String].self, forKey: .protectedPaths)
            ?? defaults.protectedPaths
        policy = try container.decodeIfPresent(SafetyPolicy.self, forKey: .policy) ?? defaults.policy
        showTechnicalDetail = try container.decodeIfPresent(Bool.self, forKey: .showTechnicalDetail)
            ?? defaults.showTechnicalDetail
        threatFeedAuthKey = try container.decodeIfPresent(String.self, forKey: .threatFeedAuthKey)
        protectionEnabled = try container.decodeIfPresent(Bool.self, forKey: .protectionEnabled)
            ?? defaults.protectionEnabled
        // A malformed rule must not cost the protected list.
        trustRules = try? container.decodeIfPresent([TrustRule].self, forKey: .trustRules)
        neverShow = try? container.decodeIfPresent([String].self, forKey: .neverShow)
    }

    // MARK: Persistence

    public struct Loaded: Sendable {
        public var settings: Settings
        /// The file on disk could not be read or cannot be shown to be Sweep's own. Cleaning must
        /// wait until the user has looked at the protected list, because entries may be missing.
        /// Anything that trusts code (S-15) must be ignored until then, and shown to be confirmed.
        public var needsReview: Bool
        /// Why, in words for the screen.
        public var problem: String?

        public init(settings: Settings, needsReview: Bool, problem: String? = nil) {
            self.settings = settings
            self.needsReview = needsReview
            self.problem = problem
        }
    }

    private static let purpose = "settings"
    private static let unreadableProblem = "Sweep could not read its settings file, so folders you protected may be missing."
    private static let changedProblem = "Sweep's settings were changed outside Sweep. Check your protected list."
    private static let unsignedProblem = "Sweep now signs its settings. Check your protected list once."
    private static let noKeyProblem = "Sweep cannot check that its settings are unchanged, because this copy has no signing key for them. Check your protected list."
    private static let goneProblem = "Sweep's settings files are gone. Check your protected list."

    /// Loads settings without ever mistaking a damaged or edited file for a good one.
    ///
    /// A missing file means a new install and yields defaults. A file that cannot be read, or
    /// whose signature does not check out, is never dropped: every protected folder in either
    /// copy stays in force and the user is asked to confirm the list. Nothing is signed until
    /// they do.
    public static func open(at url: URL, integrity: Integrity? = .app) -> Loaded {
        var loaded = check(url, integrity)
        if let integrity { moveFeedKey(&loaded, at: url, integrity: integrity) }
        return loaded
    }

    /// Takes the feed key out of the settings once the Keychain has it. While the list awaits
    /// confirmation the files stay as they are, and confirming writes them without the key.
    private static func moveFeedKey(_ loaded: inout Loaded, at url: URL, integrity: Integrity) {
        // A key from an edited file is not one the user gave.
        guard let key = loaded.settings.threatFeedAuthKey, loaded.problem != changedProblem else { return }
        switch integrity.keys.read(Integrity.feedKeyName) {
        case .missing: guard key.isEmpty || integrity.saveFeedKey(key) else { return }
        // What the Keychain holds was saved later than anything still in a file.
        case .found: break
        case .unreadable: return
        }
        loaded.settings.threatFeedAuthKey = nil
        if !loaded.needsReview { loaded.settings.save(to: url, integrity: integrity) }
    }

    private static func check(_ url: URL, _ integrity: Integrity?) -> Loaded {
        let main = read(url, integrity)
        let good = read(lastGoodURL(for: url), integrity)

        if main == nil, good == nil {
            guard let integrity else { return Loaded(settings: Settings(), needsReview: false) }
            // Sweep writes settings before anything else makes a key, so a key with no settings
            // means they were removed.
            if integrity.key() != nil {
                return Loaded(settings: Settings(), needsReview: true, problem: goneProblem)
            }
            if !integrity.keyIsUnreadable { Settings().save(to: url, integrity: integrity) }
            return Loaded(settings: Settings(), needsReview: false)
        }

        if let main, main.seal == .verified, let settings = main.settings {
            let copy = good?.seal == .wrong ? changedProblem : nil
            return Loaded(settings: settings, needsReview: false, problem: copy)
        }

        let copies = [main, good].compactMap { $0 }
        let readable = copies.compactMap(\.settings)
        let verified = copies.first { $0.seal == .verified }?.settings
        var settings = verified ?? readable.first ?? Settings()
        let changed = copies.contains { $0.seal == .wrong }
        // Ages decide what gets ticked, so an edited file does not get to choose them.
        if verified == nil, changed { settings.policy = SafetyPolicy() }
        // What spares code or hides a row is believed only from a copy whose signature verifies: edited, stripped
        // of its signature or uncheckable, it is dropped, and confirming cannot sign it.
        if verified == nil { settings.dropExceptions() }
        var seen = Set<String>()
        settings.protectedPaths = readable.flatMap(\.protectedPaths).filter { seen.insert($0).inserted }

        let problem: String
        if changed {
            problem = changedProblem
        } else if main?.settings == nil {
            problem = unreadableProblem
        } else if copies.contains(where: { $0.seal == .noKey }) {
            problem = noKeyProblem
        } else {
            problem = unsignedProblem
        }
        return Loaded(settings: settings, needsReview: true, problem: problem)
    }

    public static func load(from url: URL, integrity: Integrity? = .app) -> Settings {
        open(at: url, integrity: integrity).settings
    }

    /// Saves, unless that would overwrite a file Sweep could not read or has not had confirmed.
    /// Returns false when nothing was written.
    @discardableResult
    public func save(to url: URL, integrity: Integrity? = .app) -> Bool {
        if let current = Self.read(url, integrity) ?? Self.read(Self.lastGoodURL(for: url), integrity) {
            guard current.settings != nil || !FS.exists(url.path) else { return false }
            // Unsigned is carried on only when no key can be had at all, which is how the app
            // keeps working after the user has confirmed the list without one.
            if let integrity, current.seal != .verified {
                guard current.seal == .unsigned, integrity.key(create: true) == nil else { return false }
            }
        }
        return write(to: url, integrity: integrity)
    }

    /// The user has seen the protected list and confirmed it. A damaged or edited file is kept
    /// beside the new one rather than deleted, so nothing in it is lost.
    @discardableResult
    public func replaceUnreadable(at url: URL, integrity: Integrity? = .app) -> Bool {
        if let current = Self.read(url, integrity), current.settings == nil || current.seal == .wrong
            || (current.seal != .verified && current.settings?.hasExceptions == true) {
            guard FileSafekeeping.moveAside(url) else { return false }
        }
        return write(to: url, integrity: integrity)
    }

    private var hasExceptions: Bool { trustRules?.isEmpty == false || neverShow?.isEmpty == false }

    private mutating func dropExceptions() {
        trustRules = nil
        neverShow = nil
    }

    private func write(to url: URL, integrity: Integrity?) -> Bool {
        guard let data = try? JSONEncoder.sweep.encode(self) else { return false }
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            // Settings can hold a threat-feed access key, so both copies are owner-only.
            for target in [url, Self.lastGoodURL(for: url)] {
                if let integrity {
                    if Self.read(target, integrity)?.seal == .wrong { FileSafekeeping.moveAside(target) }
                    try integrity.write(data, to: target, purpose: Self.purpose)
                } else {
                    try Integrity.writeOwnerOnly(data, to: target)
                }
            }
            return true
        } catch {
            return false
        }
    }

    static func lastGoodURL(for url: URL) -> URL {
        url.deletingPathExtension().appendingPathExtension("last-good.json")
    }

    /// Nil when there is no file. `settings` is nil when it cannot be read.
    private static func read(_ url: URL, _ integrity: Integrity?) -> (settings: Settings?, seal: Seal)? {
        guard FS.exists(url.path) else { return nil }
        let data: Data
        var seal = Seal.verified
        if let integrity {
            guard let found = integrity.read(url, purpose: purpose) else { return (nil, .unsigned) }
            (data, seal) = found
        } else {
            guard let found = try? Data(contentsOf: url) else { return (nil, .verified) }
            data = found
        }
        return (try? JSONDecoder.sweep.decode(Settings.self, from: data), seal)
    }

    public static var defaultURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Sweep/settings.json")
    }
}

/// Keeps a file Sweep cannot decode instead of overwriting it.
enum FileSafekeeping {
    /// Renames `url` to `<name>.unreadable-<timestamp>.<ext>` in the same folder.
    @discardableResult
    static func moveAside(_ url: URL) -> Bool {
        guard FS.exists(url.path) else { return true }
        let stamp = Int(Date().timeIntervalSince1970 * 1000)
        let name = url.deletingPathExtension().lastPathComponent
        let kept = url.deletingLastPathComponent()
            .appendingPathComponent("\(name).unreadable-\(stamp).\(url.pathExtension)")
        return (try? FileManager.default.moveItem(at: url, to: kept)) != nil
    }
}
