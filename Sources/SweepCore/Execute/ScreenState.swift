import Foundation

/// Where a protection run stands. Cleanup results can be on screen while it is still going, so
/// only a run that finished may show a verdict: not a stopped one, not a failed one, and not an
/// event that arrives late from an earlier one.
public struct ProtectionRun: Sendable, Equatable {
    public enum State: Sendable, Equatable {
        case idle
        case running(ProtectionPhase)
        case finished
        case stopped
        case failed(String)
    }

    public private(set) var state: State = .idle
    public private(set) var examined = 0
    public private(set) var id = 0

    public init() {}

    public var phase: ProtectionPhase? { if case .running(let phase) = state { phase } else { nil } }
    public var isRunning: Bool { phase != nil }

    /// The number to hand back with everything this run reports.
    public mutating func start() -> Int {
        id += 1
        examined = 0
        state = .running(.inventory)
        return id
    }

    private func isCurrent(_ run: Int) -> Bool { run == id && isRunning }

    public mutating func apply(_ event: ProtectionEvent, run: Int) {
        guard isCurrent(run) else { return }
        switch event {
        case .phase(let phase): state = .running(phase)
        case .progress(let count, _): examined = count
        case .finished: break
        }
    }

    /// True when the report may be shown.
    public mutating func finish(run: Int, cancelled: Bool) -> Bool {
        guard isCurrent(run) else { return false }
        state = cancelled ? .stopped : .finished
        return !cancelled
    }

    public mutating func fail(_ message: String, run: Int) {
        if isCurrent(run) { state = .failed(message) }
    }

    public mutating func stop() {
        if isRunning { state = .stopped }
    }

    public mutating func reset() {
        id += 1
        examined = 0
        state = .idle
    }
}

/// Lets a progress update through at most once per interval, so a fast run cannot flood the
/// screen with redraws.
public final class Throttle: @unchecked Sendable {
    private let interval: TimeInterval
    private let lock = NSLock()
    private var last: Date?

    public init(interval: TimeInterval = 0.1) { self.interval = interval }

    public func allows(at now: Date = Date()) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if let last, now.timeIntervalSince(last) < interval { return false }
        last = now
        return true
    }
}

/// The ticked items with their totals kept up to date, so drawing the screen does not add up
/// the whole list.
public struct ItemSelection: Sendable, Equatable {
    public private(set) var ids: Set<UUID> = []
    public private(set) var bytes: Int64 = 0
    /// Ticked items that sit in the Trash, which cleaning deletes for good.
    public private(set) var trashCount = 0
    /// Ticked items that iCloud also holds, by name, for the confirmation.
    private var synced: [UUID: String] = [:]
    public var syncedNames: [String] { synced.values.sorted() }
    private var apps = 0
    /// Return must not confirm a clean that deletes for good, reaches other devices or takes an app.
    public var cancelIsDefault: Bool { trashCount > 0 || apps > 0 || !synced.isEmpty }

    public init() {}
    public init(_ items: some Sequence<Item>) {
        for item in items { set(item, to: true) }
    }

    public var count: Int { ids.count }
    public var isEmpty: Bool { ids.isEmpty }
    public func contains(_ id: UUID) -> Bool { ids.contains(id) }

    /// An item that may not be cleaned cannot be ticked.
    public mutating func set(_ item: Item, to selected: Bool) {
        let sign: Int
        if selected {
            guard item.isSelectable, ids.insert(item.id).inserted else { return }
            sign = 1
        } else {
            guard ids.remove(item.id) != nil else { return }
            sign = -1
        }
        bytes += Int64(sign) * item.bytes
        if item.category == .trash { trashCount += sign }
        if item.path.hasSuffix(".app") { apps += sign }
        if item.removesEverywhere { synced[item.id] = selected ? item.displayName : nil }
    }
}

/// What a row may show as its picture. An app's icon reads as proof of who owns something, so it
/// is used only for an exact bundle identifier, never for a likeness of names.
public enum IconChoice: Sendable, Equatable {
    case app(String)
    /// Left behind by an app that is no longer installed.
    case removedApp
    case file
    case folder

    public static func choose(category: SweepCategory, attribution: Attribution?, bundleID: String?,
                              isDirectory: Bool, appInstalled: Bool) -> IconChoice {
        // An installer is often named after an app. It is not that app.
        if category != .staleInstallers, attribution == .exactBundleID, let bundleID {
            if appInstalled { return .app(bundleID) }
            if category == .appLeftovers { return .removedApp }
        }
        return isDirectory ? .folder : .file
    }
}

/// Which files may be opened for a preview or a thumbnail. Both read the file, so anything
/// doubtful is refused: folders and packages, links, installers, cloud-only files (reading one
/// downloads it), other disks, and anything the malware check flagged or holds.
public struct PreviewPolicy: Sendable {
    private let excluded: [String]
    private let device: Int32?
    /// Injected in tests: a cloud-only file cannot be made on a test disk.
    private let meta: @Sendable (String) -> FS.Meta?

    /// `sweepData` holds quarantined files, so nothing inside it is opened.
    public init(home: String = NSHomeDirectory(), excluded: [String], sweepData: String? = nil,
                meta: @escaping @Sendable (String) -> FS.Meta? = { FS.meta($0) }) {
        self.meta = meta
        self.excluded = (excluded + [sweepData ?? HistoryStore.defaultDirectory.path]).map { FS.normalize($0) }
        device = FS.meta(FS.normalize(home))?.deviceID
    }

    public func allows(_ path: String, risk: Risk = .safe) -> Bool {
        guard risk != .protected, risk != .unknown,
              !["dmg", "pkg", "mpkg", "iso"].contains((path as NSString).pathExtension.lowercased()),
              let meta = meta(path), !meta.isDirectory, !meta.isSymlink, !meta.isCloudOnly,
              meta.deviceID == device, access(path, R_OK) == 0
        else { return false }
        let resolved = FS.normalize(path)
        return !excluded.contains { resolved == $0 || FS.isDescendant(resolved, of: $0) }
    }
}

/// Something the user has to hear about: what failed, and what to do next.
public enum Problem: Sendable, Equatable, CaseIterable {
    case scanNotStarted
    case settingsNotSaved
    case protectedListNotSaved
    case historyNotSaved

    public var title: String {
        switch self {
        case .scanNotStarted: "The scan did not start"
        case .settingsNotSaved: "Your settings were not saved"
        case .protectedListNotSaved: "The protected list was not saved"
        case .historyNotSaved: "This cleanup is not in History yet"
        }
    }

    public var message: String {
        switch self {
        case .scanNotStarted:
            "An earlier scan was still running. Wait a moment, then press Scan again."
        case .settingsNotSaved:
            "Check that your disk has free space and that you can write to ~/Library/Application Support/Sweep, then change the setting again."
        case .protectedListNotSaved:
            "Cleaning stays off. Check that you can write to ~/Library/Application Support/Sweep, then press This List Is Right again."
        case .historyNotSaved:
            "Sweep could not write its history file. Free some disk space, then quit and reopen Sweep: it adds the cleanup back from its journal."
        }
    }
}

/// How a category's list is ordered and searched. It only changes what is on screen.
public enum ItemOrder: String, Sendable, CaseIterable, Identifiable {
    case suggested, largest, name, newest

    public var id: Self { self }
    public var title: String {
        switch self {
        case .suggested: "Suggested"
        case .largest: "Largest first"
        case .name: "Name"
        case .newest: "Newest first"
        }
    }

    public func arrange(_ items: [Item], search: String = "") -> [Item] {
        let found = search.isEmpty ? items : items.filter {
            $0.displayName.localizedCaseInsensitiveContains(search) || $0.path.localizedCaseInsensitiveContains(search)
        }
        switch self {
        case .suggested: return found
        case .largest: return found.sorted { $0.bytes > $1.bytes }
        case .name: return found.sorted { $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending }
        case .newest: return found.sorted { $0.modified > $1.modified }
        }
    }
}
