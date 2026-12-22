import Foundation

// MARK: - Categories

/// A user-facing grouping of cleanup findings. Each category is owned by exactly one scanner.
public enum SweepCategory: String, Codable, Sendable, CaseIterable, Hashable {
    case userCaches
    case userLogs
    case trash
    case developerJunk
    case staleInstallers
    case appLeftovers
    case largeOldFiles
    case screenRecordings

    public var title: String {
        switch self {
        case .userCaches: "App Caches"
        case .userLogs: "Log Files"
        case .trash: "Trash"
        case .developerJunk: "Developer Junk"
        case .staleInstallers: "Old Installers"
        case .appLeftovers: "Leftovers From Removed Apps"
        case .largeOldFiles: "Large & Unopened Files"
        case .screenRecordings: "Screenshots & Screen Recordings"
        }
    }

    /// Plain-language statement of what removing items in this category does.
    /// Deliberately neutral: no urgency, no "your Mac is at risk" framing.
    /// (Vault: Improvement Opportunities #3, MacKeeper cautionary case.)
    public var consequence: String {
        switch self {
        case .userCaches:
            "Apps rebuild these automatically. The first launch after cleaning may be slightly slower."
        case .userLogs:
            "Diagnostic records of past activity. Removing them only affects troubleshooting old issues."
        case .trash:
            "Items you already moved to the Trash. Emptying it is permanent."
        case .developerJunk:
            "Build products and dependency caches. Tools re-download or rebuild them on the next build."
        case .staleInstallers:
            "Installer files kept after the software was installed. The installed app is unaffected."
        case .appLeftovers:
            "Support files whose owning app Sweep could not find. Some hold your own data, which reinstalling does not bring back."
        case .largeOldFiles:
            "Your own files. Nothing here is selected for you. Review each one."
        case .screenRecordings:
            "Screenshots and screen recordings you captured. They are not backed up anywhere by Sweep."
        }
    }
}

// MARK: - Risk

/// Safety classification assigned by `SafetyEngine`. The pipeline never deletes anything
/// that is not `.safe`, and never auto-selects anything that is not `.safe`.
/// (Vault: Safety Architecture 3-tier model.)
public enum Risk: String, Codable, Sendable, Comparable {
    /// Well-understood, regenerable, and clear of every protection rule. Eligible for auto-selection.
    case safe
    /// Removable but consequential or ambiguous. Shown, never auto-selected.
    case review
    /// Not classifiable with confidence. Shown, never auto-selected, never auto-deleted.
    case unknown
    /// Refused outright. Never offered for deletion.
    case protected

    private var order: Int {
        switch self { case .safe: 0; case .review: 1; case .unknown: 2; case .protected: 3 }
    }
    public static func < (a: Risk, b: Risk) -> Bool { a.order < b.order }
}

/// Why the safety engine reached its verdict. Surfaced verbatim in the UI so the
/// classification is never a black box. (Vault: Cleanup System Pipeline, disclosure opportunity.)
public struct Rationale: Codable, Sendable, Hashable {
    public let rule: String
    public let detail: String
    public init(rule: String, detail: String) {
        self.rule = rule
        self.detail = detail
    }

    public static let syncedRule = "Synced with iCloud"
}

// MARK: - Items

/// One discovered cleanup candidate, plus everything needed to re-validate it at delete time.
public struct Item: Codable, Sendable, Identifiable, Hashable {
    public let id: UUID
    public let category: SweepCategory
    /// Fully resolved, symlink-free path. Always absolute.
    public let path: String
    public let displayName: String
    public let bytes: Int64
    /// Newest modification date anywhere in the item (a directory reports its newest descendant).
    public let modified: Date
    /// Number of files the item covers (1 for a plain file).
    public let fileCount: Int
    public let risk: Risk
    /// How well-evidenced the verdict is. `.safe` always implies at least `.medium`.
    public let confidence: Confidence
    /// Everything macOS could tell us about whether this is actually used.
    public let evidence: UsageEvidence?
    public let rationale: [Rationale]
    /// True when the recommendation engine pre-selected this for the user.
    public let autoSelected: Bool
    /// Bundle identifier this item was attributed to, when attribution succeeded.
    public let owningBundleID: String?
    /// How confidently the item was attributed to an app. Nil when attribution does not apply.
    public let attribution: Attribution?
    /// What the scan's size walk saw, so the cleanup can tell whether the tree is still the same.
    public let measured: Measurement?
    /// Shown with its size and how to deal with it. Sweep never removes it.
    public let displayOnly: Bool?

    public struct Measurement: Codable, Sendable, Hashable {
        public let fileCount: Int
        public let bytes: Int64
        public let newest: Date
        public let identity: FS.FileIdentity?
        public let incomplete: FS.Incomplete?
        public init(_ walk: FS.Aggregate) {
            fileCount = walk.fileCount
            bytes = walk.bytes
            newest = walk.newestModification
            identity = walk.identity
            incomplete = walk.incomplete
        }
    }

    public init(
        id: UUID = UUID(),
        category: SweepCategory,
        path: String,
        displayName: String,
        bytes: Int64,
        modified: Date,
        fileCount: Int = 1,
        risk: Risk,
        confidence: Confidence = .medium,
        evidence: UsageEvidence? = nil,
        rationale: [Rationale],
        autoSelected: Bool = false,
        owningBundleID: String? = nil,
        attribution: Attribution? = nil,
        measured: Measurement? = nil,
        displayOnly: Bool? = nil
    ) {
        self.id = id
        self.category = category
        self.path = path
        self.displayName = displayName
        self.bytes = bytes
        self.modified = modified
        self.fileCount = fileCount
        self.risk = risk
        self.confidence = confidence
        self.evidence = evidence
        self.rationale = rationale
        self.autoSelected = autoSelected
        self.owningBundleID = owningBundleID
        self.attribution = attribution
        self.measured = measured
        self.displayOnly = displayOnly
    }

    /// The scan found this in iCloud, so removing it removes it on every device.
    public var removesEverywhere: Bool { rationale.contains { $0.rule == Rationale.syncedRule } }

    /// Whether the user may tick this at all. The executor refuses the same, so ticking one could
    /// only ever produce a total that is never cleaned.
    public var isSelectable: Bool { risk != .protected && risk != .unknown && displayOnly != true }

    public func with(risk: Risk, rationale: [Rationale], autoSelected: Bool) -> Item {
        Item(id: id, category: category, path: path, displayName: displayName, bytes: bytes,
             modified: modified, fileCount: fileCount, risk: risk, confidence: confidence,
             evidence: evidence, rationale: rationale,
             autoSelected: autoSelected, owningBundleID: owningBundleID, attribution: attribution,
             measured: measured, displayOnly: displayOnly)
    }
}

/// Confidence tier for associating a file with an application.
/// Disclosed to the user rather than hidden. (Vault: Architecture Proposal decision #4.)
public enum Attribution: String, Codable, Sendable, Comparable {
    /// Directory name is an exact bundle identifier of an app that exists (or existed) on this Mac.
    case exactBundleID
    /// Path sits under a documented per-app convention (Containers, Application Support/<name>).
    case pathConvention
    /// Name resemblance only. Lowest confidence. Never sufficient for auto-selection on its own.
    case nameHeuristic

    private var order: Int {
        switch self { case .exactBundleID: 0; case .pathConvention: 1; case .nameHeuristic: 2 }
    }
    public static func < (a: Attribution, b: Attribution) -> Bool { a.order < b.order }
}

// MARK: - Scan results

public struct CategoryResult: Sendable, Identifiable {
    public var id: SweepCategory { category }
    public let category: SweepCategory
    public var items: [Item]
    /// Locations skipped and why. Permission denials, vanished paths, unreadable directories.
    public var skipped: [SkipRecord]
    public var failure: ScanFailure?
    /// Top-level locations this category owns that could not be opened at all.
    ///
    /// Kept separate from `skipped` because it changes what an empty result *means*: with an
    /// unreadable root, "no items" means "Sweep could not look", which must never be shown to
    /// the user as "nothing found".
    public var unreadableRoots: [String]
    /// Found but deliberately not offered: Apple's own caches, and files that are not the user's.
    public var hiddenCount = 0
    public var hiddenBytes: Int64 = 0
    /// Each thing that was left out, in use or protected, for the counts that open into a list.
    public var leftOut: [LeftOut] = []

    public init(category: SweepCategory, items: [Item] = [], skipped: [SkipRecord] = [],
                failure: ScanFailure? = nil, unreadableRoots: [String] = []) {
        self.category = category
        self.items = items
        self.skipped = skipped
        self.failure = failure
        self.unreadableRoots = unreadableRoots
    }

    /// True when Sweep genuinely looked and there was nothing there: as opposed to being
    /// unable to look.
    public var isTrulyEmpty: Bool { items.isEmpty && unreadableRoots.isEmpty && failure == nil }
    public var wasBlocked: Bool { !unreadableRoots.isEmpty }

    /// What could be cleaned, so rows that are only shown do not count.
    public var totalBytes: Int64 { items.reduce(0) { $0 + ($1.isSelectable ? $1.bytes : 0) } }
    public var selectedBytes: Int64 { items.filter(\.autoSelected).reduce(0) { $0 + $1.bytes } }

    /// "N in use: quit the app and scan again."
    public var inUse: [LeftOut] { leftOut.filter { $0.reason == .inUse } }
    /// "N protected". `hiddenCount` also counts the ones too small or empty to list.
    public var protectedItems: [LeftOut] { leftOut.filter(\.isProtected) }
}

/// Something a scan found and will not offer. Never selectable, and in no total.
public struct LeftOut: Sendable, Hashable, Identifiable {
    public var id: String { path }
    public let path: String
    public let bytes: Int64
    public let reason: SafetyEngine.Refusal
    /// The app to quit, when the reason is `.inUse` and Sweep knows it.
    public let app: String?
    public var isProtected: Bool { reason != .inUse && reason != .cloudNotReady }
    public init(path: String, bytes: Int64, reason: SafetyEngine.Refusal, app: String? = nil) {
        self.path = path
        self.bytes = bytes
        self.reason = reason
        self.app = app
    }
}

public struct SkipRecord: Sendable, Codable, Hashable, Error {
    public enum Reason: String, Codable, Sendable {
        case permissionDenied
        case vanished
        case unreadable
        case notPermittedNeedsFullDiskAccess
        case crossedVolume
        case symlink
        case depthLimit
        case budgetExceeded
        /// Stored in iCloud or another provider only. Reading it would download it.
        case cloudOnly
    }
    public let path: String
    public let reason: Reason
    public init(path: String, reason: Reason) {
        self.path = path
        self.reason = reason
    }
}

/// A scanner failing is isolated: the orchestrator records it and keeps the other results.
public struct ScanFailure: Sendable, Codable, Hashable {
    public let message: String
    public init(_ message: String) { self.message = message }
}

public struct ScanReport: Sendable {
    public var categories: [CategoryResult]
    public let started: Date
    public let finished: Date
    public let cancelled: Bool
    /// True when at least one location was refused for lack of Full Disk Access.
    public let limitedByPermissions: Bool

    public init(categories: [CategoryResult], started: Date, finished: Date, cancelled: Bool, limitedByPermissions: Bool) {
        self.categories = categories
        self.started = started
        self.finished = finished
        self.cancelled = cancelled
        self.limitedByPermissions = limitedByPermissions
    }

    public var hiddenCount: Int { categories.reduce(0) { $0 + $1.hiddenCount } }
    public var hiddenBytes: Int64 { categories.reduce(0) { $0 + $1.hiddenBytes } }
    public var allItems: [Item] { categories.flatMap(\.items) }
    /// Once per path, since several scanners read the same folders.
    public var leftOut: [LeftOut] {
        var seen = Set<String>()
        return categories.flatMap(\.leftOut).filter { seen.insert($0.path).inserted }
    }
    public var inUse: [LeftOut] { leftOut.filter { $0.reason == .inUse } }
    public var protectedItems: [LeftOut] { leftOut.filter(\.isProtected) }
    public var totalBytes: Int64 { categories.reduce(0) { $0 + $1.totalBytes } }
    public var recommendedBytes: Int64 { categories.reduce(0) { $0 + $1.selectedBytes } }
    public var partial: Bool { cancelled || categories.contains { $0.failure != nil } }
}

// MARK: - Cleanup results

public struct ItemOutcome: Sendable, Codable, Hashable, Identifiable {
    public enum Status: String, Codable, Sendable {
        case trashed
        case deleted
        /// Refused at delete time because re-validation failed. Always carries a reason.
        case skipped
        case failed
        /// Written by a newer version of Sweep. Never counted as a success or as recoverable.
        case unrecognised

        /// A newer version's status must not make this version drop the whole history file,
        /// which matters because an update can be rolled back.
        public init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Status(rawValue: raw) ?? .unrecognised
        }
    }
    public var id: String { path }
    public let path: String
    public let displayName: String
    /// Nil only when the record came from a version of Sweep with a category this one lacks.
    public let category: SweepCategory?
    public let bytes: Int64
    public let status: Status
    /// Human-readable reason. Required for `.skipped` and `.failed`.
    /// (Vault: Improvement Opportunities #5. Report skipped/failed with a specific reason.)
    public let reason: String?
    /// Where the item now lives in the Trash, when recoverable.
    public let trashPath: String?
    /// Set when the item was left alone because something is using it: a bundle identifier or
    /// process name, for "Quit X to clean this".
    public let inUseBy: String?
    /// The file number of what was moved, so Put Back cannot return something else by mistake.
    public let identity: FS.FileIdentity?

    public var categoryTitle: String { category?.title ?? "Other" }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        path = try c.decode(String.self, forKey: .path)
        displayName = try c.decode(String.self, forKey: .displayName)
        category = try c.decodeIfPresent(String.self, forKey: .category).flatMap(SweepCategory.init(rawValue:))
        bytes = try c.decode(Int64.self, forKey: .bytes)
        status = try c.decode(Status.self, forKey: .status)
        reason = try c.decodeIfPresent(String.self, forKey: .reason)
        trashPath = try c.decodeIfPresent(String.self, forKey: .trashPath)
        inUseBy = try c.decodeIfPresent(String.self, forKey: .inUseBy)
        identity = try c.decodeIfPresent(FS.FileIdentity.self, forKey: .identity)
    }

    public init(path: String, displayName: String, category: SweepCategory?, bytes: Int64,
                status: Status, reason: String? = nil, trashPath: String? = nil, inUseBy: String? = nil,
                identity: FS.FileIdentity? = nil) {
        self.path = path
        self.displayName = displayName
        self.category = category
        self.bytes = bytes
        self.status = status
        self.reason = reason
        self.trashPath = trashPath
        self.inUseBy = inUseBy
        self.identity = identity
    }
}

public struct CleanupReport: Sendable, Codable, Hashable, Identifiable {
    public let id: UUID
    public let started: Date
    public let finished: Date
    public var outcomes: [ItemOutcome]
    /// Bytes confirmed gone for good by the verification pass: not the bytes we hoped to free.
    /// Records written before 1.3 also counted what was only moved; read `freedBytes` instead.
    public var verifiedBytesFreed: Int64
    public let cancelled: Bool
    /// Bytes now in the Trash, which emptying it would free. Nil in records from before 1.3.
    public var bytesMovedToTrash: Int64?
    /// Clones or snapshots may hold some of these blocks, so say "up to".
    public var sizeIsUpperBound: Bool?

    public init(id: UUID = UUID(), started: Date, finished: Date, outcomes: [ItemOutcome],
                verifiedBytesFreed: Int64, cancelled: Bool,
                bytesMovedToTrash: Int64? = nil, sizeIsUpperBound: Bool? = nil) {
        self.id = id
        self.started = started
        self.finished = finished
        self.outcomes = outcomes
        self.verifiedBytesFreed = verifiedBytesFreed
        self.cancelled = cancelled
        self.bytesMovedToTrash = bytesMovedToTrash
        self.sizeIsUpperBound = sizeIsUpperBound
    }

    /// Space actually given back.
    public var freedBytes: Int64 {
        bytesMovedToTrash == nil ? bytes(.deleted) : verifiedBytesFreed
    }
    /// Space that is still taken until the Trash is emptied.
    public var movedToTrashBytes: Int64 { bytesMovedToTrash ?? bytes(.trashed) }
    private func bytes(_ status: ItemOutcome.Status) -> Int64 {
        outcomes.reduce(0) { $0 + ($1.status == status ? $1.bytes : 0) }
    }

    public var succeeded: [ItemOutcome] { outcomes.filter { $0.status == .trashed || $0.status == .deleted } }
    public var problems: [ItemOutcome] { outcomes.filter { $0.status == .skipped || $0.status == .failed } }
    public var recoverable: Bool { succeeded.contains { $0.trashPath != nil } }
}

// MARK: - Progress

public enum ScanEvent: Sendable {
    case started(SweepCategory)
    case progress(SweepCategory, scannedPaths: Int)
    case finished(CategoryResult)
}

public enum CleanupEvent: Sendable {
    case progress(completed: Int, total: Int, current: String)
    case finished(CleanupReport)
}
