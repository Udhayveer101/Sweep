import Foundation

/// Performs deletions. Every item is re-validated immediately before it is touched, every
/// failure is isolated, and every outcome is verified afterwards rather than assumed.
public struct CleanupExecutor: Sendable {
    public let safety: SafetyEngine
    let disposal: Disposal
    let journal: CleanupJournal
    /// Longest the look through one item may take. Running out skips the item.
    var recheckSeconds: TimeInterval = 30
    /// What is in use right now. The public initialiser asks the system; tests inject.
    var processes: @Sendable () -> ProcessSnapshot = { ProcessSnapshot(processes: []) }
    /// Test hook: runs after every check has passed, just before the last look at the item.
    var beforeMove: @Sendable (String) throws -> Void = { _ in }
    /// Replaces the path check for the uninstaller's narrow exceptions.
    var gate: (@Sendable (Item, RunningApps) -> SafetyEngine.Refusal?)?
    /// The uninstaller's first item is the app: nothing else goes unless it did.
    var firstDecides = false
    /// Whether deleting a path would delete it from the user's other devices too.
    var isSynced: @Sendable (String) -> Bool = {
        // A state that cannot be read counts as synced: this guards the only permanent delete.
        // A local file answers nil to the iCloud key, so a second key tells that from a failed read.
        let values = try? URL(fileURLWithPath: $0).resourceValues(forKeys: [.isUbiquitousItemKey, .isDirectoryKey])
        guard values?.isDirectory != nil else { return true }
        return values?.isUbiquitousItem == true
    }

    public init(safety: SafetyEngine, journal: CleanupJournal) {
        self.init(safety: safety, disposal: .system, journal: journal)
        processes = { ProcessSnapshot.current() }
    }

    /// Tests inject a disposal so a fixture never lands in the real Trash.
    init(safety: SafetyEngine, disposal: Disposal, journal: CleanupJournal) {
        self.safety = safety
        self.disposal = disposal
        self.journal = journal
    }

    /// The only two ways Sweep makes something go away.
    struct Disposal: Sendable {
        /// Moves the path to the Trash and returns where it went.
        var trash: @Sendable (String) throws -> String?
        /// Deletes for good. Reached only through `isPermanent`.
        var remove: @Sendable (String) throws -> Void

        static let system = Disposal(
            trash: { path in
                var resulting: NSURL?
                try FileManager.default.trashItem(at: URL(fileURLWithPath: path), resultingItemURL: &resulting)
                return (resulting as URL?)?.path
            },
            remove: { try FileManager.default.removeItem(atPath: $0) })
    }

    /// Whether removing this item deletes it for good. True only for something that already sits
    /// in the user's own Trash, because "empty the Trash" has no other meaning. The location is
    /// checked as well as the category, so a mislabelled item can only ever be trashed.
    func isPermanent(_ item: Item) -> Bool {
        item.category == .trash && FS.isDescendant(FS.lexical(item.path), of: safety.home + "/.Trash")
    }

    /// The outcome of looking at an item again, immediately before it is touched.
    enum Check {
        case ready(FS.Aggregate, SharedSpace)
        case blocked(String, inUseBy: String? = nil)
    }

    /// Re-checks everything that could have changed between the scan and now.
    /// This is the TOCTOU gate: the scan's verdict is treated as a proposal, never as permission.
    func revalidate(_ item: Item, runningApps: RunningApps) -> Check {
        // Not `eligibility`: it walks the folder too, and the walk below refuses all it would.
        // The two exceptions never meet: the uninstaller's gate decides alone when it is set.
        let refused: SafetyEngine.Refusal?
        if let gate {
            refused = gate(item, runningApps)
        } else {
            // The one Group Containers folder with a rule of its own; every other path is judged as ever.
            let ruled = safety.groupContainerEligibility(
                of: item.path, allowList: GroupContainerRule.officeCaches, runningApps: runningApps)
            refused = ruled == .notAllowListed
                ? safety.pathRefusal(of: item.path, runningApps: runningApps) : ruled
        }
        if let refusal = refused {
            return .blocked(refusal.rawValue,
                            inUseBy: refusal == .inUse ? Self.runningBundle(item, runningApps) : nil)
        }
        guard let meta = FS.meta(item.path) else { return .blocked(SafetyEngine.Refusal.notFound.rawValue) }
        if meta.isSymlink { return .blocked(SafetyEngine.Refusal.containsSymlink.rawValue) }
        if meta.isLocked || meta.isRestricted { return .blocked("It is locked, so it was left alone.") }

        // Before the walk that decides, so nothing slow sits between that walk and the move.
        let shared = SharedSpace.measure(item.path, seconds: recheckSeconds)

        // The whole tree, with no cap on depth or files: whatever is not looked at here would
        // be removed unseen. Only time is capped, and running out leaves the item alone.
        let walk = FS.aggregate(item.path, limits: FS.WalkLimits(
            maxDepth: .max, maxEntries: .max, maxSeconds: recheckSeconds), watch: recheckWatch)
        if let found = walk.protectedInside { return .blocked("It contains something Sweep never removes: \(found)") }
        if let reason = unseen(walk) { return .blocked(reason) }
        if walk.containsLocked { return .blocked("Something inside it is locked, so it was left alone.") }

        let changed = Check.blocked(SafetyEngine.Refusal.changed.rawValue)
        guard let scanned = item.measured else {
            return walk.newestModification > item.modified.addingTimeInterval(1) ? changed : .ready(walk, shared)
        }
        if scanned.incomplete != nil {
            return .blocked("The scan could not see all of it, so Sweep cannot tell whether it changed.")
        }
        guard walk.fileCount == scanned.fileCount, walk.bytes == scanned.bytes,
              walk.newestModification == scanned.newest, walk.identity == scanned.identity
        else { return changed }
        return .ready(walk, shared)
    }

    /// Why a walk cannot be trusted to have seen everything, or nil when it did.
    private func unseen(_ walk: FS.Aggregate) -> String? {
        switch walk.incomplete {
        case .timedOut:
            return "It holds too many files to look through within \(Int(recheckSeconds)) seconds, so it was left alone."
        case .cancelled:
            return "The cleanup was stopped before Sweep finished looking through it."
        case .unreadable:
            return "Part of it could not be read, so Sweep cannot tell what is inside."
        case .tooManyFiles, .tooDeep:
            return "Sweep could not look through all of it."
        case nil:
            break
        }
        // Not every unseen part marks the walk incomplete.
        if walk.skipped.contains(where: { $0.reason == .cloudOnly }) {
            return "Part of it is only in iCloud, so Sweep could not look through it."
        }
        if walk.skipped.contains(where: { $0.reason == .crossedVolume }) {
            return "It has another disk mounted inside it."
        }
        if !walk.skipped.isEmpty { return SafetyEngine.Refusal.changed.rawValue }
        return walk.identity == nil ? SafetyEngine.Refusal.notFound.rawValue : nil
    }

    /// Executes the given items. Cancellation stops before the next item; anything already
    /// removed stays removed and is reported truthfully in the partial report.
    public func run(items: [Item],
                    runningApps: RunningApps = .none,
                    onEvent: @Sendable (CleanupEvent) -> Void = { _ in }) -> CleanupReport {
        let started = Date()
        var outcomes: [ItemOutcome] = []
        var verified: Int64 = 0
        var moved: Int64 = 0
        var upTo = false
        var linked: [FS.FileIdentity: SharedSpace.Linked] = [:]
        var anyTrashed: Set<FS.FileIdentity> = []
        var cancelled = false
        let run = UUID()
        let writer = journal.writer()
        var snapshot: (value: ProcessSnapshot, taken: Date)?

        for (index, item) in items.enumerated() {
            if Task.isCancelled { cancelled = true; break }
            onEvent(.progress(completed: index, total: items.count, current: item.displayName))

            if firstDecides, index > 0, outcomes.first?.status != .trashed {
                outcomes.append(ItemOutcome(
                    path: item.path, displayName: item.displayName, category: item.category,
                    bytes: item.bytes, status: .skipped, reason: "The app was not moved, so its files stayed."))
                continue
            }
            if item.displayOnly == true {
                outcomes.append(ItemOutcome(
                    path: item.path, displayName: item.displayName, category: item.category,
                    bytes: item.bytes, status: .skipped,
                    reason: "Sweep only shows this. It never removes it."))
                continue
            }
            if item.risk == .protected || item.risk == .unknown {
                outcomes.append(ItemOutcome(
                    path: item.path, displayName: item.displayName, category: item.category,
                    bytes: item.bytes, status: .skipped,
                    reason: "Sweep does not delete items classified as \(item.risk.rawValue)."))
                continue
            }
            var check = revalidate(item, runningApps: runningApps)
            // Stopped while this one was being looked at.
            if Task.isCancelled { cancelled = true; break }
            // Deleting a synced file for good deletes it everywhere. A cloud-only file inside
            // means something here is synced, even when the folder itself does not say so.
            if case .ready(let walk, _) = check, isPermanent(item), walk.cloudOnlyCount > 0 || isSynced(item.path) {
                check = .blocked("It is synced with iCloud or another service, so deleting it would delete it on every device. Empty it in Finder if that is what you want.")
            }
            if case .ready = check {
                // Refreshed as the run goes on: something may have opened a file since it began.
                if snapshot.map({ -$0.taken.timeIntervalSinceNow > 1 }) ?? true {
                    snapshot = (processes(), Date())
                }
                switch snapshot?.value.use(of: item, runningApps: runningApps) ?? .free {
                case .free: break
                case .inUse(let who):
                    check = .blocked("In use by \(who), so it was left alone.", inUseBy: who)
                case .unknown(let who):
                    check = .blocked("Sweep could not check whether \(who) is using it, so it was left alone.")
                }
            }
            let walk: FS.Aggregate
            let shared: SharedSpace
            switch check {
            case .ready(let seen, let space):
                (walk, shared) = (seen, space)
            case .blocked(let reason, let inUseBy):
                outcomes.append(ItemOutcome(
                    path: item.path, displayName: item.displayName, category: item.category,
                    bytes: item.bytes, status: .skipped, reason: reason, inUseBy: inUseBy))
                continue
            }

            let permanent = isPermanent(item)
            var entry = CleanupJournal.Entry(
                step: .moving, run: run, path: item.path, displayName: item.displayName,
                category: item.category.rawValue, bytes: walk.bytes, identity: walk.identity,
                permanent: permanent)
            // No record, no move: without one a crash would lose where this went.
            guard writer?.append(entry) == true else {
                outcomes.append(ItemOutcome(
                    path: item.path, displayName: item.displayName, category: item.category,
                    bytes: item.bytes, status: .skipped,
                    reason: "Sweep could not write down what it was about to move, so it left this alone."))
                continue
            }
            func finish(_ step: CleanupJournal.Entry.Step, trashPath: String? = nil) {
                entry.step = step
                entry.trashPath = trashPath
                entry.time = Date()
                _ = writer?.append(entry)
            }
            do {
                var trashPath: String?
                try beforeMove(item.path)
                // The path may now name something else than what was looked at above.
                guard FS.meta(item.path).map(FS.FileIdentity.init) == walk.identity else {
                    outcomes.append(ItemOutcome(
                        path: item.path, displayName: item.displayName, category: item.category,
                        bytes: item.bytes, status: .skipped,
                        reason: "It was replaced while Sweep was about to remove it."))
                    finish(.abandoned)
                    continue
                }
                if permanent {
                    try disposal.remove(item.path)
                } else {
                    trashPath = try disposal.trash(item.path)
                }
                // Verify rather than assume. A "successful" call that left the path in place
                // must not be reported as freed space.
                // Only the same file still there is a failure: an app may already have made a new one.
                if FS.meta(item.path).map(FS.FileIdentity.init) == walk.identity {
                    finish(.abandoned)
                    outcomes.append(ItemOutcome(
                        path: item.path, displayName: item.displayName, category: item.category,
                        bytes: item.bytes, status: .failed,
                        reason: "The system reported success but the item is still on disk."))
                } else {
                    if permanent { verified += walk.bytes } else { moved += walk.bytes }
                    upTo = upTo || shared.mayShareBlocks
                    for (file, found) in shared.linked where found.seen < found.names {
                        linked[file, default: .init(names: found.names, bytes: found.bytes)].seen += found.seen
                        if !permanent { anyTrashed.insert(file) }
                    }
                    finish(.moved, trashPath: trashPath)
                    outcomes.append(ItemOutcome(
                        path: item.path, displayName: item.displayName, category: item.category,
                        bytes: walk.bytes, status: permanent ? .deleted : .trashed,
                        reason: nil, trashPath: trashPath, identity: walk.identity))
                }
            } catch {
                finish(.abandoned)
                outcomes.append(ItemOutcome(
                    path: item.path, displayName: item.displayName, category: item.category,
                    bytes: item.bytes, status: .failed, reason: Self.explain(error)))
            }
        }

        moved += SharedSpace.freedTogether(linked.filter { anyTrashed.contains($0.key) })
        verified += SharedSpace.freedTogether(linked.filter { !anyTrashed.contains($0.key) })
        let report = CleanupReport(id: run, started: started, finished: Date(), outcomes: outcomes,
                                   verifiedBytesFreed: verified, cancelled: cancelled,
                                   bytesMovedToTrash: moved, sizeIsUpperBound: upTo)
        onEvent(.finished(report))
        return report
    }

    /// Turns a Cocoa error into something a person can act on.
    static func explain(_ error: Error) -> String {
        let ns = error as NSError
        switch ns.code {
        case NSFileWriteNoPermissionError, NSFileReadNoPermissionError, Int(EACCES), Int(EPERM):
            return "Permission denied. Granting Sweep Full Disk Access in System Settings › Privacy & Security usually resolves this."
        case NSFileNoSuchFileError, Int(ENOENT):
            return "Already gone. Something else removed it first."
        case Int(EBUSY):
            return "In use by another process."
        case NSFileWriteOutOfSpaceError:
            return "The volume ran out of space while moving this to the Trash."
        case NSFileWriteVolumeReadOnlyError:
            return "The volume is read-only."
        default:
            return ns.localizedDescription
        }
    }
}

/// Restores items from the Trash, straight after a cleanup or later from the history.
/// (Vault: Improvement Opportunities #2. The highest-value, lowest-risk addition identified.)
public struct Restorer: Sendable {
    public init() {}

    public struct Result: Sendable {
        public var restored: [String] = []
        public var failed: [(path: String, reason: String)] = []
    }

    /// Whether Put Back has anything to work with: the item is still where the cleanup put it.
    public func canRestore(_ outcome: ItemOutcome) -> Bool {
        guard outcome.status == .trashed, let trashPath = outcome.trashPath,
              let meta = FS.meta(trashPath) else { return false }
        return outcome.identity == nil || outcome.identity == FS.FileIdentity(meta)
    }

    public func restore(_ report: CleanupReport) async -> Result {
        await restore(report.outcomes)
    }

    /// Runs off the caller's actor. Never replaces anything that is already there.
    public func restore(_ outcomes: [ItemOutcome]) async -> Result {
        await Task.detached(priority: .userInitiated) { move(outcomes) }.value
    }

    private func move(_ outcomes: [ItemOutcome]) -> Result {
        var out = Result()
        for outcome in outcomes where outcome.status == .trashed {
            func fail(_ reason: String) { out.failed.append((outcome.path, reason)) }
            guard let trashPath = outcome.trashPath else {
                fail("Sweep did not record where this went in the Trash.")
                continue
            }
            guard canRestore(outcome) else {
                fail("No longer in the Trash.")
                continue
            }
            let parent = (outcome.path as NSString).deletingLastPathComponent
            guard FS.normalize(parent) == FS.lexical(parent) else {
                fail("The folder it came from is now a link to somewhere else.")
                continue
            }
            try? FileManager.default.createDirectory(atPath: parent, withIntermediateDirectories: true)
            // One step that fails if anything is in the way, unlike looking first and then moving.
            if renamex_np(trashPath, outcome.path, UInt32(RENAME_EXCL)) == 0 {
                out.restored.append(outcome.path)
            } else if errno == EEXIST {
                fail("Something already exists at the original location.")
            } else {
                fail(CleanupExecutor.explain(NSError(domain: NSPOSIXErrorDomain, code: Int(errno))))
            }
        }
        return out
    }
}
