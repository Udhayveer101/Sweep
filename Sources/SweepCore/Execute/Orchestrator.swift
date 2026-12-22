import Foundation

/// Runs the scanners concurrently, isolates their failures, and streams progress.
///
/// Concurrency is capped rather than unbounded: these scanners are disk-bound, and running
/// eight full-tree walks at once makes the whole scan slower, not faster. The cap is also what
/// keeps memory flat on a large home folder.
public actor ScanOrchestrator {
    public enum State: Sendable, Equatable {
        case idle
        case scanning
    }

    private var state: State = .idle
    private let maxConcurrent: Int
    private let scanners: [any CleanupScanner]

    public init(scanners: [any CleanupScanner] = defaultScanners, maxConcurrent: Int = 4) {
        self.scanners = scanners
        self.maxConcurrent = max(1, maxConcurrent)
    }

    public var isScanning: Bool { state == .scanning }

    public struct AlreadyScanning: Error, Sendable {
        public let message = "A scan is already running."
    }

    /// Single-scan-in-flight lock: two concurrent scans would race on the same paths and
    /// double-report the same bytes.
    public func scan(context: ScanContext,
                     onEvent: @Sendable @escaping (ScanEvent) -> Void = { _ in }) async throws -> ScanReport {
        guard state == .idle else { throw AlreadyScanning() }
        state = .scanning
        defer { state = .idle }

        let started = Date()
        // One catalog for every scanner, built here so it never runs on the main actor.
        var context = context
        if let catalog = context.catalog { context.installed = catalog(context.home) }
        let ready = context
        var results: [SweepCategory: CategoryResult] = [:]
        let scanners = self.scanners
        let limit = maxConcurrent

        await withTaskGroup(of: CategoryResult.self) { group in
            var next = 0
            func addTask(_ scanner: any CleanupScanner) {
                group.addTask {
                    onEvent(.started(scanner.category))
                    let result = await scanner.scan(ready)
                    onEvent(.finished(result))
                    return result
                }
            }
            while next < scanners.count && next < limit {
                addTask(scanners[next]); next += 1
            }
            while let result = await group.next() {
                results[result.category] = result
                if next < scanners.count {
                    addTask(scanners[next]); next += 1
                }
            }
        }

        let cancelled = Task.isCancelled
        let ordered = Self.deduplicate(scanners.compactMap { results[$0.category] })
        let recommended = RecommendationEngine().apply(to: ordered)
        let limited = recommended.contains { r in
            !r.unreadableRoots.isEmpty
                || r.skipped.contains { $0.reason == .permissionDenied || $0.reason == .notPermittedNeedsFullDiskAccess }
        }
        return ScanReport(categories: recommended, started: started, finished: Date(),
                          cancelled: cancelled, limitedByPermissions: limited)
    }

    /// Guarantees that no path, and no path nested inside another reported path, is offered twice,
    /// whichever scanner found the folder and whichever found what is inside it.
    ///
    /// Removing a folder removes its contents, so the folder takes the strictest verdict of
    /// everything it takes in. The same path reported twice goes to the first scanner, with its
    /// own verdict: "large file" asking for review says nothing against the installer it also is.
    static func deduplicate(_ categories: [CategoryResult]) -> [CategoryResult] {
        let paths = Set(categories.flatMap { $0.items.map(\.path) })
        // Walking up whole components keeps `/a/b-x` apart from `/a/b`, without comparing pairs.
        func outermost(above path: String) -> String? {
            var current = path as NSString
            var found: String?
            while current.length > 1 {
                current = current.deletingLastPathComponent as NSString
                if paths.contains(current as String) { found = current as String }
            }
            return found
        }

        var inside: [String: (risk: Risk, reason: Rationale)] = [:]
        for item in categories.flatMap(\.items) {
            guard let parent = outermost(above: item.path) else { continue }
            // What is never pre-ticked on its own must not be ticked as part of a folder.
            let risk = item.category.mayBePreselected ? item.risk : max(item.risk, .review)
            if let held = inside[parent], held.risk >= risk { continue }
            inside[parent] = (risk, Rationale(rule: "Holds something to check",
                                              detail: "\(item.displayName): \(item.rationale.first?.detail ?? "")"))
        }

        var seen = Set<String>()
        return categories.map { category in
            var c = category
            var withheld: [Item] = []
            let kept: [Item] = category.items.compactMap { item in
                guard outermost(above: item.path) == nil, seen.insert(item.path).inserted else { return nil }
                guard let held = inside[item.path], held.risk > item.risk else { return item }
                if held.risk == .protected {
                    withheld.append(item)
                    return nil
                }
                return item.with(risk: held.risk, rationale: [held.reason] + item.rationale, autoSelected: false)
            }
            c.items = kept
            c.hiddenCount += withheld.count
            c.hiddenBytes += withheld.reduce(0) { $0 + $1.bytes }
            c.leftOut += withheld.map { LeftOut(path: $0.path, bytes: $0.bytes, reason: .containsProtected) }
            return c
        }
    }
}

/// What the finished scanners have found so far, for the scanning screen.
public struct ScanProgress: Sendable {
    private var results: [CategoryResult] = []
    private var shown: [CategoryResult] = []

    public init() {}

    public mutating func add(_ result: CategoryResult) {
        results.append(result)
        // In the scanners' order, as the report does it, so a folder found twice is listed
        // where it will end up.
        let order = defaultScanners.map(\.category)
        results.sort { order.firstIndex(of: $0.category) ?? order.count < order.firstIndex(of: $1.category) ?? order.count }
        shown = RecommendationEngine().apply(to: ScanOrchestrator.deduplicate(results))
        totalBytes = shown.reduce(0) { $0 + $1.totalBytes }
    }

    /// What a finished category holds so far. It can still change: the overlap check needs every
    /// category, so this is only for looking at.
    public func result(for category: SweepCategory) -> CategoryResult? {
        shown.first { $0.category == category }
    }

    /// Counted the way the report counts it, so a folder found twice is not added twice. Kept,
    /// not computed on each redraw.
    public private(set) var totalBytes: Int64 = 0
}

/// Decides what arrives pre-selected: `.safe`, in a category that may be pre-selected.
///
/// Deliberately free of any urgency or persuasion logic. Findings are reported as found;
/// the engine never inflates a total or nudges toward a larger selection.
/// (Vault: Improvement Opportunities #3.)
public struct RecommendationEngine: Sendable {
    public init() {}

    public func apply(to categories: [CategoryResult]) -> [CategoryResult] {
        categories.map { category in
            var c = category
            c.items = c.items.map { item in
                item.with(risk: item.risk, rationale: item.rationale, autoSelected: item.risk == .safe && item.category.mayBePreselected)
            }
            c.items.sort { $0.risk == $1.risk ? $0.bytes > $1.bytes : $0.risk < $1.risk }
            return c
        }
    }

    /// Neutral, factual one-liner for a category. No exclamation marks, no "your Mac is slow".
    ///
    /// Distinguishes "looked and found nothing" from "could not look", because conflating them
    /// tells the user their Trash is empty when macOS is simply refusing Sweep access to it.
    public func summary(for category: CategoryResult) -> String {
        let selected = category.items.filter(\.autoSelected)
        if category.wasBlocked && category.items.isEmpty { return "Could not be read. It needs permission." }
        if category.items.isEmpty { return "Nothing found." }
        let count = category.removableCount
        let shownOnly = category.shownOnlyNote.map { " \($0)." } ?? ""
        if count == 0 { return "Nothing Sweep can clean." + shownOnly }
        if selected.isEmpty {
            return "\(count) item(s), \(Format.bytes(category.totalBytes)). None selected. Review them yourself." + shownOnly
        }
        return "\(selected.count) of \(count) item(s) selected, \(Format.bytes(category.selectedBytes)) of \(Format.bytes(category.totalBytes))." + shownOnly
    }
}
