import AppKit
import Foundation
import Observation
import SweepCore

/// The one place UI state lives. Everything expensive happens off the main actor; only the
/// resulting values are published back here.
@MainActor
@Observable
final class AppModel {
    enum Phase: Equatable {
        case idle
        case scanning
        case results
        case cleaning
        case done
    }

    var phase: Phase = .idle
    var report: ScanReport?
    var cleanupReport: CleanupReport?
    private(set) var selection = ItemSelection()
    var expandedCategory: SweepCategory?
    var scanningCategories: Set<SweepCategory> = []
    private(set) var scanProgress = ScanProgress()
    /// Rows of this scan left out because the user chose Never Show This.
    private(set) var hiddenByChoice: [SweepCategory: Int] = [:]
    var neverShown: Int { hiddenByChoice.values.reduce(0, +) }
    var cleanupProgress: (completed: Int, total: Int, current: String)?
    var problem: Problem?
    var settings: Settings
    /// The settings file could not be read, so the protected list may be incomplete. Cleaning is
    /// blocked until the user has looked at it.
    var settingsNeedReview: Bool
    /// Why the settings could not be taken as they were, in words for the banner.
    var settingsProblem: String?
    var fullDiskAccess: FullDiskAccess.Status = .indeterminate
    var history: [CleanupReport] = []
    /// Until then an empty list means "not read yet", not "no cleanups".
    private(set) var historyLoaded = false
    private var loading: Task<Void, Never>?
    var storage: StorageOverview?
    /// Set when the volume figures could not be read at all, so the UI can say so rather than
    /// silently showing nothing.
    var storageError: String?
    var showingCoverage = false
    var undoSecondsRemaining: Int = 0
    var undoResult: Restorer.Result?
    /// A Put Back is running.
    private(set) var isUndoing = false
    /// What a cleanup that never finished had done, found at launch.
    var recovered: [ItemOutcome] = []
    var recoveredResult: Restorer.Result?
    private var recoveryStarted = false
    private var recoveryFinished = false

    /// The file Quick Look is showing.
    var previewURL: URL?

    /// Protection runs as a scope of the same scan, not a separate app.
    let protection = ProtectionModel()
    let updates = UpdateModel()
    let uninstaller = UninstallModel()

    private let orchestrator = ScanOrchestrator()
    private let historyStore = HistoryStore()
    private var scanTask: Task<Void, Never>?
    /// Which scan is current, so a cancelled one cannot report into the next.
    private var scanRun = 0
    /// Cancel stops the malware check only if this scan started it.
    private var startedProtection = false
    private var cleanupTask: Task<Void, Never>?
    private var undoTask: Task<Void, Never>?
    private var storageObservers: [any NSObjectProtocol] = []

    init() {
        let loaded = Settings.open(at: Settings.defaultURL)
        settings = loaded.settings
        settingsNeedReview = loaded.needsReview
        settingsProblem = loaded.problem
        protection.trustRules = { [weak self] in
            guard let self else { return [] }
            return TrustControls.active(settings.trustRules, needsReview: settingsNeedReview)
        }
        protection.onQuarantined = { [weak self] paths in self?.dropRows(under: paths) }
        uninstaller.safety = { [weak self] in
            guard let self, uninstallBlocked == nil else { return nil }
            return SafetyEngine(home: NSHomeDirectory(), policy: currentPolicy())
        }
        uninstaller.runningApps = { [weak self] in self?.runningApps() ?? .none }
        uninstaller.finished = { [weak self] report in await self?.uninstalled(report) ?? false }
        uninstaller.putBack = { [weak self] in self?.refreshStorage() }
    }

    // MARK: - Derived

    var selectedItems: [Item] {
        (report?.allItems ?? []).filter { selection.contains($0.id) }
    }
    var selectedBytes: Int64 { selection.bytes }
    var isBusy: Bool { phase == .scanning || phase == .cleaning || isUndoing || uninstaller.isWorking }
    var uninstallBlocked: String? {
        UninstallBlock.reason(busy: isBusy || protection.isWorking, settingsNeedReview: settingsNeedReview,
                              recoveryFinished: recoveryFinished)
    }

    /// False while quitting to install an update would cut work off or take away Put Back.
    var safeToQuit: Bool {
        !isBusy && !protection.isWorking
            && !canUndo && !uninstaller.canUndo && recoveryFinished
            && (recoveredResult != nil || recoveredRestorable.isEmpty)
    }

    /// Put Back is on offer right now.
    var canUndo: Bool { phase == .done && undoResult == nil && cleanupReport?.recoverable == true }

    var recoveredRestorable: [ItemOutcome] { recovered.filter(Restorer().canRestore) }

    func items(in category: SweepCategory) -> [Item] {
        report?.categories.first { $0.category == category }?.items ?? []
    }

    func result(for category: SweepCategory) -> CategoryResult? {
        report?.categories.first { $0.category == category }
    }

    // MARK: - Lifecycle

    /// Every window calls this; the work happens once.
    func load() async {
        if loading == nil { loading = Task { await loadEverything() } }
        await loading?.value
    }

    private func loadEverything() async {
        updates.start()
        // Once, and before any cleanup: `runCleanup` waits for it.
        if !recoveryStarted {
            recoveryStarted = true
            recovered = await historyStore.recoverInterrupted().flatMap(\.outcomes)
            recoveryFinished = true
        }
        fullDiskAccess = FullDiskAccess.status()
        await protection.load()
        refreshStorage()
        observeStorageChanges()
        history = await historyStore.all()
        historyLoaded = true
    }

    /// Re-reads the volume figures from the system.
    ///
    /// Called on every event that could have changed them rather than on a timer: a read costs
    /// about 0.002 ms, so polling would be pure waste and caching would only create a way for
    /// the display to be wrong. Touches nothing but `storage`, so unrelated state: a scan
    /// report, the user's selection: is never disturbed by a refresh.
    func refreshStorage() {
        if let fresh = StorageOverview.read() {
            storage = fresh
            storageError = nil
        } else {
            // Keep no stale figure on screen: an unreadable volume shows an explanation instead.
            storage = nil
            storageError = "macOS did not report capacity for this volume."
        }
    }

    /// Registers the lifecycle events that invalidate the figures. Idempotent.
    private func observeStorageChanges() {
        guard storageObservers.isEmpty else { return }
        let center = NotificationCenter.default
        let workspace = NSWorkspace.shared.notificationCenter
        // Returning to the app after using Finder, another cleaner, or a big download: or
        // after granting/revoking Full Disk Access in System Settings, which is why the
        // permission state is re-read here and not only at launch. Without this the banner
        // would outlive the grant that dismisses it until the next relaunch.
        storageObservers.append(center.addObserver(
            forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.refreshStorage()
                    self?.fullDiskAccess = FullDiskAccess.status()
                }
            })
        // Waking from sleep: arbitrary time may have passed.
        storageObservers.append(workspace.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.refreshStorage() }
            })
        // A mounted or ejected volume changes what the home volume reports.
        for name in [NSWorkspace.didMountNotification, NSWorkspace.didUnmountNotification] {
            storageObservers.append(workspace.addObserver(
                forName: name, object: nil, queue: .main) { [weak self] _ in
                    MainActor.assumeIsolated { self?.refreshStorage() }
                })
        }
    }

    /// Categories whose locations macOS refused to let Sweep read. Surfaced prominently
    /// because an unreadable location silently looks identical to an empty one.
    var blockedCategories: [CategoryResult] {
        (report?.categories ?? []).filter(\.wasBlocked)
    }

    // MARK: - Scanning

    func startScan() {
        guard !isBusy else { return }
        phase = .scanning
        previewURL = nil
        report = nil
        cleanupReport = nil
        undoResult = nil
        selection = ItemSelection()
        scanningCategories = []
        scanProgress = ScanProgress()
        hiddenByChoice = [:]
        expandedCategory = nil
        problem = nil

        let context = makeContext()
        // With protection off, the last check's findings stay: they are still true, and the row
        // says when it ran.
        startedProtection = settings.protectionEnabled && !protection.isScanning
        // Faster while the user can see it; behind a hidden window it yields to other work.
        let priority: TaskPriority = NSApp.occlusionState.contains(.visible) ? .userInitiated : .utility
        if settings.protectionEnabled {
            protection.startScan(priority: priority)
        }

        scanRun += 1
        let run = scanRun
        // A cancelled scan may still be unwinding, and the orchestrator takes one at a time.
        let previous = scanTask
        scanTask = Task(priority: priority) { [orchestrator] in
            await previous?.value
            do {
                let report = try await orchestrator.scan(context: context) { event in
                    Task { @MainActor in self.apply(event, run: run) }
                }
                // A cancelled scan returns what it had, which must not appear as the results.
                guard !Task.isCancelled, run == scanRun else { return }
                // Before anything is selected, so nothing hidden can be cleaned.
                let shown = NeverShow.apply(settings, needsReview: settingsNeedReview, to: report)
                self.report = shown.report
                hiddenByChoice = NeverShow.hidden(from: report.allItems, to: shown.report.allItems)
                selection = ItemSelection(shown.report.allItems.filter(\.autoSelected))
                // Whatever the user was reading stays open.
                expandedCategory = expandedCategory ?? shown.report.categories.first { !$0.items.isEmpty }?.category
                phase = .results
            } catch {
                guard !Task.isCancelled, run == scanRun else { return }
                problem = .scanNotStarted
                phase = .idle
            }
        }
    }

    private func apply(_ event: ScanEvent, run: Int) {
        guard run == scanRun else { return }
        switch event {
        case .started(let category):
            scanningCategories.insert(category)
        case .progress:
            break
        case .finished(let result):
            scanningCategories.remove(result.category)
            let shown = NeverShow.apply(settings, needsReview: settingsNeedReview, to: result)
            hiddenByChoice.merge(NeverShow.hidden(from: result.items, to: shown.items)) { _, new in new }
            scanProgress.add(shown)
        }
    }

    func cancelScan() {
        scanTask?.cancel()
        scanRun += 1
        if startedProtection { protection.cancel() }
        previewURL = nil
        expandedCategory = nil
        phase = .idle
    }

    /// Built fresh for every scan so a newly quit app is not treated as still running.
    private func makeContext() -> ScanContext {
        var policy = settings.policy
        policy.userProtectedPaths = Set(settings.protectedPaths)
        let running = runningApps()
        return ScanContext(home: NSHomeDirectory(),
                           safety: SafetyEngine(home: NSHomeDirectory(), policy: policy),
                           runningApps: running)
    }

    private func runningApps() -> RunningApps {
        let apps = NSWorkspace.shared.runningApplications
        return RunningApps(bundleIDs: Set(apps.compactMap(\.bundleIdentifier)),
                           bundlePaths: Set(apps.compactMap { $0.bundleURL?.path }))
    }

    private func dropRows(under paths: Set<String>) {
        guard let removed = report?.remove(under: paths) else { return }
        for item in removed { selection.set(item, to: false) }
    }

    /// An uninstall is a cleanup: same history, and its rows leave the results.
    private func uninstalled(_ run: CleanupReport) async -> Bool {
        let saved = await historyStore.record(run)
        history = await historyStore.all()
        dropRows(under: run.movedPaths)
        refreshStorage()
        return saved
    }

    // MARK: - Selection

    func toggle(_ item: Item) {
        guard phase == .results else { return }
        selection.set(item, to: !selection.contains(item.id))
    }

    func setSelection(for category: SweepCategory, selected: Bool) {
        guard phase == .results else { return }
        for item in items(in: category) { selection.set(item, to: selected) }
    }

    /// Saves the row's path and takes it out of the results. The row stays if that fails.
    func neverShow(_ item: Item) {
        guard phase == .results, !settingsNeedReview, report != nil else { return }
        let before = settings.neverShow
        settings.neverShow = NeverShow.adding(item.path, to: before)
        guard saveSettings() else {
            settings.neverShow = before
            return
        }
        applyNeverShow()
    }

    /// Takes the hidden rows, and their ticks, out of the results on screen.
    private func applyNeverShow() {
        guard let report else { return }
        let shown = NeverShow.apply(settings, needsReview: false, to: report)
        let kept = Set(shown.report.allItems.map(\.id))
        for gone in report.allItems where !kept.contains(gone.id) { selection.set(gone, to: false) }
        previewURL = nil
        self.report = shown.report
        hiddenByChoice.merge(NeverShow.hidden(from: report.allItems, to: shown.report.allItems), uniquingKeysWith: +)
    }

    func clearSelection() { selection = ItemSelection() }

    func selectRecommended() {
        guard phase == .results else { return }
        selection = ItemSelection((report?.allItems ?? []).filter(\.autoSelected))
    }

    func selectionState(for category: SweepCategory) -> Bool? {
        let ids = items(in: category).filter(\.isSelectable).map(\.id)
        guard !ids.isEmpty else { return false }
        let n = ids.filter { selection.contains($0) }.count
        return n == 0 ? false : (n == ids.count ? true : nil)
    }

    // MARK: - Cleanup

    func runCleanup() {
        guard !isBusy, recoveryFinished, !settingsNeedReview, !selection.isEmpty else { return }
        phase = .cleaning
        previewURL = nil
        cleanupProgress = nil
        let items = selectedItems
        let executor = CleanupExecutor(
            safety: SafetyEngine(home: NSHomeDirectory(), policy: currentPolicy()),
            journal: CleanupJournal())
        let running = runningApps()

        let throttle = Throttle()
        cleanupTask = Task.detached(priority: .userInitiated) { [historyStore] in
            let report = executor.run(items: items, runningApps: running) { event in
                if case .progress(let completed, let total, let current) = event, throttle.allows() {
                    Task { @MainActor in
                        if self.phase == .cleaning { self.cleanupProgress = (completed, total, current) }
                    }
                }
            }
            let saved = await historyStore.record(report)
            let all = await historyStore.all()
            await MainActor.run {
                self.cleanupReport = report
                if !saved { self.problem = .historyNotSaved }
                self.history = all
                self.cleanupProgress = nil
                self.refreshStorage()
                self.phase = .done
                if report.recoverable { self.startUndoWindow() }
            }
        }
    }

    func cancelCleanup() {
        cleanupTask?.cancel()
    }

    private func currentPolicy() -> SafetyPolicy {
        var policy = settings.policy
        policy.userProtectedPaths = Set(settings.protectedPaths)
        return policy
    }

    // MARK: - Undo

    /// A visible grace period after every cleanup. The items are already in the Trash, so this
    /// is a genuine one-click restore rather than a progress bar the user must interrupt.
    private func startUndoWindow(seconds: Int = 15) {
        undoSecondsRemaining = seconds
        undoTask?.cancel()
        undoTask = Task { @MainActor in
            while undoSecondsRemaining > 0 {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                if Task.isCancelled { return }
                undoSecondsRemaining -= 1
            }
        }
    }

    func undoCleanup() {
        // A second click would restore again and overwrite what the first one found.
        guard !isUndoing, undoResult == nil, let report = cleanupReport else { return }
        isUndoing = true
        undoTask?.cancel()
        undoSecondsRemaining = 0
        Task {
            undoResult = await Restorer().restore(report)
            isUndoing = false
            refreshStorage()
        }
    }

    func dismissUndo() {
        undoTask?.cancel()
        undoSecondsRemaining = 0
    }

    func putBackRecovered() {
        guard !isUndoing, recoveredResult == nil else { return }
        isUndoing = true
        let outcomes = recoveredRestorable
        Task {
            recoveredResult = await Restorer().restore(outcomes)
            isUndoing = false
            refreshStorage()
        }
    }

    func dismissRecovered() {
        guard !isUndoing else { return }
        recovered = []
        recoveredResult = nil
    }

    /// Searches the locally-stored cleanup history. Kept in-memory: the history is already
    /// loaded and small enough that a round trip to the store would only add latency.
    func searchHistory(_ query: String) -> [ItemOutcome] {
        let q = query.lowercased()
        guard !q.isEmpty else { return history.flatMap(\.outcomes) }
        return history.flatMap(\.outcomes).filter {
            $0.displayName.lowercased().contains(q)
                || $0.path.lowercased().contains(q)
                || $0.categoryTitle.lowercased().contains(q)
        }
    }

    // MARK: - Preview

    /// Built when asked, so it covers whatever the malware check has found by now.
    var previewPolicy: PreviewPolicy {
        let held = protection.quarantined + protection.removed
        return PreviewPolicy(excluded: Array(protection.flaggedPaths)
                             + held.map(\.originalPath) + held.compactMap(\.trashPath))
    }

    /// Whether the malware check flagged this item or something inside it.
    func isFlagged(_ item: Item) -> Bool {
        protection.threatPaths.contains { $0 == item.path || $0.hasPrefix(item.path + "/") }
    }

    func quickLook(_ item: Item) {
        guard !isFlagged(item), previewPolicy.allows(item.path, risk: item.risk) else {
            NSSound.beep()
            return
        }
        previewURL = URL(fileURLWithPath: item.path)
    }

    // MARK: - Actions

    func reveal(_ path: String) {
        NSWorkspace.shared.selectFile(path, inFileViewerRootedAtPath: (path as NSString).deletingLastPathComponent)
    }

    func openFullDiskAccessSettings() {
        NSWorkspace.shared.open(FullDiskAccess.settingsURL)
    }

    func addProtectedPath() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = true
        panel.message = "Choose files or folders Sweep must never touch."
        guard panel.runModal() == .OK else { return }
        settings.protectedPaths.append(contentsOf: panel.urls.map(\.path))
        settings.protectedPaths = Array(Set(settings.protectedPaths)).sorted()
        saveSettings()
    }

    @discardableResult
    func saveSettings() -> Bool {
        // While the list is unconfirmed the unreadable file stays as it is; confirming saves.
        guard !settingsNeedReview else { return false }
        if settings.save(to: Settings.defaultURL) { return true }
        problem = .settingsNotSaved
        return false
    }

    /// The row stays listed unless the rule was saved.
    func trust(_ rule: TrustRule, hiding finding: Finding) {
        let before = settings.trustRules
        settings.trustRules = TrustControls.adding(rule, to: before)
        guard saveSettings() else {
            settings.trustRules = before
            return
        }
        protection.dismiss(finding)
    }

    /// The user has reviewed the protected list after the settings file could not be read.
    func confirmProtectedList() {
        guard settings.replaceUnreadable(at: Settings.defaultURL) else {
            problem = .protectedListNotSaved
            return
        }
        settingsNeedReview = false
        settingsProblem = nil
        // Rows listed while nothing could be hidden leave now, before cleaning is allowed.
        applyNeverShow()
    }

    /// Turns the protection pass on or off for future scans, and persists the choice.
    ///
    /// Refuses while a scan is in flight: changing what the running scan covers would make its
    /// result describe neither setting. The control is also disabled in the UI, so this is the
    /// second of two guards rather than the only one.
    func setProtectionEnabled(_ enabled: Bool) {
        guard !isBusy, !protection.isScanning, settings.protectionEnabled != enabled else { return }
        settings.protectionEnabled = enabled
        saveSettings()
    }

    func reset() {
        guard !isUndoing else { return }
        phase = .idle
        previewURL = nil
        report = nil
        cleanupReport = nil
        selection = ItemSelection()
        undoResult = nil
        dismissUndo()
    }
}
