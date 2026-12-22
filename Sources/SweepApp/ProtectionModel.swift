import AppKit
import Foundation
import Observation
import SweepCore

/// Protection state, kept beside the cleanup state rather than in a separate app.
///
/// The malware scanner runs as a *scope* of the same scan, not a second application: the
/// research found a combined scan is how security actually reaches cleanup users, provided a
/// finding breaks out of the ordinary results grid and gets its own decision.
/// (Vault: UI Integration Design.)
@MainActor
@Observable
final class ProtectionModel {
    var report: MalwareReport?
    private(set) var run = ProtectionRun()
    var phase: ProtectionPhase? { run.phase }
    var examined: Int { run.examined }
    /// Everything the last finished check flagged. Kept while a new check runs, so those files
    /// are not treated as ordinary ones in the meantime.
    private(set) var flaggedPaths: Set<String> = []
    /// The flagged ones that are threats, not merely things that could not be checked.
    private(set) var threatPaths: Set<String> = []
    /// Told which paths have just left their place.
    var onQuarantined: (Set<String>) -> Void = { _ in }
    var quarantined: [QuarantineEntry] = []
    /// Quarantined items since moved to the Trash.
    var removed: [QuarantineEntry] = []
    /// Set when the quarantine record cannot be read.
    var journalProblem: String?
    /// How far each quarantine record can be believed. Unverified ones are restored only with
    /// `confirmed: true`; tampered ones only with `restore(_:into:)`.
    var entryTrust: [UUID: QuarantineTrust] = [:]
    /// Files of Sweep's own that failed their signature, in words for the screen.
    var tamperWarnings: [String] = []
    var xprotect: XProtectStatus?
    /// Gatekeeper and SIP, asked again for every check.
    private(set) var system: SystemProtection?
    var definitions: DefinitionsVersion?
    /// Findings the user has selected to quarantine.
    var selection: Set<UUID> = []
    var outcomes: [QuarantineOutcome] = []
    /// Items that stopped matching after a definitions update: offered back to the user.
    var restorable: [QuarantineEntry] = []
    var updating = false
    var updateProblems: [(feed: String, reason: String)] = []
    /// A threat-feed key is saved and can be read. False means: ask for it.
    private(set) var hasFeedKey = false
    /// Set when the key the user typed could not be saved.
    var feedKeyProblem: String?
    /// Set when Sweep's own signature no longer checks out. Shown before any verdict.
    var selfProblem: String?
    /// Set when rule sets failed to load, so the UI can say the scan was narrower than intended.
    var ruleSetProblems: [String] = []
    /// Browser extensions found on this Mac. Inventory only — Sweep reaches no verdict about
    /// these, it shows the user what is installed and what each one asked for.
    var browserExtensions: [BrowserExtension] = []
    /// What starts by itself, the update settings and the Remediator log. Nil until first asked.
    private(set) var lists: ProtectionLists?
    private var readingLists = false

    /// Files are being moved into or out of quarantine right now.
    private var moving = false
    var isScanning: Bool { run.isRunning }
    var isWorking: Bool { isScanning || updating || moving }

    /// What is new or gone since the last check. Nil when this check handed over nothing to compare.
    private(set) var comparison: SinceLastCheck?
    /// Rule files the last check left out for want of approval, and what became of an approval.
    private(set) var waitingRules: [RuleApproval.File] = []
    private(set) var approvalNote: String?
    /// The user's trust rules as a check may use them.
    var trustRules: () -> [TrustRule] = { [] }

    private let scanner = MalwareScanner()
    private let quarantineStore = QuarantineStore()
    private let baselineStore = BaselineStore()
    private var scanTask: Task<Void, Never>?

    var findings: [Finding] { report?.findings ?? [] }
    var threats: [Finding] { report?.threats ?? [] }
    var hasThreats: Bool { !(report?.threats.isEmpty ?? true) }
    var selectedFindings: [Finding] { threats.filter { selection.contains($0.id) } }

    func load() async {
        await checkSelf()
        xprotect = XProtectStatus.read()
        definitions = DefinitionsStore.load().version
        hasFeedKey = Integrity.app?.feedKey != nil
        refreshWarnings()
        await refreshQuarantine()
    }

    private func checkSelf() async {
        selfProblem = await Task.detached { CodeSignatureInspector.selfProblem() }.value
        guard let selfProblem else { return }
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = "Check this copy of Sweep"
        alert.informativeText = selfProblem
        alert.runModal()
    }

    private func refreshWarnings() {
        tamperWarnings = [baselineStore.problem(), DefinitionsStore.load().problem].compactMap { $0 }
    }

    private func refreshQuarantine() async {
        entryTrust = await quarantineStore.trust()
        quarantined = await quarantineStore.entries()
        removed = await quarantineStore.removedEntries()
        journalProblem = await quarantineStore.journalProblem()
    }

    /// Reads the browser extension inventory off the main actor: it walks several directories and
    /// parses JSON, which is not work the UI should wait on.
    func loadBrowserExtensions() async {
        let found = await Task.detached { BrowserExtensionInventory().enumerate() }.value
        browserExtensions = found.extensions
    }

    /// Slow, mostly for the log, so asked only when the sheet is opened.
    func loadLists() async {
        guard !readingLists else { return }
        readingLists = true
        defer { readingLists = false }
        lists = await Task.detached { ProtectionLists.read() }.value
    }

    // MARK: - Scanning

    /// Starts a check and returns at once. Does nothing while one is running.
    func startScan(priority: TaskPriority = .userInitiated) {
        guard !isScanning else { return }
        report = nil
        comparison = nil
        waitingRules = []
        approvalNote = nil
        outcomes = []
        selection = []
        let id = run.start()
        // A stopped run may still be unwinding, and the scanner takes one at a time.
        let previous = scanTask
        scanTask = Task(priority: priority) {
            await previous?.value
            await self.perform(id)
        }
    }

    private struct Prepared: Sendable {
        var context: ProtectionContext
        var rulesLoaded: Bool
        var problems: [String]
        var waiting: [RuleApproval.File]
        var xprotect: XProtectStatus
        var system: SystemProtection
    }

    private func perform(_ id: Int) async {
        guard !Task.isCancelled else { return }
        let held = await quarantineStore.heldDigests()
        let rules = trustRules()
        // Off the main actor: the results screen is live while this runs.
        let prepared = await Task.detached(priority: Task.currentPriority) { [baselineStore] in
            let store = DefinitionsStore.load()
            let engine = YaraEngine(ruleSets: YaraEngine.availableSets(definitionsDirectory: DefinitionsStore.defaultDirectory))
            // Read fresh for each scan: XProtect updates in the background.
            let blocked = XProtectStatus.read()
            return Prepared(
                context: ProtectionContext(definitions: store, baseline: baselineStore.load().adding(rules),
                                           yara: engine.isLoaded ? engine : nil,
                                           appleBlockedExtensions: blocked.blockedExtensions,
                                           quarantined: held),
                rulesLoaded: engine.isLoaded && engine.failedSets.isEmpty,
                problems: engine.failedSets.map { "\($0.name): \($0.reason)" },
                waiting: engine.unusedSets.map { RuleApproval.File(name: $0.name, path: $0.path, reason: $0.reason) },
                xprotect: blocked,
                system: SystemProtection.check())
        }.value
        guard !Task.isCancelled, run.id == id else { return }
        definitions = prepared.context.definitions.version
        ruleSetProblems = prepared.problems
        waitingRules = prepared.waiting
        xprotect = prepared.xprotect
        system = prepared.system

        await loadBrowserExtensions()

        do {
            let result = try await scanner.scan(context: prepared.context) { event in
                Task { @MainActor in self.run.apply(event, run: id) }
            }
            // A stopped scan's report is partial and must not read as a result.
            guard run.finish(run: id, cancelled: result.cancelled) else { return }
            // The snapshot holds startup command lines, so nothing keeps it past the comparison.
            var kept = result
            kept.snapshot = nil
            report = kept
            selection = Set(result.findings.filter(\.autoSelected).map(\.id))
            flaggedPaths = Set(result.findings.map(\.path))
            threatPaths = Set(result.threats.map(\.path))

            // Establish the trust baseline on the first completed scan, and never again:
            // silently re-baselining would trust anything that arrived since.
            baselineStore.establishIfNeeded(from: result, rulesLoaded: prepared.rulesLoaded)
            refreshWarnings()

            if let snapshot = result.snapshot {
                let shown = await Task.detached {
                    SinceLastCheck(ScanStore().update(with: snapshot), complete: snapshot.complete)
                }.value
                guard run.id == id else { return }
                comparison = shown
            }
        } catch is MalwareScanner.AlreadyScanning {
            run.fail("Another malware check was still running. Wait a moment, then check again.", run: id)
        } catch {
            run.fail("The malware check could not finish: \(error.localizedDescription). Check again; if it keeps failing, restart Sweep.", run: id)
        }
    }

    func cancel() {
        scanTask?.cancel()
        run.stop()
    }

    // MARK: - Selection

    func toggle(_ finding: Finding) {
        if selection.contains(finding.id) { selection.remove(finding.id) } else { selection.insert(finding.id) }
    }

    /// Takes a row the user now trusts out of the list.
    func dismiss(_ finding: Finding) {
        report?.findings.removeAll { $0.id == finding.id }
        selection.remove(finding.id)
        guard !findings.contains(where: { $0.path == finding.path }) else { return }
        flaggedPaths.remove(finding.path)
        threatPaths.remove(finding.path)
    }

    func approve(_ file: RuleApproval.File) async {
        let approved = await Task.detached { YaraEngine.approveRuleFile(file.path) }.value
        (waitingRules, approvalNote) = RuleApproval.result(of: file, approved: approved, waiting: waitingRules)
    }

    // MARK: - Remediation

    /// Quarantines the selected findings. Never deletes: a detection is a fallible judgement,
    /// so the action must be reversible.
    func quarantineSelected() async {
        // Startup items first: moving an app before the program inside it would strand its agent.
        let items = selectedFindings.sorted { $0.persistence != nil && $1.persistence == nil }
        guard !items.isEmpty else { return }
        moving = true
        defer { moving = false }
        let running = Set(ProcessInventory.running().map(\.pid))

        var results: [QuarantineOutcome] = []
        for finding in items {
            results.append(await quarantineStore.quarantine(finding, runningPIDs: running))
        }
        outcomes = results
        await refreshQuarantine()

        // Drop the ones that are now handled, keep the ones that were refused or failed so the
        // user can see what still needs attention.
        let handled = Set(results.filter { $0.status == .quarantined }.map(\.path))
        onQuarantined(handled)
        report?.findings.removeAll { handled.contains($0.path) }
        selection.subtract(items.filter { handled.contains($0.path) }.map(\.id))
    }

    /// Refused, naming the destination, for an unverified record until `confirmed`.
    func restore(_ entry: QuarantineEntry, confirmed: Bool = false) async {
        moving = true
        defer { moving = false }
        finishRestore(await quarantineStore.restore(entry, confirmed: confirmed), of: entry)
        await refreshQuarantine()
    }

    /// Puts it in a folder the user chose, not able to run.
    func restore(_ entry: QuarantineEntry, into folder: String) async {
        moving = true
        defer { moving = false }
        finishRestore(await quarantineStore.restore(entry, into: folder), of: entry)
        await refreshQuarantine()
    }

    private func finishRestore(_ outcome: QuarantineOutcome, of entry: QuarantineEntry) {
        // A refusal has to be read, not dropped.
        outcomes = [outcome]
        if outcome.status == .restored { restorable.removeAll { $0.id == entry.id } }
    }

    func moveToTrash(_ entry: QuarantineEntry) async {
        moving = true
        defer { moving = false }
        let outcome = await quarantineStore.moveToTrash(entry)
        outcomes = [outcome]
        await refreshQuarantine()
        restorable.removeAll { $0.id == entry.id }
    }

    // MARK: - Definitions

    /// Saves what was typed into the feed key field; an empty string forgets the key.
    @discardableResult
    func saveFeedKey(_ key: String) -> Bool {
        let saved = Integrity.app?.saveFeedKey(key) ?? false
        feedKeyProblem = saved ? nil
            : key.isEmpty ? "Sweep could not remove the key from your Keychain."
            : "Sweep could not save the key in your Keychain. Enter it again."
        hasFeedKey = Integrity.app?.feedKey != nil
        return saved
    }

    /// Updates definitions, then re-checks quarantine against them.
    ///
    /// The re-check is the point: an item that no longer matches was a false positive, and it
    /// can be offered back with no user action. (Vault: False Positive Control: self-healing.)
    func updateDefinitions(authKey: String?) async {
        updating = true
        defer { updating = false }

        // `authKey` is a key still waiting in the settings file for the Keychain to take it.
        let updater = DefinitionsUpdater(authKey: Integrity.app?.feedKey ?? authKey)
        let result = await updater.update()
        definitions = result.version
        updateProblems = result.problems
        refreshWarnings()

        guard result.changedAnything else { return }
        let store = DefinitionsStore.load()
        let sets = YaraEngine.availableSets(definitionsDirectory: DefinitionsStore.defaultDirectory)
        let engine = YaraEngine(ruleSets: sets)
        restorable = await quarantineStore.recheck(with: store, engine: engine.isLoaded ? engine : nil)
    }

    // MARK: - Actions

    func reveal(_ path: String) {
        NSWorkspace.shared.selectFile(path, inFileViewerRootedAtPath: (path as NSString).deletingLastPathComponent)
    }
}
