import Observation
import SwiftUI
import SweepCore

/// The uninstaller's state, kept beside the cleanup state. Planning and moving run off the main
/// actor; only their results come back here.
@MainActor
@Observable
final class UninstallModel {
    enum Step { case choosing, planning, reviewing, running, done }

    private(set) var step = Step.choosing
    /// Nil until the Applications folders have been listed.
    private(set) var apps: [ListedApp]?
    private(set) var chosen: ListedApp?
    private(set) var plan: UninstallPlan?
    var ticked: Set<UUID> = []
    private(set) var report: CleanupReport?
    private(set) var undoResult: Restorer.Result?
    private(set) var undoing = false
    private(set) var historyNotSaved = false

    /// What to plan and move with. Nil while Sweep is busy with something else.
    var safety: () -> SafetyEngine? = { nil }
    var runningApps: () -> RunningApps = { .none }
    /// Records the run like any cleanup. False when the history could not be saved.
    var finished: (CleanupReport) async -> Bool = { _ in true }
    var putBack: () -> Void = {}

    var isWorking: Bool { step == .planning || step == .running || undoing }
    var canUndo: Bool { step == .done && undoResult == nil && report?.recoverable == true }

    func list() async {
        apps = await Task.detached { ListedApp.inFolders() }.value
    }

    func choose(_ app: ListedApp) {
        guard !isWorking, let safety = safety() else { return }
        chosen = app
        step = .planning
        let running = runningApps()
        Task {
            let made = await Task.detached(priority: .userInitiated) {
                Uninstaller(safety: safety).plan(app: app.path, runningApps: running)
            }.value
            plan = made
            ticked = made.initiallyTicked
            step = .reviewing
        }
    }

    func confirm() {
        guard step == .reviewing, let plan, plan.app != nil, let safety = safety() else { return }
        step = .running
        let running = runningApps()
        let selected = ticked
        Task {
            let made = await Task.detached(priority: .userInitiated) {
                Uninstaller(safety: safety).run(
                    plan, selected: selected,
                    executor: CleanupExecutor(safety: safety, journal: CleanupJournal()), runningApps: running)
            }.value
            report = made
            historyNotSaved = !(await finished(made))
            await list()
            step = .done
        }
    }

    func undo() {
        guard canUndo, let report, safety() != nil else { return }
        undoing = true
        Task {
            undoResult = await Restorer().restore(report)
            await list()
            undoing = false
            putBack()
        }
    }

    func startOver() {
        guard !isWorking else { return }
        step = .choosing
        chosen = nil
        plan = nil
        report = nil
        undoResult = nil
        historyNotSaved = false
    }
}

/// Opens the uninstaller, from the home screen and the menu.
struct UninstallButton: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Uninstall an App…") { openWindow(id: "uninstall") }
    }
}

struct UninstallView: View {
    @Environment(AppModel.self) private var app
    @State private var query = ""

    private var model: UninstallModel { app.uninstaller }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let blocked = app.uninstallBlocked, !model.isWorking {
                Label(blocked, systemImage: "hourglass")
                    .foregroundStyle(.secondary)
                    .padding()
            }
            switch model.step {
            case .choosing: chooser
            case .planning: working("Looking for \(model.chosen?.name ?? "the app")'s files…")
            case .reviewing:
                if let plan = model.plan { review(plan) }
            case .running: working("Moving to the Trash…")
            case .done:
                if let plan = model.plan, let report = model.report { done(plan, report) }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .task { await model.list() }
    }

    private func working(_ text: String) -> some View {
        ProgressView(text).frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Choosing

    @ViewBuilder private var chooser: some View {
        if let apps = model.apps {
            let matches = ListedApp.matching(query, in: apps)
            List {
                if matches.isEmpty {
                    Text(apps.isEmpty ? "No apps found in the Applications folders." : "Nothing matches “\(query)”.")
                        .foregroundStyle(.secondary)
                }
                ForEach(matches) { listed in
                    Button { model.choose(listed) } label: {
                        row(listed.name, listed.path).frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(app.uninstallBlocked != nil)
                }
            }
            .searchable(text: $query, prompt: "Search apps")
        } else {
            working("Listing apps…")
        }
    }

    // MARK: - The plan

    private func review(_ plan: UninstallPlan) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(plan.name).font(.title2.weight(.semibold)).padding()
            if let refusal = plan.refusal {
                VStack(alignment: .leading, spacing: 8) {
                    Text(refusal).fixedSize(horizontal: false, vertical: true)
                    if plan.showInFinder { showInFinder }
                }
                .padding(.horizontal)
                Spacer()
            } else {
                List {
                    if let item = plan.app {
                        Section("App") { fileRow(item, ticked: .constant(true)).disabled(true) }
                    }
                    if !plan.files.isEmpty {
                        Section("Its files") {
                            ForEach(plan.files) { item in
                                fileRow(item, ticked: Binding(
                                    get: { model.ticked.contains(item.id) },
                                    set: { on in
                                        if on { model.ticked.insert(item.id) } else { model.ticked.remove(item.id) }
                                    }))
                            }
                        }
                    }
                    leftBehind(plan)
                }
            }
            Divider()
            HStack {
                Button("Back") { model.startOver() }
                Spacer()
                if plan.refusal == nil {
                    Text(Format.bytes(plan.moving(model.ticked).bytes)).foregroundStyle(.secondary)
                    Button(plan.confirmTitle(model.ticked)) { model.confirm() }
                        .buttonStyle(.borderedProminent)
                        .disabled(app.uninstallBlocked != nil)
                }
            }
            .padding()
        }
    }

    private func fileRow(_ item: Item, ticked: Binding<Bool>) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Toggle(isOn: ticked) {
                VStack(alignment: .leading, spacing: 2) {
                    row(item.displayName, item.path)
                    ForEach(item.rationale, id: \.self) { reason in
                        Text(reason.detail).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            Spacer()
            Text(Format.bytes(item.bytes)).monospacedDigit()
        }
        .contextMenu { Button("Show in Finder") { app.reveal(item.path) } }
    }

    @ViewBuilder private func leftBehind(_ plan: UninstallPlan) -> some View {
        if !plan.leftBehind.isEmpty {
            Section("Left behind") {
                ForEach(plan.leftBehind, id: \.self) { left in
                    VStack(alignment: .leading, spacing: 2) {
                        row((left.path as NSString).lastPathComponent, left.path)
                        Text(left.reason).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .contextMenu { Button("Show in Finder") { app.reveal(left.path) } }
                }
            }
        }
    }

    private func row(_ name: String, _ path: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(name).lineLimit(1).truncationMode(.middle)
            Text(path).font(.caption).foregroundStyle(.tertiary).lineLimit(1).truncationMode(.middle)
        }
    }

    private var showInFinder: some View {
        Button("Show in Finder") {
            if let path = model.chosen?.path { app.reveal(path) }
        }
    }

    // MARK: - After

    private func done(_ plan: UninstallPlan, _ report: CleanupReport) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                Text(plan.resultTitle(report, undo: model.undoResult))
                    .font(.title2.weight(.semibold))
                if let result = model.undoResult {
                    Text("Put \(result.restored.count) item(s) back.")
                    ForEach(result.failed, id: \.path) { failure in
                        Text("\((failure.path as NSString).lastPathComponent): \(failure.reason)")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                } else {
                    Text(report.sizeSentence)
                }
                if model.historyNotSaved {
                    Text(Problem.historyNotSaved.message).foregroundStyle(.orange)
                }
                if plan.appStayed(report) { showInFinder }
            }
            .padding()
            List {
                outcomes(model.undoResult == nil ? "Moved to the Trash" : "Still in the Trash",
                         report.stillMoved(after: model.undoResult))
                outcomes("Not moved", report.problems)
                leftBehind(plan)
            }
            Divider()
            HStack {
                Button("Uninstall Another App") {
                    model.startOver()
                }
                .disabled(model.isWorking)
                Spacer()
                if model.undoing {
                    ProgressView().controlSize(.small)
                    Text("Putting things back…")
                } else if model.canUndo {
                    Button("Put Back") { model.undo() }
                        .buttonStyle(.borderedProminent)
                        .disabled(app.uninstallBlocked != nil)
                }
            }
            .padding()
        }
    }

    @ViewBuilder private func outcomes(_ title: String, _ list: [ItemOutcome]) -> some View {
        if !list.isEmpty {
            Section(title) {
                ForEach(list) { outcome in
                    VStack(alignment: .leading, spacing: 2) {
                        row(outcome.displayName, outcome.path)
                        if let reason = outcome.reason {
                            Text(reason).font(.callout).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
            }
        }
    }
}
