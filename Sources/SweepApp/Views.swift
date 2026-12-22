import SwiftUI
import QuickLook
import SweepCore

// MARK: - Home

struct HomeView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        VStack(spacing: 0) {
            ThreatBanner()
            ScrollView(.vertical) {
                VStack(spacing: 28) {
                    // One idea per band, read top to bottom: what this is, the one action, then context.
                    VStack(spacing: 14) {
                        BrandMark(size: 72)
                        Text("Sweep")
                            .font(.system(size: 36, weight: .semibold, design: .rounded))
                        Text("Find files your Mac no longer needs. Nothing is deleted until you say so. What you clean goes to the Trash first, except items already in the Trash, which are deleted for good.")
                            .font(.title3)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: 480)
                    }
                    .reveal(0)

                    VStack(spacing: 12) {
                        Button(action: model.startScan) {
                            Text("Scan My Mac")
                                .font(.title3.weight(.semibold))
                                .frame(width: 200, height: 30)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                        .keyboardShortcut(.defaultAction)

                        ProtectionToggle(
                            isOn: Binding(
                                get: { model.settings.protectionEnabled },
                                set: { model.setProtectionEnabled($0) }),
                            isEnabled: !model.isBusy && !model.protection.isScanning)
                        Text(model.settings.protectionEnabled
                             ? "Also checks for malware. Storage results appear first, while the check carries on."
                             : "Storage only.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                        Button("Check for Malware Only") { model.protection.startScan() }
                            .buttonStyle(.link)
                            .disabled(model.isBusy || model.protection.isScanning)
                        UninstallButton().buttonStyle(.link)
                    }
                    .reveal(1)

                    if !model.recovered.isEmpty {
                        RecoveryBanner()
                    }

                    if model.fullDiskAccess == .denied {
                        PermissionBanner().reveal(2)
                    }

                    StoragePanel().reveal(3)
                }
                .frame(maxWidth: .infinity)
                .padding(.horizontal, 32)
                .padding(.top, 36)
                .padding(.bottom, 28)
            }
            .scrollBounceBehavior(.basedOnSize)

            ProtectionRow(offersCheck: false)

            if !model.history.isEmpty {
                Divider()
                HistoryStrip()
                    .padding(.horizontal, 32)
                    .padding(.vertical, 12)
                    .frame(maxWidth: .infinity)
                    .background(.bar)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// Shown after a cleanup was cut short, so what it had already moved is not lost track of.
struct RecoveryBanner: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Sweep was closed during a cleanup", systemImage: "exclamationmark.arrow.circlepath")
                .font(.headline)
            if let result = model.recoveredResult {
                Text("Put \(result.restored.count) item(s) back.")
                ForEach(result.failed, id: \.path) { failure in
                    note("\((failure.path as NSString).lastPathComponent): \(failure.reason)")
                }
                Button("OK") { model.dismissRecovered() }
            } else {
                let restorable = model.recoveredRestorable
                let deleted = model.recovered.filter { $0.status == .deleted }.count
                let unsure = model.recovered.filter { $0.status == .failed }
                if !restorable.isEmpty {
                    Text("\(restorable.count) item(s) had already been moved to the Trash. You can put them back.")
                    note(restorable.map(\.displayName).formatted(.list(type: .and)))
                        .lineLimit(3)
                } else if unsure.isEmpty && deleted == 0 {
                    Text("It had already moved some items. Sweep could not find them in the Trash.")
                }
                if deleted > 0 {
                    Text("\(deleted) item(s) that were in the Trash had already been deleted for good.")
                }
                ForEach(unsure) { outcome in
                    note("\(outcome.displayName): \(outcome.reason ?? "Look for it in the Trash.")")
                }
                HStack {
                    if model.isUndoing {
                        ProgressView().controlSize(.small)
                        Text("Putting things back…")
                    } else {
                        if !restorable.isEmpty {
                            Button("Put Back") { model.putBackRecovered() }
                                .buttonStyle(.borderedProminent)
                        }
                        Button(restorable.isEmpty ? "OK" : "Leave in Trash") { model.dismissRecovered() }
                    }
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(16)
        .frame(maxWidth: 520, alignment: .leading)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 12))
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.callout).foregroundStyle(.secondary)
    }
}

struct PermissionBanner: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Sweep does not have Full Disk Access", systemImage: "lock")
                .font(.headline)
            Text(FullDiskAccess.explanation)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Open Privacy & Security…") { model.openFullDiskAccessSettings() }
                Button("Scan anyway") { model.startScan() }
                    .buttonStyle(.link)
            }
        }
        .padding(16)
        .frame(maxWidth: 520, alignment: .leading)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 12))
    }
}

struct HistoryStrip: View {
    @Environment(AppModel.self) private var model
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if let last = model.history.first {
            HStack(spacing: 12) {
                Label("Last cleanup \(last.finished.formatted(.relative(presentation: .named))): \(last.sizePhrase). All cleanups: \(model.history.sizePhrase).",
                      systemImage: "clock.arrow.circlepath")
                    .foregroundStyle(.secondary)
                Button("History…") { openWindow(id: "history") }
                    .buttonStyle(.link)
            }
            .font(.callout)
        }
    }
}

// MARK: - Protection while it runs

/// The protection line. While a check is running it says so and gives no verdict; a stopped or
/// failed one says that. Only a finished check reaches `ProtectionStatusRow`.
struct ProtectionRow: View {
    @Environment(AppModel.self) private var model
    /// Whether to offer a check when none has run.
    let offersCheck: Bool

    var body: some View {
        let protection = model.protection
        // Shown before and after a check: a changed file is not news that can wait for one.
        ForEach(protection.tamperWarnings + [protection.journalProblem].compactMap { $0 }, id: \.self) { warning in
            row {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                Text(warning).fixedSize(horizontal: false, vertical: true)
                Spacer()
            }
        }
        switch protection.run.state {
        case .running(let phase):
            row {
                ProgressView().controlSize(.small)
                Text("Still checking for malware: \(phase.title)"
                     + (protection.examined > 0 ? " · \(protection.examined) checked" : ""))
                Spacer()
                Button("Stop") { protection.cancel() }.buttonStyle(.link)
            }
        case .stopped:
            row {
                Text("The malware check was stopped, so it reached no result.")
                Spacer()
                checkButton
            }
        case .failed(let message):
            row {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                Text(message).fixedSize(horizontal: false, vertical: true)
                Spacer()
                checkButton
            }
        case .finished:
            if let finished = protection.report?.finished {
                Text("Malware check finished \(finished.formatted(date: .abbreviated, time: .shortened)).")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.top, 6)
            }
            ProtectionStatusRow()
        case .idle:
            if offersCheck {
                row {
                    Text("Malware has not been checked.").foregroundStyle(.secondary)
                    Spacer()
                    checkButton
                }
            }
        }
    }

    private var checkButton: some View {
        Button("Check for Malware") { model.protection.startScan() }.buttonStyle(.link)
            .disabled(model.isBusy)
    }

    private func row<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        HStack(spacing: 8, content: content)
            .font(.callout)
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
    }
}

// MARK: - Scanning

struct ScanningView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        if let category = model.expandedCategory, model.scanProgress.result(for: category) != nil {
            opened(category)
        } else {
            progress
        }
    }

    /// A finished category, to look at while the others are still being scanned.
    private func opened(_ category: SweepCategory) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Button("Back to Scan") { model.expandedCategory = nil }
                    .keyboardShortcut(.cancelAction)
                ProgressView().controlSize(.small)
                Text("Still scanning, so this list can change. You can choose what to clean when the scan finishes.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Cancel Scan", role: .cancel) { model.cancelScan() }
            }
            .padding(12)
            Divider()
            ItemList(category: category)
        }
    }

    private var progress: some View {
        VStack(spacing: 20) {
            Spacer()
            ProgressView()
                .controlSize(.large)
            Text("Looking through your home folder…")
                .font(.title3)
            Text("Nothing is deleted during a scan. Open a finished category to look through it.")
                .font(.callout)
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 6) {
                ForEach(SweepCategory.allCases, id: \.self) { category in
                    Button { model.expandedCategory = category } label: {
                        ScanningRow(category: category).contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(model.scanProgress.result(for: category) == nil)
                }
            }
            .frame(width: 360)
            .padding(16)
            .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 12))

            Text("Found so far: \(Format.bytes(model.scanProgress.totalBytes))")
                .font(.callout.monospacedDigit())
                .foregroundStyle(.secondary)
                .contentTransition(reduceMotion ? .identity : .numericText())
                .animation(reduceMotion ? nil : .smooth(duration: 0.25), value: model.scanProgress.totalBytes)

            if let phase = model.protection.phase {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Protection: \(phase.title)")
                    if model.protection.examined > 0 {
                        Text("\(model.protection.examined) checked").foregroundStyle(.tertiary)
                    }
                }
                .font(.callout)
                .foregroundStyle(.secondary)
                .accessibilityElement(children: .combine)
            }

            Button("Cancel", role: .cancel) { model.cancelScan() }
                .keyboardShortcut(.cancelAction)
            Spacer()
        }
        .padding(32)
    }
}

struct ScanningRow: View {
    @Environment(AppModel.self) private var model
    let category: SweepCategory

    var body: some View {
        let result = model.scanProgress.result(for: category)
        HStack(spacing: 8) {
            if let result {
                // A tick only for a category that was read in full.
                if !result.readInFull {
                    Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.orange)
                } else {
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                }
            } else if model.scanningCategories.contains(category) {
                ProgressView().controlSize(.small)
            } else {
                Image(systemName: "circle.dotted").foregroundStyle(.tertiary)
            }
            Text(category.title)
                .foregroundStyle(result == nil ? .secondary : .primary)
            Spacer()
            if let result {
                Text(summary(result))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                Image(systemName: "chevron.right").foregroundStyle(.tertiary).accessibilityHidden(true)
            }
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }

    private func summary(_ result: CategoryResult) -> String {
        if result.failure != nil { return "not scanned" }
        let counted = result.removableCount == 0 ? "" : "\(result.removableCount) · \(Format.bytes(result.totalBytes))"
        let found = [counted, result.shownOnlyNote ?? ""].filter { !$0.isEmpty }.joined(separator: " ")
        guard !result.readInFull else { return found.isEmpty ? "nothing found" : found }
        return found.isEmpty ? "could not check" : found + ", partly checked"
    }
}

// MARK: - Results

struct ResultsView: View {
    @Environment(AppModel.self) private var model
    @State private var confirming = false

    var body: some View {
        @Bindable var model = model
        VStack(spacing: 0) {
            // A threat gets its own decision surface above the cleanup results rather than a
            // row inside them. (Vault: UI Integration Design.)
            ThreatBanner()
            if let report = model.report, report.allItems.isEmpty {
                EmptyResultsView(report: report)
            } else {
                // An explicit two-pane layout rather than NavigationSplitView: the split view
                // negotiates its own window sizing and pushed the detail column outside the
                // window frame in this single-window app.
                HStack(spacing: 0) {
                    CategorySidebar()
                        .frame(width: 340)
                    Divider()
                    Group {
                        if let category = model.expandedCategory {
                            ItemList(category: category)
                        } else {
                            ContentUnavailableView("Select a category", systemImage: "sidebar.left")
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                .frame(maxHeight: .infinity)
            }
            if let note = NeverShow.note(hidden: model.neverShown) {
                Text(note)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .padding(.top, 6)
            }
            if let report = model.report { LeftOutLists(report: report) }
            if let line = model.report?.hiddenLine {
                Text(line)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .padding(.vertical, 6)
            }
            Divider()
            // Protection is reachable from here whatever it found: a security feature that
            // only appears when something is wrong cannot be checked, only reacted to.
            ProtectionRow(offersCheck: true)
            Divider()
            ResultsFooter(confirming: $confirming)
        }
        .confirmationDialog(confirmTitle, isPresented: $confirming) {
            Button(trashCount == model.selection.count ? "Delete Permanently" : "Clean",
                   role: .destructive) { model.runCleanup() }
            Button("Cancel", role: .cancel) {}
                .keyboardShortcut(model.selection.cancelIsDefault ? .defaultAction : .cancelAction)
        } message: {
            Text(model.selection.confirmMessage)
        }
    }

    private var confirmTitle: String {
        "Clean \(model.selection.count) item(s), \(Format.bytes(model.selectedBytes))?"
    }

    private var trashCount: Int { model.selection.trashCount }
}

struct EmptyResultsView: View {
    @Environment(AppModel.self) private var model
    let report: ScanReport

    var body: some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: report.checkedEverything ? "checkmark.circle" : "exclamationmark.circle")
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(report.checkedEverything ? .green : .orange)
            let words = NeverShow.emptyResults(checkedEverything: report.checkedEverything, hidden: model.neverShown)
            Text(words.title).font(.title2)
            Text(words.detail)
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)
            ForEach(report.uncheckedRoots, id: \.self) { root in
                Text("Could not check \(root)")
                    .font(.callout.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
                    .frame(maxWidth: 460)
            }
            ForEach(report.categories.filter { !$0.readInFull && !$0.wasBlocked }) { result in
                Text(result.failure != nil ? "\(result.category.title) could not be scanned. Scan again."
                     : "\(result.category.title): \(result.skipped.count) location(s) could not be read.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            if report.limitedByPermissions {
                Text("Some locations were hidden from Sweep by macOS. Granting Full Disk Access would let it look in those too.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
            }
            ProtectionSummary()
                .frame(maxWidth: 460)
            BrowserExtensionsSection()
                .frame(maxWidth: 460)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct CategorySidebar: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        List(selection: $model.expandedCategory) {
            ForEach(model.report?.categories ?? []) { result in
                CategoryRow(result: result)
                    .tag(result.category)
            }
        }
        .listStyle(.sidebar)
    }
}

struct CategoryRow: View {
    @Environment(AppModel.self) private var model
    let result: CategoryResult
    @State private var confirmingTrash = false

    var body: some View {
        HStack(spacing: 10) {
            // A genuine tri-state control: a partly-selected category clears on click rather
            // than expanding the selection, which is the destructive direction to guess wrong.
            Button {
                let state = model.selectionState(for: result.category)
                // Cleaning these deletes them for good, so ticking them all is asked about first.
                if state == false && result.category == .trash {
                    confirmingTrash = true
                } else {
                    model.setSelection(for: result.category, selected: state == false)
                }
            } label: {
                Image(systemName: checkboxSymbol)
                    .foregroundStyle(model.selectionState(for: result.category) == false
                                     ? AnyShapeStyle(.secondary) : AnyShapeStyle(.tint))
                    .imageScale(.large)
            }
            .buttonStyle(.borderless)
            .disabled(!result.items.contains(where: \.isSelectable))
            .help(selectionHelp)
            .accessibilityLabel("\(result.category.title): \(selectionHelp)")
            .confirmationDialog("Select everything in the Trash?", isPresented: $confirmingTrash) {
                Button("Select All", role: .destructive) {
                    model.setSelection(for: result.category, selected: true)
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Cleaning items that are already in the Trash deletes them for good. This cannot be undone.")
            }

            Image(systemName: result.category.symbol)
                .font(.title3)
                .foregroundStyle(.tint)
                .frame(width: 26)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(result.category.title).font(.body).lineLimit(1)
                Text(subtitle)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            // A blocked category has no honest number to show, so it shows none.
            VStack(alignment: .trailing, spacing: 2) {
                Text(!result.readInFull && result.items.isEmpty ? "—" : Format.bytes(result.totalBytes))
                    .font(.body.monospacedDigit())
                    .foregroundStyle(result.items.isEmpty ? .tertiary : .secondary)
                if let note = result.shownOnlyNote {
                    Text(note).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }

    private var checkboxSymbol: String {
        switch model.selectionState(for: result.category) {
        case true: "checkmark.square.fill"
        case false: "square"
        default: "minus.square.fill"
        }
    }

    private var selectionHelp: String {
        if !result.items.contains(where: \.isSelectable) { return "nothing here can be selected" }
        return switch model.selectionState(for: result.category) {
        case true: "everything selected, click to clear"
        case false: "nothing selected, click to select all"
        default: "partly selected, click to clear"
        }
    }

    private var subtitle: String {
        if result.failure != nil { return "Could not be scanned" }
        if result.wasBlocked && result.items.isEmpty { return "Blocked by macOS" }
        if result.items.isEmpty && result.readInFull && model.hiddenByChoice[result.category] != nil {
            return "All hidden by you"
        }
        if result.items.isEmpty { return result.readInFull ? "Nothing found" : "Could not check all of it" }
        let selected = result.items.filter { model.selection.contains($0.id) }.count
        let unread = result.readInFull ? "" : ", some not checked"
        if result.removableCount == 0 { return "Shown only" + unread }
        return "\(selected) of \(result.removableCount) selected" + unread
    }
}

struct ItemList: View {
    @Environment(AppModel.self) private var model
    let category: SweepCategory
    @State private var highlighted: UUID?
    @State private var inspected: UUID?
    @State private var search = ""
    @State private var order = ItemOrder.suggested
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// While the scan runs the list comes from its progress and is for looking at only.
    private var result: CategoryResult? {
        model.phase == .scanning ? model.scanProgress.result(for: category) : model.result(for: category)
    }
    private var items: [Item] { result?.items ?? [] }

    var body: some View {
        HStack(spacing: 0) {
            column
            if let item = items.first(where: { $0.id == inspected }) {
                Divider()
                ItemInspector(item: item) { inspected = nil }
                    .frame(width: 270)
            }
        }
        // A new category starts with its own list.
        .onChange(of: category) { inspected = nil; highlighted = nil; search = "" }
    }

    @ViewBuilder private var column: some View {
        @Bindable var model = model
        let result = result
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                Text(category.title).font(.title.weight(.semibold))
                Text(category.consequence)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let failure = result?.failure {
                    Label(failure.message, systemImage: "exclamationmark.triangle")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
                if let result, result.wasBlocked, !result.items.isEmpty {
                    Label("Could not check \(result.unreadableRoots.joined(separator: ", ")). This list is not complete.",
                          systemImage: "lock")
                        .font(.callout)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let skipped = result?.skipped, !skipped.isEmpty {
                    SkipSummary(skipped: skipped)
                }
            }
            .padding(20)

            Divider()

            if items.isEmpty {
                if result?.wasBlocked == true {
                    BlockedRootNotice(roots: result?.unreadableRoots ?? [])
                } else if result?.failure != nil {
                    ContentUnavailableView("Could not check this", systemImage: "exclamationmark.triangle",
                                           description: Text("The scan of this category did not finish. Scan again."))
                } else if let hidden = NeverShow.emptied(hidden: model.hiddenByChoice[category] ?? 0,
                                                       readInFull: result?.readInFull != false) {
                    ContentUnavailableView("Nothing to show here", systemImage: "eye.slash", description: Text(hidden))
                } else if result?.readInFull == false {
                    ContentUnavailableView("Not everything here could be checked", systemImage: "exclamationmark.triangle",
                                           description: Text("Sweep found nothing in what it could read. It does not know what is in the rest."))
                } else {
                    ContentUnavailableView("Nothing found here", systemImage: "tray",
                                           description: Text("Sweep checked this category and found nothing."))
                }
            } else {
                let all = items
                let shown = order.arrange(all, search: search)
                HStack(spacing: 8) {
                    TextField("Search this list", text: $search)
                        .textFieldStyle(.roundedBorder)
                    Picker("Sort", selection: $order) {
                        ForEach(ItemOrder.allCases) { Text($0.title).tag($0) }
                    }
                    .fixedSize()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                if shown.count < all.count {
                    Text("Showing \(shown.count) of \(all.count). Rows the search hides keep their ticks.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 16)
                }
                List(selection: $highlighted) {
                    ProjectRows(items: shown) { item in
                        ItemRow(item: item, isInspected: inspected == item.id) {
                            inspected = inspected == item.id ? nil : item.id
                        }
                        .tag(item.id)
                    }
                }
                .animation(reduceMotion ? nil : .snappy(duration: 0.2), value: order)
                .listStyle(.inset)
                .onKeyPress(.space) {
                    guard let item = items.first(where: { $0.id == highlighted })
                    else { return .ignored }
                    model.quickLook(item)
                    return .handled
                }
                .quickLookPreview($model.previewURL)
                // A file flagged while it is on screen must not stay there.
                .onChange(of: model.protection.flaggedPaths) { model.previewURL = nil }
            }
        }
    }
}

struct SkipSummary: View {
    @Environment(AppModel.self) private var model
    let skipped: [SkipRecord]
    @State private var expanded = false

    var body: some View {
        DisclosureGroup(isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 2) {
                ForEach(skipped.prefix(50), id: \.self) { record in
                    Text("\(describe(record.reason)): \(record.path)")
                        .font(.callout.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                if skipped.count > 50 {
                    Text("…and \(skipped.count - 50) more.").font(.callout).foregroundStyle(.tertiary)
                }
            }
            .padding(.top, 4)
        } label: {
            Text("\(skipped.count) location(s) could not be read")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    private func describe(_ reason: SkipRecord.Reason) -> String {
        switch reason {
        case .permissionDenied, .notPermittedNeedsFullDiskAccess: "macOS denied access"
        case .vanished: "disappeared while scanning"
        case .unreadable: "unreadable"
        case .crossedVolume: "on another volume"
        case .symlink: "is a link"
        case .depthLimit: "nested too deeply"
        case .budgetExceeded: "too many files to measure fully"
        case .cloudOnly: "in iCloud only, not downloaded"
        }
    }
}

struct ItemRow: View {
    @Environment(AppModel.self) private var model
    let item: Item
    let isInspected: Bool
    let inspect: () -> Void
    @State private var visual = RowVisual()

    var body: some View {
        let flagged = model.isFlagged(item)
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 12) {
                if !item.isSelectable || model.phase != .results {
                    // Nothing to tick: Sweep never removes these, or the scan is not finished.
                    Color.clear.frame(width: 14, height: 14).accessibilityHidden(true)
                } else {
                    Toggle("", isOn: Binding(get: { model.selection.contains(item.id) },
                                             set: { _ in model.toggle(item) }))
                        .labelsHidden()
                        .accessibilityLabel("Select \(item.displayName)")
                }

                // The picture answers "which app or file is this?" before any text is read.
                Group {
                    if flagged {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.title2).foregroundStyle(.orange)
                    } else if let image = visual.icon {
                        Image(nsImage: image).resizable().scaledToFit()
                            .overlay(alignment: .bottomTrailing) {
                                if visual.removedApp {
                                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                                }
                            }
                    } else {
                        Image(systemName: item.category.symbol)
                            .font(.title3)
                            .foregroundStyle(.tint)
                            .frame(width: 36, height: 36)
                            .background(.tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
                .frame(width: 36, height: 36)
                .accessibilityLabel("The malware check flagged this")
                .accessibilityHidden(!flagged)

                VStack(alignment: .leading, spacing: 2) {
                    Text(visual.appName ?? item.displayName)
                        .font(.body.weight(.semibold))
                        .lineLimit(1).truncationMode(.middle)
                    Text("\(item.category.kindLabel) · changed \(item.modified.formatted(.relative(presentation: .numeric, unitsStyle: .abbreviated)))")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    if let help = item.shownOnlyHelp {
                        Text("Shown only. " + help)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if item.removesEverywhere {
                        Text(Item.everywhereNote)
                            .font(.callout)
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 12)
                if item.risk != .safe && item.displayOnly != true { RiskBadge(risk: item.risk) }
                Text(Format.bytes(item.bytes))
                    .font(.body.monospacedDigit())
                    .frame(minWidth: 72, alignment: .trailing)
                Button(action: inspect) {
                    Image(systemName: isInspected ? "info.circle.fill" : "info.circle").imageScale(.large)
                }
                .buttonStyle(.borderless)
                .help(item.displayOnly == true ? "Details" : "Why Sweep suggests this")
                .accessibilityLabel(item.displayOnly == true
                    ? "Details for \(item.displayName)" : "Why Sweep suggests \(item.displayName)")
            }
        }
        .padding(.vertical, 4)
        .task(id: "\(item.path)|\(flagged)|\(model.protection.flaggedPaths.contains(item.path))") {
            visual = await ItemOwner.visual(for: item, policy: model.previewPolicy, flagged: flagged)
        }
        .contextMenu {
            Button("Quick Look") { model.quickLook(item) }
                .disabled(flagged)
            Button("Reveal in Finder") { model.reveal(item.path) }
            Button("Copy Path") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(item.path, forType: .string)
            }
            // The Trash is emptied from here, so nothing in it is hidden.
            if model.phase == .results && item.category != .trash {
                Divider()
                Button("Never Show This") { model.neverShow(item) }
                    .disabled(model.settingsNeedReview)
            }
        }
    }
}

/// The "why" for one row, beside the list.
struct ItemInspector: View {
    @Environment(AppModel.self) private var model
    let item: Item
    let close: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    Text(item.displayName).font(.headline).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button(action: close) { Image(systemName: "xmark.circle") }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Close details")
                }
                Text("\(item.fileCount) file(s) · \(Format.bytes(item.bytes))")
                    .font(.callout).foregroundStyle(.secondary)
                // Confidence is about a suggestion to remove, which a shown-only row is not.
                if item.displayOnly != true { ConfidenceRow(confidence: item.confidence) }
                ForEach(item.rationale, id: \.self) { reason in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(reason.rule).font(.callout.bold())
                        Text(reason.detail).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if model.settings.showTechnicalDetail {
                    Text(item.path).font(.callout.monospaced()).foregroundStyle(.tertiary)
                        .textSelection(.enabled)
                }
                Button("Show in Finder") { model.reveal(item.path) }
                    .buttonStyle(.link)
                    .font(.callout)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct RiskBadge: View {
    let risk: Risk

    var body: some View {
        Text(label)
            .font(.callout.weight(.medium))
            .padding(.horizontal, 9)
            .padding(.vertical, 3)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
            .accessibilityLabel("Risk: \(label)")
    }

    private var label: String {
        switch risk {
        case .safe: "Safe"
        case .review: "Your call"
        case .unknown: "Unidentified"
        case .protected: "Protected"
        }
    }

    private var color: Color {
        switch risk {
        case .safe: .green
        case .review: .orange
        case .unknown: .secondary
        case .protected: .red
        }
    }
}

struct ResultsFooter: View {
    @Environment(AppModel.self) private var model
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Binding var confirming: Bool

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(Format.bytes(model.selectedBytes))
                    .font(.title2.weight(.semibold).monospacedDigit())
                    .contentTransition(reduceMotion ? .identity : .numericText())
                    .animation(reduceMotion ? nil : .smooth(duration: 0.25), value: model.selectedBytes)
                Text("\(model.selection.count) item(s) selected" + extra)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button(model.selection.isEmpty ? "Select Recommended" : "Clear Selection") {
                model.selection.isEmpty ? model.selectRecommended() : model.clearSelection()
            }
            .buttonStyle(.link)
            Button("Start Over") { model.reset() }
            Button("Clean…") {
                confirming = true
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(model.selection.isEmpty || model.settingsNeedReview)
            .help(model.settingsNeedReview ? "Check your protected list first." : "")
        }
        .padding(16)
    }

    private var extra: String {
        guard let report = model.report else { return "" }
        if report.limitedByPermissions { return ". Some locations were hidden by macOS." }
        if !report.partial && !report.checkedEverything { return ". Some places could not be checked." }
        if report.partial { return ". The scan finished only partly." }
        return ""
    }
}

// MARK: - Cleaning

struct CleaningView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(spacing: 16) {
            Spacer()
            if let progress = model.cleanupProgress, progress.total > 0 {
                ProgressView(value: Double(progress.completed), total: Double(progress.total))
                    .frame(width: 320)
                    .accessibilityLabel("Cleanup progress")
                Text(progress.current).font(.callout).foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle).frame(width: 320)
                Text("\(progress.completed) of \(progress.total)").font(.callout).foregroundStyle(.tertiary)
            } else {
                ProgressView().controlSize(.large)
                Text("Cleaning up…").font(.title3)
            }
            Button("Stop", role: .cancel) { model.cancelCleanup() }
            Text("Stopping keeps whatever has already been moved to the Trash.")
                .font(.callout).foregroundStyle(.tertiary)
            Spacer()
        }
        .padding(32)
    }
}

// MARK: - Done

struct DoneView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(spacing: 0) {
            ThreatBanner()
            if let report = model.cleanupReport {
                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        header(report)
                        // Shown for as long as the items are still recoverable, not just during
                        // the countdown. A grace period that expires while the user is reading
                        // is a cliff, not a safety net.
                        if report.recoverable || model.undoResult != nil {
                            UndoBanner()
                        }
                        if !report.problems.isEmpty {
                            ProblemList(problems: report.problems)
                        }
                        if !report.succeeded.isEmpty {
                            SucceededList(outcomes: report.succeeded)
                        }
                    }
                    .padding(24)
                }
            }
            ProtectionRow(offersCheck: false)
            Divider()
            HStack {
                Spacer()
                // No Return shortcut while Put Back is on offer: leaving this screen takes it away.
                Button("Done") { model.reset() }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(model.canUndo ? nil : .defaultAction)
                    .disabled(model.isUndoing)
            }
            .padding(16)
        }
    }

    @ViewBuilder
    private func header(_ report: CleanupReport) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(report.cancelled ? "Cleanup stopped" : "Cleanup finished")
                .font(.title2)
            // Only what a re-check confirmed had left its place is counted.
            Text(model.undoResult.map { afterPutBack(report, $0) } ?? report.sizeSentence)
                .foregroundStyle(.secondary)
            if !report.problems.isEmpty {
                Text("\(report.problems.count) item(s) were left alone. Each one is listed below with the reason.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

extension DoneView {
    /// Once Put Back has run, "moved to Trash" would no longer be true.
    fileprivate func afterPutBack(_ report: CleanupReport, _ result: Restorer.Result) -> String {
        let back = result.failed.isEmpty ? "What went to the Trash has been put back."
            : "Some items could not be put back. Each one is listed below."
        guard report.freedBytes > 0 else { return back }
        let freed = CleanupReport.sizePhrase(moved: 0, freed: report.freedBytes,
                                             upTo: report.sizeIsUpperBound == true)
        return "\(freed). \(back)"
    }
}

struct UndoBanner: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let result = model.undoResult {
                Label("Put \(result.restored.count) item(s) back", systemImage: "arrow.uturn.backward")
                    .font(.headline)
                if !result.failed.isEmpty {
                    ForEach(result.failed, id: \.path) { failure in
                        Text("\(( failure.path as NSString).lastPathComponent): \(failure.reason)")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
            } else if model.isUndoing {
                HStack {
                    ProgressView().controlSize(.small)
                    Text("Putting things back…").font(.headline)
                }
            } else {
                HStack {
                    Label(model.cleanupReport?.putBackHeadline ?? "", systemImage: "trash")
                        .font(.headline)
                    Spacer()
                    Button(model.undoSecondsRemaining > 0
                           ? "Put Back (\(model.undoSecondsRemaining))"
                           : "Put Back") { model.undoCleanup() }
                        .buttonStyle(.borderedProminent)
                    if model.undoSecondsRemaining > 0 {
                        Button("Keep") { model.dismissUndo() }
                    }
                }
                Text("This stays available while you are on this screen. Afterwards what went to the Trash stays there, so you can still recover it until you empty it.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.4), in: RoundedRectangle(cornerRadius: 12))
    }
}

struct ProblemList: View {
    let problems: [ItemOutcome]

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Left alone").font(.headline)
            ForEach(problems) { outcome in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: outcome.status == .failed ? "xmark.circle" : "minus.circle")
                        .foregroundStyle(outcome.status == .failed ? .red : .orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(outcome.displayName)
                        Text(outcome.inUseBy.flatMap(appName).map { "Quit \($0) to clean this." }
                             ?? outcome.reason ?? "No reason recorded.")
                            .font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                }
                .accessibilityElement(children: .combine)
            }
        }
    }

    /// The app a person can quit, or nil when `who` is a background process: then the plain
    /// reason is shown. `inUseBy` is a bundle identifier, an app name or a process name.
    private func appName(_ who: String) -> String? {
        // An installed app keeps its name here after the user has quit it.
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: who) {
            return url.deletingPathExtension().lastPathComponent
        }
        let running = NSWorkspace.shared.runningApplications.contains {
            $0.activationPolicy != .prohibited
                && ($0.localizedName == who || $0.bundleURL?.deletingPathExtension().lastPathComponent == who)
        }
        return running ? who : nil
    }
}

struct SucceededList: View {
    let outcomes: [ItemOutcome]
    @State private var expanded = false

    var body: some View {
        DisclosureGroup(isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(outcomes) { outcome in
                    HStack {
                        Text(outcome.displayName).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(outcome.status == .deleted ? "deleted" : "in Trash")
                            .font(.callout).foregroundStyle(.secondary)
                        Text(Format.bytes(outcome.bytes)).font(.callout.monospacedDigit())
                    }
                }
            }
            .padding(.top, 6)
        } label: {
            Text("\(outcomes.count) item(s) removed").font(.headline)
        }
    }
}

// MARK: - Settings

/// Shown when the settings file could not be read. Cleaning stays off until it is answered.
struct SettingsReviewBanner: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.settingsNeedReview {
            VStack(alignment: .leading, spacing: 8) {
                Label("Check your protected list before cleaning", systemImage: "exclamationmark.triangle")
                    .font(.headline)
                Text([model.settingsProblem, "Cleaning is off until you confirm this list."]
                    .compactMap { $0 }.joined(separator: " "))
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if model.settings.protectedPaths.isEmpty {
                    Text("No protected folders.").font(.callout)
                }
                ForEach(model.settings.protectedPaths, id: \.self) { path in
                    Text(path).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                }
                HStack {
                    Button("Add…") { model.addProtectedPath() }
                    Button("This List Is Right") { model.confirmProtectedList() }
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.orange.opacity(0.1))
        } else if let problem = model.settingsProblem {
            // Nothing is blocked, but a changed copy must not go unsaid.
            HStack {
                Label(problem, systemImage: "exclamationmark.triangle")
                    .font(.callout)
                Spacer()
                Button("OK") { model.settingsProblem = nil }
            }
            .padding(16)
            .background(.orange.opacity(0.1))
        }
    }
}

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @State private var pathToRemove: String?

    var body: some View {
        @Bindable var model = model
        Form {
                Section("Protected paths") {
                    Text("Sweep never touches these, on top of the locations it always protects.")
                        .font(.callout).foregroundStyle(.secondary)
                    ForEach(model.settings.protectedPaths, id: \.self) { path in
                        HStack {
                            Text(path).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                            Spacer()
                            Button("Remove…") { pathToRemove = path }
                                .buttonStyle(.link)
                                .accessibilityLabel("Stop protecting \(path)")
                        }
                    }
                    Button("Add…") { model.addProtectedPath() }
                }
                if let rules = model.settings.trustRules, !rules.isEmpty {
                    Section("Trusted") {
                        Text("Sweep does not list these. Removing one takes effect at the next check.")
                            .font(.callout).foregroundStyle(.secondary)
                        ForEach(rules) { rule in
                            HStack {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(rule.name)
                                    Text(TrustControls.scope(of: rule))
                                        .font(.callout).foregroundStyle(.secondary)
                                        .lineLimit(1).truncationMode(.middle)
                                }
                                Spacer()
                                Button("Remove") {
                                    model.settings.trustRules?.removeAll { $0.id == rule.id }
                                    model.saveSettings()
                                }
                                .buttonStyle(.link)
                                .disabled(model.settingsNeedReview)
                                .accessibilityLabel("Stop trusting \(rule.name), \(TrustControls.scope(of: rule))")
                            }
                        }
                    }
                }
                if let hidden = model.settings.neverShow, !hidden.isEmpty {
                    Section("Never shown") {
                        Text("Sweep does not list these. Removing one lists it again at the next scan.")
                            .font(.callout).foregroundStyle(.secondary)
                        ForEach(hidden, id: \.self) { path in
                            HStack {
                                Text(path).font(.callout.monospaced()).lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Button("Remove") {
                                    model.settings.neverShow?.removeAll { $0 == path }
                                    model.saveSettings()
                                }
                                .buttonStyle(.link)
                                .disabled(model.settingsNeedReview)
                                .accessibilityLabel("Show \(path) again")
                            }
                        }
                    }
                }
                FeedKeySection()
                Section("Updates") {
                    LabeledContent("Version \(Bundle.main.shortVersion)") {
                        Button("Check for Updates…") { model.updates.checkNow() }
                            .disabled(model.updates.isWorking)
                    }
                    Text(model.updates.available.map { "Sweep \($0.version) is available. Install it from the main window." }
                         ?? model.updates.notice
                         ?? "Sweep checks GitHub once a day and asks before installing anything.")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Section("Advanced") {
                    Toggle("Show file paths and technical detail", isOn: $model.settings.showTechnicalDetail)
                        .onChange(of: model.settings.showTechnicalDetail) { model.saveSettings() }
                }
            }
            .formStyle(.grouped)
        .frame(width: 520, height: 420)
        .confirmationDialog("Stop protecting this?",
                            isPresented: Binding(get: { pathToRemove != nil },
                                                 set: { if !$0 { pathToRemove = nil } }),
                            presenting: pathToRemove) { path in
            Button("Stop Protecting", role: .destructive) {
                model.settings.protectedPaths.removeAll { $0 == path }
                model.saveSettings()
            }
            Button("Cancel", role: .cancel) {}
        } message: { path in
            Text("Sweep may list files in \(path) in future scans.")
        }
    }
}

/// The optional key for the feeds that ask for one. Kept in the Keychain, never shown again.
struct FeedKeySection: View {
    @Environment(AppModel.self) private var model
    @State private var key = ""

    private var typed: String { key.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        Section("Protection") {
            SecureField("abuse.ch Auth-Key", text: $key)
                .onSubmit(save)
            HStack {
                Button("Save Key", action: save)
                    .disabled(typed.isEmpty)
                if model.protection.hasFeedKey {
                    Button("Forget Saved Key") { store("") }
                }
            }
            Text(model.protection.hasFeedKey
                 ? "A key is saved in your Keychain."
                 : "Optional. Without a key, Update Definitions skips the abuse.ch feeds.")
                .font(.callout).foregroundStyle(.secondary)
            if let problem = model.protection.feedKeyProblem {
                Text(problem).font(.callout).foregroundStyle(.orange)
            }
        }
    }

    private func save() {
        guard !typed.isEmpty else { return }
        store(typed)
    }

    private func store(_ value: String) {
        guard model.protection.saveFeedKey(value) else { return }
        key = ""
        // An older copy still waiting in the settings file would be used after this one is gone.
        guard model.settings.threatFeedAuthKey != nil else { return }
        model.settings.threatFeedAuthKey = nil
        model.saveSettings()
    }
}

struct HistoryView: View {
    @Environment(AppModel.self) private var model
    @State private var query = ""

    var body: some View {
        VStack(alignment: .leading) {
            if !model.historyLoaded {
                ProgressView("Reading history…").frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if model.history.isEmpty {
                ContentUnavailableView("No cleanups yet", systemImage: "clock",
                                       description: Text("Sweep records every cleanup here, on this Mac only."))
            } else if query.isEmpty {
                List {
                    ForEach(model.history) { report in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(report.finished.formatted(date: .abbreviated, time: .shortened))
                            Text("\(report.sizePhrase) · \(report.succeeded.count) removed · \(report.problems.count) left alone")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }
                .searchable(text: $query, prompt: "Search cleaned items")
            } else {
                let matches = model.searchHistory(query)
                List {
                    if matches.isEmpty {
                        Text("Nothing matches “\(query)”.").foregroundStyle(.secondary)
                    }
                    ForEach(matches) { outcome in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(outcome.displayName).lineLimit(1).truncationMode(.middle)
                            Text("\(outcome.categoryTitle) · \(Format.bytes(outcome.bytes)) · \(outcome.status.rawValue)")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }
                .searchable(text: $query, prompt: "Search cleaned items")
            }
        }
        .padding()
    }
}

// MARK: - Blocked locations

/// Shown where a category would otherwise render as "nothing found". macOS refusing to let
/// Sweep read a folder must never be presented as that folder being empty.
struct BlockedRootNotice: View {
    @Environment(AppModel.self) private var model
    let roots: [String]

    var body: some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "lock.circle")
                .font(.system(size: 38, weight: .light))
                .foregroundStyle(.orange)
            Text("Sweep could not look here").font(.title3)
            Text("macOS blocked access to \(roots.count == 1 ? "this location" : "these locations"). "
                 + "This is not the same as the location being empty. Sweep does not know what is inside.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)
            VStack(alignment: .leading, spacing: 2) {
                ForEach(roots, id: \.self) { root in
                    Text(root)
                        .font(.callout.monospaced())
                        .foregroundStyle(.tertiary)
                        .lineLimit(1).truncationMode(.middle)
                }
            }
            Button("Open Privacy & Security…") { model.openFullDiskAccessSettings() }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding()
    }
}

// MARK: - Confidence

/// How well-evidenced the verdict is, shown as one more row of the item's reasoning.
///
/// Deliberately *not* a coloured badge on the row itself: on a list of ordinary caches, a green
/// "Strong evidence" chip reads as a security verdict and pulls the eye away from what the row
/// is actually about. The confidence still drives classification: this only changes how it is
/// presented. (`SafetyEngine` continues to require at least medium confidence for `.safe`.)
struct ConfidenceRow: View {
    let confidence: Confidence

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text("Confidence").font(.callout.bold())
            Text("\(strength): \(explanation)")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Confidence: \(strength). \(explanation)")
    }

    private var strength: String {
        switch confidence {
        case .high: "Strong"
        case .medium: "Good"
        case .low: "Weak"
        case .none: "None"
        }
    }

private var explanation: String {
        switch confidence {
        case .high: "macOS records this being opened, or its app is running right now."
        case .medium: "No open-record, but this is app-written data whose write time is a sound signal."
        case .low: "Only timestamps that do not establish whether it is used."
        case .none: "Sweep could not gather usable evidence, so it will not act on this."
        }
    }
}

// MARK: - Storage overview

/// Presents the volume's current figures on the same basis System Settings uses.
///
/// Refreshed every time this view appears, plus on app activation, wake, and volume
/// mount/unmount (see `AppModel.refreshStorage`). A read costs ~0.002 ms, so the figures are
/// simply always current. There is no cache to go stale and no loading state to show.
struct StoragePanel: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Storage").font(.headline)
                Spacer()
                Button("What Sweep covers…") { model.showingCoverage = true }
                    .buttonStyle(.link)
                    .font(.callout)
            }

            if let storage = model.storage {
                ProgressView(value: Double(storage.usedCapacity), total: Double(max(storage.totalCapacity, 1)))
                    .accessibilityHidden(true)
                Text("\(Format.bytes(storage.freeCapacity)) free of \(Format.bytes(storage.totalCapacity))")
                    .font(.body.monospacedDigit())
                    .help(storage.reclaimableByMacOS > 0
                          ? "Free space includes \(Format.bytes(storage.reclaimableByMacOS)) macOS can reclaim by itself, the same way System Settings counts it."
                          : "")
                SnapshotLine()
            } else {
                Label(model.storageError ?? "Storage information is unavailable.",
                      systemImage: "exclamationmark.triangle")
                    .font(.callout)
                    .foregroundStyle(.orange)
            }
        }
        .padding(16)
        .frame(maxWidth: 480, alignment: .leading)
        .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 12))
        // Every appearance of this panel re-reads the system figures.
        .onAppear { model.refreshStorage() }
        .sheet(isPresented: $model.showingCoverage) {
            CoverageSheet().onAppear { model.refreshStorage() }
        }
    }
}

struct CoverageSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                Text("What Sweep covers").font(.title2)
                Text("These are the categories macOS shows in System Settings › Storage. Cleaning removes files only from your home folder. A few places outside it are measured and shown, never removed. It does not estimate what it cannot measure, so several rows below carry no number.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(20)
            Divider()
            List(StorageCoverage.map) { entry in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(entry.macOSCategory).font(.headline)
                        Spacer()
                        CoverageBadge(level: entry.level)
                    }
                    Text(entry.explanation)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if !entry.sweepCategories.isEmpty {
                        Text("Sweep looks at: " + entry.sweepCategories.map(\.title).joined(separator: ", "))
                            .font(.callout)
                            .foregroundStyle(.tertiary)
                    }
                }
                .padding(.vertical, 4)
                .accessibilityElement(children: .combine)
            }
            Divider()
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(16)
        }
        .frame(width: 620, height: 560)
    }
}

struct CoverageBadge: View {
    let level: CoverageEntry.Level

    var body: some View {
        Text(label)
            .font(.callout.weight(.medium))
            .padding(.horizontal, 7).padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
    }

    private var label: String {
        switch level {
        case .covered: "Covered"
        case .partial: "Partly covered"
        case .notCovered: "Out of scope"
        }
    }

    private var color: Color {
        switch level {
        case .covered: .green
        case .partial: .orange
        case .notCovered: .secondary
        }
    }
}
