import AppKit
import SwiftUI
import SweepCore

// MARK: - Verdict

extension ProtectionModel {
    func verdict(for report: MalwareReport) -> ProtectionVerdict {
        ProtectionVerdict.judge(report: report, flagged: threatPaths.count, system: system,
                                xprotect: xprotect, selfProblem: selfProblem != nil,
                                rulesFailed: !ruleSetProblems.isEmpty)
            .noting(review: report)
    }
}

extension ProtectionVerdict.Level {
    var symbol: String {
        switch self {
        case .warning: "exclamationmark.shield.fill"
        case .partial: "shield.lefthalf.filled"
        case .clean: "checkmark.shield"
        }
    }

    var tint: Color {
        switch self {
        case .warning: .orange
        case .partial: .secondary
        case .clean: .green
        }
    }
}

// MARK: - Threat banner

/// Shown above the cleanup results when the protection scan found something.
///
/// A threat must break out of the ordinary results grid rather than sitting beside "3 duplicate
/// files": junk is a quantity, malware is a category, and they deserve different decisions.
/// (Vault: UI Integration Design.)
struct ThreatBanner: View {
    @Environment(AppModel.self) private var model
    @State private var showingDetail = false

    var body: some View {
        let protection = model.protection
        if protection.hasThreats {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.shield.fill")
                    .font(.title2)
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(headline(protection))
                        .font(.headline)
                    Text(subhead(protection))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Review…") { showingDetail = true }
                    .buttonStyle(.borderedProminent)
            }
            .padding(14)
            .background(.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.orange.opacity(0.35)))
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .accessibilityElement(children: .combine)
            .sheet(isPresented: $showingDetail) { ProtectionDetailView() }
        }
    }

    private func headline(_ protection: ProtectionModel) -> String {
        let actionable = protection.report?.actionable.count ?? 0
        if actionable > 0 {
            return "\(actionable) item(s) match known malware"
        }
        return "\(protection.threats.count) item(s) worth reviewing"
    }

    private func subhead(_ protection: ProtectionModel) -> String {
        let actionable = protection.report?.actionable.count ?? 0
        if actionable > 0 {
            return "Sweep can move these to quarantine, where you can put them back."
        }
        return "Nothing matches known malware. These are unusual enough to be worth your eyes."
    }
}

// MARK: - Always-present status row

/// A compact, permanently-visible protection status line on the results screen.
///
/// Without this, a clean protection result is invisible and the quarantine, definitions and
/// update controls are unreachable. The UI would only surface security when something is
/// wrong, which is exactly backwards. The research is explicit that last-scan time, definitions
/// date and scanned scope should be permanently visible, because that is the cheapest trust a
/// scanner can offer. (Vault: Security Scan UX Principles, rule 3.)
struct ProtectionStatusRow: View {
    @Environment(AppModel.self) private var model
    @State private var showingDetail = false

    var body: some View {
        let protection = model.protection
        if let report = protection.report {
            let verdict = protection.verdict(for: report)
            HStack(spacing: 8) {
                Image(systemName: verdict.level.symbol)
                    .foregroundStyle(verdict.level.tint)
                    .accessibilityHidden(true)
                Text(verdict.headline)
                    .font(.callout)
                Text(detail(report, protection, verdict))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Spacer()
                Button("Protection…") { showingDetail = true }
                    .buttonStyle(.link)
                    .font(.callout)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .accessibilityElement(children: .combine)
            .sheet(isPresented: $showingDetail) { ProtectionDetailView() }
        }
    }

    private func detail(_ report: MalwareReport, _ protection: ProtectionModel,
                        _ verdict: ProtectionVerdict) -> String {
        // Weaknesses first: the line is cut off at the end when it is too long.
        var parts = verdict.weaknesses.filter { $0 != verdict.headline }
        if !verdict.unchecked.isEmpty {
            parts.append("could not check: " + verdict.unchecked.joined(separator: ", "))
        }
        parts.append("\(report.coverage.artifactsExamined) program(s) checked")
        if !report.coverage.unreadable.isEmpty {
            parts.append("\(report.coverage.unreadable.count) location(s) not checked")
        }
        if let offline = report.coverage.revocationUnchecked {
            parts.append("\(offline) certificate(s) not checked for revocation")
        }
        if let definitions = protection.definitions {
            parts.append(definitions.isStale() ? "definitions out of date" : "definitions current")
        } else {
            parts.append("no definitions downloaded")
        }
        return parts.joined(separator: " · ")
    }
}

// MARK: - Protection summary (clean state)

/// The zero-findings state. Roughly 99% of scans, and the screen that has to earn trust.
///
/// Deliberately quiet and factual. It reports what was examined, what was not, and how old the
/// definitions are; it never says "you are protected", because Sweep cannot know that.
/// (Vault: Security Scan UX Principles, rules 1-3.)
struct ProtectionSummary: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let protection = model.protection
        if let report = protection.report, !protection.hasThreats {
            VStack(alignment: .leading, spacing: 6) {
                if let selfProblem = protection.selfProblem {
                    Text(selfProblem)
                        .font(.callout)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                let verdict = protection.verdict(for: report)
                HStack(spacing: 6) {
                    Image(systemName: verdict.level.symbol)
                        .foregroundStyle(verdict.level.tint)
                        .accessibilityHidden(true)
                    Text(verdict.headline)
                        .font(.headline)
                }
                ForEach(verdict.weaknesses.filter { $0 != verdict.headline }, id: \.self) { weakness in
                    Text(weakness).font(.callout).foregroundStyle(.orange)
                }
                if ProtectionVerdict.advisesAfterAHit(flagged: protection.threatPaths.count) {
                    Text(ProtectionVerdict.afterAHit)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !verdict.unchecked.isEmpty {
                    Text("Could not check: \(verdict.unchecked.joined(separator: ", ")).")
                        .font(.callout)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text(coverage(report))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let definitions = protection.definitions {
                    Text(definitionsLine(definitions))
                        .font(.callout)
                        .foregroundStyle(definitions.isStale() ? AnyShapeStyle(.orange) : AnyShapeStyle(.tertiary))
                } else {
                    Text("No threat definitions have been downloaded yet, so only macOS's own signals were used.")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
                ForEach(ProtectionVerdict.systemLines(protection.system, xprotect: protection.xprotect),
                        id: \.self) { line in
                    Text(line).font(.callout).foregroundStyle(.tertiary)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 12))
            .accessibilityElement(children: .combine)
        }
    }

    private func coverage(_ report: MalwareReport) -> String {
        var parts = ["Examined \(report.coverage.artifactsExamined) program(s) and script(s)"]
        if report.coverage.artifactsTrusted > 0 {
            parts.append("\(report.coverage.artifactsTrusted) were signed by Apple or an identified developer")
        }
        var text = parts.joined(separator: "; ") + "."
        // "Could not look" must never read as "found nothing".
        if !report.coverage.unreadable.isEmpty {
            text += " \(report.coverage.unreadable.count) location(s) could not be checked: macOS would not let Sweep read them, or they are only in iCloud."
        }
        if let offline = report.coverage.revocationUnchecked {
            text += " Apple could not be asked whether \(offline) developer certificate(s) have been withdrawn, usually because this Mac is offline."
        }
        if report.cancelled { text += " The scan was stopped early, so this is a partial result." }
        return text
    }

    /// Says where the definitions came from as well as how old they are.
    ///
    /// Sweep's indicator feeds are authenticated by HTTPS and nothing more — nobody signs them —
    /// so the user is told that, and told what Sweep does about it. A scanner that will not say
    /// how much its own evidence is worth is asking to be trusted without evidence.
    private func definitionsLine(_ definitions: DefinitionsVersion) -> String {
        var text = definitions.isStale()
            ? "Threat definitions are out of date (\(definitions.summary)). Update them for a fuller check."
            : "Threat definitions: \(definitions.summary)."
        if definitions.trust == .unverified {
            text += " Because that source cannot be verified, matches against it are always shown for review and never removed automatically."
        }
        return text
    }
}

// MARK: - Browser extensions

/// Everything installed in the user's browsers, listed without judgement.
///
/// Sweep deliberately reaches no verdict here: there is no trustworthy identity source for browser
/// extensions the way there is for signed code, so a score would be a guess with a confidence
/// label on it. What macOS offers nowhere at all is the plain list — every extension that can read
/// your browsing, and what each one asked permission to do.
struct BrowserExtensionsSection: View {
    @Environment(AppModel.self) private var model
    @State private var expanded = false

    private var extensions: [BrowserExtension] { model.protection.browserExtensions }

    var body: some View {
        if !extensions.isEmpty {
            DisclosureGroup(isExpanded: $expanded) {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(extensions) { entry in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(entry.name).font(.callout)
                                Text(entry.browser)
                                    .font(.callout)
                                    .foregroundStyle(.secondary)
                                if !entry.hasUpdateURL {
                                    Text("no update source")
                                        .font(.callout)
                                        .foregroundStyle(.orange)
                                }
                            }
                            if let detail = permissionSummary(entry) {
                                Text(detail)
                                    .font(.callout)
                                    .foregroundStyle(.tertiary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    Text("Sweep does not judge browser extensions. This is a list of what is installed, so you can recognise anything you did not install yourself.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.top, 8)
            } label: {
                Text("Browser extensions (\(extensions.count))").font(.headline)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 12))
        }
    }

    private func permissionSummary(_ entry: BrowserExtension) -> String? {
        let all = entry.permissions + entry.hostPermissions
        guard !all.isEmpty else { return nil }
        return "Asks for: " + all.prefix(6).joined(separator: ", ")
            + (all.count > 6 ? ", and \(all.count - 6) more" : "")
    }
}

// MARK: - Detail

struct ProtectionDetailView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var confirming = false
    @State private var expanded: UUID?

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Protection")
                    .font(.title2.weight(.semibold))
                Spacer()
                Button("Done") { dismiss() }
            }
            .padding(16)

            Divider()

            List {
                if !model.protection.tamperWarnings.isEmpty {
                    Section("Sweep's own files") {
                        ForEach(model.protection.tamperWarnings, id: \.self) { warning in
                            Label(warning, systemImage: "exclamationmark.triangle")
                                .foregroundStyle(.orange)
                        }
                    }
                }
                if !model.protection.updateProblems.isEmpty {
                    Section("The last definitions update did not finish") {
                        ForEach(model.protection.updateProblems, id: \.feed) { problem in
                            Label("\(problem.feed): \(problem.reason)", systemImage: "arrow.clockwise.circle")
                                .foregroundStyle(.orange)
                        }
                    }
                }
                if !model.protection.outcomes.isEmpty {
                    Section("Results") {
                        ForEach(model.protection.outcomes) { outcome in
                            OutcomeRow(outcome: outcome)
                        }
                    }
                }
                if !model.protection.waitingRules.isEmpty || model.protection.approvalNote != nil {
                    RuleApprovalSection()
                }
                if let report = model.protection.report {
                    let verdict = model.protection.verdict(for: report)
                    if !verdict.weaknesses.isEmpty || !verdict.unchecked.isEmpty {
                        Section("Before you trust this result") {
                            ForEach(verdict.weaknesses, id: \.self) { weakness in
                                Label(weakness, systemImage: "exclamationmark.shield")
                                    .foregroundStyle(.orange)
                            }
                            ForEach(verdict.unchecked, id: \.self) { name in
                                Label("Could not check \(name)", systemImage: "questionmark.circle")
                                    .foregroundStyle(.orange)
                            }
                        }
                    }
                    Section("Apple's protection") {
                        ForEach(ProtectionVerdict.systemLines(model.protection.system,
                                                              xprotect: model.protection.xprotect),
                                id: \.self) { Text($0).font(.callout) }
                        Text(ProtectionVerdict.profilesLimit)
                            .font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if ProtectionVerdict.advisesAfterAHit(flagged: model.protection.threatPaths.count,
                                                      quarantined: model.protection.quarantined.count) {
                    Section("What to do now") {
                        Text(ProtectionVerdict.afterAHit).fixedSize(horizontal: false, vertical: true)
                    }
                }
                if !model.protection.threats.isEmpty {
                    Section("Found") {
                        ForEach(model.protection.threats) { finding in
                            FindingRow(finding: finding, expanded: $expanded)
                        }
                    }
                }
                if let review = model.protection.report?.review, !review.isEmpty {
                    Section("Worth a look") {
                        Text("Sweep does not call these threats. Whether each one belongs on your Mac is for you to judge.")
                            .font(.callout).foregroundStyle(.secondary)
                        ForEach(review) { ReviewRow(finding: $0) }
                    }
                }
                if let comparison = model.protection.comparison {
                    SinceLastCheckSection(comparison: comparison)
                }
                let unchecked = model.protection.findings.filter { $0.threat == .unknown }
                if !unchecked.isEmpty {
                    Section("Not checked") {
                        ForEach(unchecked) { finding in
                            FindingRow(finding: finding, expanded: $expanded)
                        }
                    }
                }
                ProtectionListSections()
                if let problem = model.protection.journalProblem {
                    Section("Quarantine") {
                        Label(problem, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                            .textSelection(.enabled)
                    }
                }
                if !model.protection.quarantined.isEmpty {
                    Section("Quarantined") {
                        ForEach(model.protection.quarantined) { entry in
                            QuarantineRow(entry: entry)
                        }
                    }
                }
                if !model.protection.removed.isEmpty {
                    Section("Moved to Trash") {
                        ForEach(model.protection.removed) { entry in
                            QuarantineRow(entry: entry)
                        }
                    }
                }
            }
            .listStyle(.inset)

            Divider()
            ProtectionFooter(confirming: $confirming)
        }
        .frame(minWidth: 680, minHeight: 480)
        .task { await model.protection.loadLists() }
        .confirmationDialog("Quarantine \(model.protection.selectedFindings.count) item(s)?",
                            isPresented: $confirming) {
            Button("Move to Quarantine", role: .destructive) {
                Task { await model.protection.quarantineSelected() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Nothing is deleted. Each item is moved somewhere it cannot run, and your own startup items that run it are stopped. You can put any of them back from this window.")
        }
    }
}

/// What starts by itself, the update settings and the Remediator log.
struct ProtectionListSections: View {
    @Environment(AppModel.self) private var model
    @State private var expanded = false

    var body: some View {
        if let lists = model.protection.lists {
            Section("macOS updates and scans") {
                ForEach(lists.updates, id: \.self) { Text($0).font(.callout) }
                Text(lists.remediator).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            Section("Runs automatically") {
                if lists.unreadableStartup > 0 {
                    Text("Could not check \(lists.unreadableStartup) startup location(s).")
                        .font(.callout).foregroundStyle(.orange)
                }
                DisclosureGroup("\(lists.startsItself.count) startup item(s) found", isExpanded: $expanded) {
                    ForEach(lists.startsItself) { item in
                        VStack(alignment: .leading, spacing: 1) {
                            Text("\(item.name) · \(item.how)").font(.callout)
                            Text(item.path).font(.callout).foregroundStyle(.tertiary)
                                .lineLimit(1).truncationMode(.middle)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
        } else {
            Section("Runs automatically") {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Reading startup items, update settings and logs…").font(.callout)
                }
            }
        }
    }
}

/// Rule files Sweep will not use until the user approves them.
struct RuleApprovalSection: View {
    @Environment(AppModel.self) private var model
    @State private var pending: RuleApproval.File?

    var body: some View {
        Section("Rule files not used") {
            ForEach(model.protection.waitingRules) { file in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(file.name)
                        Text(file.reason).font(.callout).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Approve…") { pending = file }
                        .accessibilityLabel("Approve \(file.name)")
                }
            }
            if let note = model.protection.approvalNote {
                Text(note).font(.callout)
            }
        }
        .confirmationDialog("Approve this rule file?",
                            isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
                            presenting: pending) { file in
            Button("Approve") { Task { await model.protection.approve(file) } }
            Button("Cancel", role: .cancel) {}
        } message: { file in
            Text(RuleApproval.question(for: file))
        }
    }
}

/// What changed since the check before this one.
struct SinceLastCheckSection: View {
    let comparison: SinceLastCheck
    @State private var expanded = false

    var body: some View {
        Section("Since the last check") {
            if let problem = comparison.problem {
                Label(problem, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
            if !comparison.note.isEmpty {
                Text(comparison.note).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            if !comparison.rows.isEmpty {
                DisclosureGroup("\(comparison.rows.count) change(s)", isExpanded: $expanded) {
                    ForEach(comparison.rows) { row in
                        VStack(alignment: .leading, spacing: 1) {
                            Text(row.title).font(.callout.weight(.medium))
                            ForEach([row.path, row.program.map { "Runs \($0)" }].compactMap { $0 }, id: \.self) {
                                Text($0).font(.callout).foregroundStyle(.tertiary)
                                    .lineLimit(1).truncationMode(.middle)
                            }
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
        }
    }
}

/// Something the report-only checks noticed. Nothing to tick and nothing to quarantine.
struct ReviewRow: View {
    @Environment(AppModel.self) private var model
    let finding: Finding

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(finding.displayName).font(.body.weight(.medium))
            Text(finding.path)
                .font(.callout).foregroundStyle(.secondary)
                .lineLimit(1).truncationMode(.middle)
            ForEach(Array(finding.signals.enumerated()), id: \.offset) { _, signal in
                Text(signal.detail).font(.callout).fixedSize(horizontal: false, vertical: true)
            }
            Button("Reveal in Finder") { model.protection.reveal(finding.path) }
                .buttonStyle(.link).font(.callout)
        }
        .padding(.vertical, 2)
    }
}

/// One finding, with its evidence available in a click.
///
/// Every row can answer "why was this flagged?": the malware analogue of the cleanup side's
/// per-item rationale, which the app already surfaces.
struct FindingRow: View {
    @Environment(AppModel.self) private var model
    let finding: Finding
    @Binding var expanded: UUID?
    @State private var offer: TrustRule.Offer?
    @State private var question: TrustControls.Question?

    private var isExpanded: Bool { expanded == finding.id }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                if finding.threat.isThreat {
                    Toggle("", isOn: Binding(
                        get: { model.protection.selection.contains(finding.id) },
                        set: { _ in model.protection.toggle(finding) }))
                    .labelsHidden()
                    .accessibilityLabel("Select \(finding.displayName)")
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(finding.displayName).font(.body.weight(.medium))
                    Text(finding.path)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                ThreatBadge(threat: finding.threat, confidence: finding.confidence)
            }

            Text(finding.summary)
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            // Said before the button is pressed, since quarantining can reach these too.
            if let others = finding.otherPersistence, !others.isEmpty {
                Text("Also run at startup by: \(others.map(\.configPath).joined(separator: ", "))")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack(spacing: 12) {
                Button(isExpanded ? "Hide evidence" : "Show evidence") {
                    expanded = isExpanded ? nil : finding.id
                }
                .buttonStyle(.link)
                .font(.callout)
                Button("Reveal in Finder") { model.protection.reveal(finding.path) }
                    .buttonStyle(.link)
                    .font(.callout)
                if TrustControls.offers(for: finding, needsReview: model.settingsNeedReview) {
                    if let rule = offer?.item {
                        Button("Trust This Item…") { question = TrustControls.question(for: rule) }
                            .buttonStyle(.link)
                            .font(.callout)
                    }
                    if let rule = offer?.developer {
                        Button("Trust This Developer…") { question = TrustControls.question(for: rule) }
                            .buttonStyle(.link)
                            .font(.callout)
                    }
                }
                if let pid = finding.runningPID {
                    Text("Running now (pid \(pid))")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
            }

            if isExpanded {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(finding.signals.enumerated()), id: \.offset) { _, signal in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "circle.fill")
                                .font(.system(size: 4))
                                .padding(.top, 6)
                                .foregroundStyle(.tertiary)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(signal.detail).font(.callout)
                                Text(signal.name.map { "\(signal.source): \($0)" } ?? signal.source)
                                    .font(.callout)
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                    if let persistence = finding.persistence {
                        Text("Startup entry: \(persistence.configPath)")
                            .font(.callout)
                            .foregroundStyle(.tertiary)
                    }
                    Text(finding.threat.meaning)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.top, 2)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
            }
        }
        .padding(.vertical, 4)
        // Reads the signature and contents, so off the main actor.
        .task(id: finding.id) {
            guard finding.threat.isThreat else { return }
            let finding = finding
            offer = await Task.detached { TrustRule.offer(for: finding) }.value
        }
        .confirmationDialog(question?.title ?? "",
                            isPresented: Binding(get: { question != nil }, set: { if !$0 { question = nil } }),
                            presenting: question) { question in
            Button("Trust") { model.trust(question.rule, hiding: finding) }
            Button("Cancel", role: .cancel) {}
        } message: { question in
            Text(question.message)
        }
    }
}

struct ThreatBadge: View {
    let threat: ThreatClass
    let confidence: ThreatConfidence

    var body: some View {
        VStack(alignment: .trailing, spacing: 2) {
            Text(threat.title)
                .font(.callout.weight(.medium))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(tint.opacity(0.18), in: Capsule())
                .foregroundStyle(tint)
            Text(confidenceText)
                .font(.callout)
                .foregroundStyle(.tertiary)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(threat.title), \(confidenceText)")
    }

    private var tint: Color {
        switch threat {
        case .knownMalware, .maliciousPersistence: .red
        case .suspicious: .orange
        case .pua: .yellow
        case .unknown: .secondary
        case .clean: .green
        }
    }

    private var confidenceText: String {
        switch confidence {
        case .high: "certain"
        case .medium: "likely"
        case .low: "unconfirmed"
        }
    }
}

struct QuarantineRow: View {
    @Environment(AppModel.self) private var model
    let entry: QuarantineEntry
    @State private var pending: PutBackStep?
    @State private var confirmingTrash = false

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.displayName).font(.body)
                Text(entry.originalPath)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(history)
                    .font(.callout)
                    .foregroundStyle(.tertiary)
            }
            Spacer()
            Button("Put Back") {
                let step = putBackStep
                if step == .now {
                    Task { await model.protection.restore(entry) }
                } else {
                    pending = step
                }
            }
            if entry.removed == nil {
                Button("Move to Trash") { confirmingTrash = true }
                    .foregroundStyle(.red)
            }
        }
        .padding(.vertical, 2)
        .confirmationDialog("Put back \(entry.displayName)?",
                            isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }),
                            presenting: pending) { step in
            switch step {
            case .ask(_, let confirmed):
                Button("Put Back", role: .destructive) {
                    Task { await model.protection.restore(entry, confirmed: confirmed) }
                }
            case .chooseFolder:
                Button("Choose Folder…") { chooseFolder() }
            case .now:
                EmptyView()
            }
            Button("Cancel", role: .cancel) {}
        } message: { step in
            Text(step.message)
        }
        .confirmationDialog("Move \(entry.displayName) to the Trash?", isPresented: $confirmingTrash) {
            Button("Move to Trash", role: .destructive) { Task { await model.protection.moveToTrash(entry) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("It still cannot run from the Trash. You can put it back from this window until you empty the Trash.")
        }
    }

    private var putBackStep: PutBackStep {
        let held = model.protection.quarantined + model.protection.removed
        return PutBackStep.decide(entry, partner: held.first { $0.id == entry.linked },
                                  trust: model.protection.entryTrust,
                                  stoppedMatching: model.protection.restorable.contains { $0.id == entry.id })
    }

    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.canCreateDirectories = true
        panel.message = "Choose a folder to put \(entry.displayName) in."
        panel.prompt = "Put It Here"
        guard panel.runModal() == .OK, let folder = panel.url?.path else { return }
        Task { await model.protection.restore(entry, into: folder) }
    }

    private var history: String {
        var text = "Quarantined \(entry.quarantined.formatted(.relative(presentation: .named)))"
        if let removed = entry.removed {
            text += ", moved to Trash \(removed.formatted(.relative(presentation: .named)))"
        }
        return text + (entry.detectionName.map { ": \($0)" } ?? "")
    }
}

struct OutcomeRow: View {
    let outcome: QuarantineOutcome

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: icon)
                .foregroundStyle(tint)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(outcome.displayName).font(.callout)
                // Put back somewhere else than it came from, so say where.
                if outcome.status == .restored {
                    Text(outcome.path).font(.callout.monospaced()).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                }
                if let reason = outcome.reason {
                    Text(reason).font(.callout).foregroundStyle(.secondary)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var icon: String {
        switch outcome.status {
        case .quarantined: "shield.fill"
        case .restored: "arrow.uturn.backward.circle"
        case .trashed: "trash"
        case .refused: "hand.raised"
        case .failed: "exclamationmark.triangle"
        case .needsRestart: "arrow.clockwise.circle"
        }
    }

    private var tint: Color {
        switch outcome.status {
        case .quarantined, .restored, .trashed: .green
        case .refused, .needsRestart: .orange
        case .failed: .red
        }
    }
}

struct ProtectionFooter: View {
    @Environment(AppModel.self) private var model
    @Binding var confirming: Bool

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                if let selfProblem = model.protection.selfProblem {
                    Text(selfProblem)
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
                if let definitions = model.protection.definitions {
                    Text("Definitions: \(definitions.summary)"
                         + (definitions.trust == .unverified
                            ? " — matches are shown for review, never removed automatically" : ""))
                        .font(.callout)
                        .foregroundStyle(definitions.isStale() ? .orange : .secondary)
                } else {
                    Text("No threat definitions downloaded yet.")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
                if !model.protection.ruleSetProblems.isEmpty {
                    Text("Some rule sets did not load: \(model.protection.ruleSetProblems.joined(separator: "; "))")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
                if !model.protection.restorable.isEmpty {
                    Text("\(model.protection.restorable.count) quarantined item(s) no longer match anything, so you can put them back.")
                        .font(.callout)
                        .foregroundStyle(.green)
                }
            }
            Spacer()
            if model.protection.updating {
                ProgressView().controlSize(.small)
            }
            Button("Update Definitions") {
                Task { await model.protection.updateDefinitions(authKey: model.settings.threatFeedAuthKey) }
            }
            .disabled(model.protection.updating)
            Button("Quarantine \(model.protection.selectedFindings.count) Item(s)") { confirming = true }
                .buttonStyle(.borderedProminent)
                .disabled(model.protection.selectedFindings.isEmpty)
        }
        .padding(16)
    }
}
