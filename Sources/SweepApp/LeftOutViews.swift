import SwiftUI
import SweepCore

/// What the scan found and will not offer, collapsed. No ticks and no actions.
struct LeftOutLists: View {
    let report: ScanReport

    var body: some View {
        ForEach(report.leftOutGroups) { group in
            LeftOutList(group: group)
        }
    }
}

private struct LeftOutList: View {
    let group: LeftOutGroup
    @State private var expanded = false

    var body: some View {
        DisclosureGroup(isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 4) {
                Text(group.note).font(.callout).foregroundStyle(.secondary)
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 6) {
                        ForEach(group.items) { item in
                            HStack(alignment: .top) {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text((item.path as NSString).abbreviatingWithTildeInPath)
                                        .font(.callout.monospaced())
                                        .lineLimit(1).truncationMode(.middle)
                                    Text(item.explanation).font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer(minLength: 12)
                                Text(Format.bytes(item.bytes)).font(.callout.monospacedDigit())
                            }
                            .accessibilityElement(children: .combine)
                        }
                    }
                }
                .frame(maxHeight: 180)
            }
            .padding(.top, 4)
        } label: {
            Text("\(group.title), \(Format.bytes(group.bytes))")
                .font(.callout).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 4)
    }
}

/// Explains hidden space in the storage panel. Sweep removes no snapshot.
struct SnapshotLine: View {
    @State private var snapshots: LocalSnapshots?

    var body: some View {
        Text(snapshots?.line ?? "Checking Time Machine local snapshots…")
            .font(.callout)
            .foregroundStyle(.secondary)
            .task {
                snapshots = await Task.detached(priority: .utility) { LocalSnapshots.check() }.value
            }
    }
}

/// The list's rows, with build folders under their project.
struct ProjectRows<Row: View>: View {
    let items: [Item]
    @ViewBuilder let row: (Item) -> Row

    var body: some View {
        ForEach(ProjectGroup.grouping(items)) { group in
            if let title = group.title {
                Section {
                    ForEach(group.items) { row($0) }
                } header: {
                    Text(title).help(group.id)
                }
            } else {
                ForEach(group.items) { row($0) }
            }
        }
    }
}
