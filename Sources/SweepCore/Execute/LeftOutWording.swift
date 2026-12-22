import Foundation

/// One collapsed list of what a scan found and will not offer. Shown only.
public struct LeftOutGroup: Sendable, Identifiable {
    public let id: String
    public let title: String
    public let note: String
    public let bytes: Int64
    public let items: [LeftOut]

    init?(_ id: String, _ items: [LeftOut], _ noun: String, note: String) {
        guard !items.isEmpty else { return nil }
        self.id = id
        self.items = items.sorted { $0.bytes > $1.bytes }
        self.note = note
        bytes = items.reduce(0) { $0 + $1.bytes }
        title = "\(items.count) \(items.count == 1 ? "item" : "items") \(noun)"
    }
}

extension LeftOut {
    public var explanation: String {
        guard reason == .inUse, let app else { return reason.rawValue }
        return "\(app) is running. Quit it and scan again."
    }
}

extension ScanReport {
    public var leftOutGroups: [LeftOutGroup] {
        let protected = protectedItems
        // The count also covers what has no row of its own to list.
        let unlisted = hiddenCount - protected.count
        return [
            LeftOutGroup("inUse", inUse, "in use", note: "Quit the app and scan again."),
            LeftOutGroup("protected", protected, "protected",
                         note: "Sweep never removes these."
                             + (unlisted > 0 ? " \(unlisted) more are not listed here." : "")),
        ].compactMap { $0 }
    }
}

extension LocalSnapshots {
    public var line: String {
        switch self {
        case .couldNotCheck: "Time Machine local snapshots could not be checked."
        case .listed(let names) where names.isEmpty: "No Time Machine local snapshots."
        case .listed(let names):
            "\(names.count) Time Machine local \(names.count == 1 ? "snapshot" : "snapshots"). macOS removes "
                + "\(names.count == 1 ? "it" : "them") itself."
        }
    }
}

/// The rows of one list, under the project each build folder belongs to.
public struct ProjectGroup: Sendable, Identifiable {
    /// The project folder. Nil for rows that belong to none.
    public let project: String?
    public var items: [Item]
    public var id: String { project ?? "" }

    public var title: String? {
        guard let project else { return nil }
        let name = (project as NSString).lastPathComponent
        return items.contains(where: \.inActiveProject) ? "\(name), in active use" : name
    }

    /// Rows of no project come first, so none looks like part of the project above it. The rest
    /// keep the order they arrived in.
    public static func grouping(_ items: [Item]) -> [ProjectGroup] {
        var groups: [ProjectGroup] = []
        var index: [String: Int] = [:]
        var loose: [Item] = []
        for item in items {
            guard let project = item.project else {
                loose.append(item)
                continue
            }
            if let at = index[project] {
                groups[at].items.append(item)
            } else {
                index[project] = groups.count
                groups.append(ProjectGroup(project: project, items: [item]))
            }
        }
        return (loose.isEmpty ? [] : [ProjectGroup(project: nil, items: loose)]) + groups
    }
}
