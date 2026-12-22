import Foundation

/// An app as the uninstaller's list shows it. Nothing is measured to build the list.
public struct ListedApp: Sendable, Hashable, Identifiable {
    public var id: String { path }
    public let path: String
    public let name: String

    /// Every app in these folders and one folder down, as far as the uninstaller reaches.
    public static func inFolders(_ roots: [String] = ["/Applications", NSHomeDirectory() + "/Applications"]) -> [ListedApp] {
        func entries(_ folder: String) -> [String] {
            if case .success(let found) = FS.children(of: folder) { return found }
            return []
        }
        func isApp(_ path: String) -> Bool { path.lowercased().hasSuffix(".app") }
        let paths = roots.flatMap { root in
            entries(root).flatMap { entry in
                if isApp(entry) { return [entry] }
                return FS.meta(entry)?.isDirectory == true ? entries(entry).filter(isApp) : []
            }
        }
        return paths
            .map { ListedApp(path: $0, name: (($0 as NSString).lastPathComponent as NSString).deletingPathExtension) }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    public static func matching(_ query: String, in apps: [ListedApp]) -> [ListedApp] {
        let query = query.trimmingCharacters(in: .whitespaces)
        return query.isEmpty ? apps : apps.filter { $0.name.localizedCaseInsensitiveContains(query) }
    }
}

/// The uninstaller never works beside a scan or a cleanup, nor without the protected list.
public enum UninstallBlock {
    public static func reason(busy: Bool, settingsNeedReview: Bool, recoveryFinished: Bool) -> String? {
        if settingsNeedReview { return "Check your protected list in Sweep's main window first." }
        if busy { return "Wait for the current scan or cleanup to finish." }
        return recoveryFinished ? nil : "Sweep is still checking the last cleanup."
    }
}

extension UninstallPlan {
    /// The files that arrive ticked. The app itself always goes.
    public var initiallyTicked: Set<UUID> { Set(files.filter(\.autoSelected).map(\.id)) }

    /// How many things the button moves, and their size.
    public func moving(_ ticked: Set<UUID>) -> (count: Int, bytes: Int64) {
        let chosen = (app.map { [$0] } ?? []) + files.filter { ticked.contains($0.id) }
        return (chosen.count, chosen.reduce(0) { $0 + $1.bytes })
    }

    public func confirmTitle(_ ticked: Set<UUID>) -> String {
        "Move \(moving(ticked).count) Item(s) to Trash"
    }

    /// The result screen's heading, which Put Back can change.
    public func resultTitle(_ report: CleanupReport, undo: Restorer.Result?) -> String {
        if appStayed(report) { return "\(name) was not uninstalled" }
        if let app, undo?.restored.contains(app.path) == true { return "\(name) is back" }
        return "\(name) was uninstalled"
    }
}

extension CleanupReport {
    /// What left its place, so lists that still show it can drop the rows.
    public var movedPaths: Set<String> { Set(succeeded.map(\.path)) }

    /// What a Put Back has not returned.
    public func stillMoved(after undo: Restorer.Result?) -> [ItemOutcome] {
        let back = Set(undo?.restored ?? [])
        return succeeded.filter { !back.contains($0.path) }
    }
}
