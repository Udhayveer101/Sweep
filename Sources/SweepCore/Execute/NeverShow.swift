import Foundation

/// Rows the user never wants listed. It only hides: what is safe to clean is decided elsewhere,
/// and nothing is hidden while the settings await confirmation.
public enum NeverShow {
    public static func apply(_ settings: Settings, needsReview: Bool,
                             to report: ScanReport) -> (report: ScanReport, hidden: Int) {
        needsReview ? (report, 0) : settings.applyingNeverShow(to: report)
    }

    /// One category as it finishes, for the lists on screen while the scan runs.
    public static func apply(_ settings: Settings, needsReview: Bool, to result: CategoryResult) -> CategoryResult {
        let report = ScanReport(categories: [result], started: Date(), finished: Date(),
                                cancelled: false, limitedByPermissions: false)
        return apply(settings, needsReview: needsReview, to: report).report.categories[0]
    }

    /// How many rows each category lost.
    public static func hidden(from before: [Item], to after: [Item]) -> [SweepCategory: Int] {
        let kept = Set(after.map(\.id))
        return Dictionary(grouping: before.filter { !kept.contains($0.id) }, by: \.category).mapValues(\.count)
    }

    /// Said where a list is empty only because its rows are hidden.
    public static func emptied(hidden: Int, readInFull: Bool = true) -> String? {
        guard hidden > 0 else { return nil }
        let found = "Sweep found \(hidden) item(s) here, hidden because you chose Never Show This."
        return readInFull ? found : found + " Not everything here could be checked."
    }

    /// The screen for a scan that leaves no rows.
    public static func emptyResults(checkedEverything: Bool, hidden: Int) -> (title: String, detail: String) {
        if !checkedEverything {
            return ("Not everything could be checked",
                    (hidden == 0 ? "Sweep found nothing to remove in what it could read."
                        : "What Sweep found in what it could read is hidden because you chose Never Show This.")
                        + " It does not know what is in the rest.")
        }
        return hidden == 0
            ? ("Nothing worth cleaning",
               "Sweep looked in every location it covers and found nothing it would recommend removing. That is a good result, not an error.")
            : ("Nothing left to show",
               "What Sweep found is hidden because you chose Never Show This.")
    }

    public static func adding(_ path: String, to paths: [String]?) -> [String] {
        let paths = paths ?? []
        return paths.contains(path) ? paths : paths + [path]
    }

    public static func note(hidden: Int) -> String? {
        hidden == 0 ? nil : "\(hidden) item(s) hidden because you chose Never Show This. Settings lists them."
    }
}
