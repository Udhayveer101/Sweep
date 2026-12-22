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

    public static func adding(_ path: String, to paths: [String]?) -> [String] {
        let paths = paths ?? []
        return paths.contains(path) ? paths : paths + [path]
    }

    public static func note(hidden: Int) -> String? {
        hidden == 0 ? nil : "\(hidden) item(s) hidden because you chose Never Show This. Settings lists them."
    }
}
