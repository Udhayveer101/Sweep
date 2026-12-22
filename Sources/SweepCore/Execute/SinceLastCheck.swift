import Foundation

/// The "since the last check" list in words. It never carries a command's arguments, which can
/// hold passwords.
public struct SinceLastCheck: Sendable {
    public struct Row: Sendable, Identifiable, Equatable {
        public let id: String
        public let title: String
        public let path: String
        public let program: String?
    }

    public let note: String
    public let problem: String?
    /// Newest first.
    public let rows: [Row]

    /// `complete` is the snapshot's: a check cut short cannot say what is gone.
    public init(_ comparison: ScanComparison, complete: Bool) {
        problem = comparison.problem
        rows = comparison.changes.map { change in
            let state = switch change.state {
            case .new: "New"
            case .changed: "Changed"
            case .removed: "Removed"
            }
            return Row(id: change.id,
                       title: "\(state) \(change.mechanism == nil ? "program" : "startup item")",
                       path: change.path, program: change.program)
        }
        var note = ""
        if let since = comparison.since {
            let date = since.formatted(date: .abbreviated, time: .shortened)
            note = comparison.changes.isEmpty
                ? "Nothing new or changed since the check of \(date)."
                : "Compared with the check of \(date)."
        } else if comparison.problem == nil {
            note = "There is no earlier check to compare with."
        }
        if !complete { note += " This check did not finish everything, so removed items are not listed." }
        self.note = note.trimmingCharacters(in: .whitespaces)
    }
}
