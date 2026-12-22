import Foundation

/// The words around rule files that are waiting for the user's approval.
public enum RuleApproval {
    public struct File: Sendable, Identifiable, Equatable {
        public let name: String
        public let path: String
        public let reason: String
        public var id: String { path }

        public init(name: String, path: String, reason: String) {
            self.name = name
            self.path = path
            self.reason = reason
        }
    }

    public static func question(for file: File) -> String {
        "Sweep will use the rules in \(file.path) from the next check on. A rule file decides what is "
            + "reported as malware, so approve only one you added yourself or trust. If the file changes, "
            + "you are asked again."
    }

    /// What is left waiting after an attempt, and what to say about it.
    public static func result(of file: File, approved: Bool,
                              waiting: [File]) -> (waiting: [File], note: String) {
        approved
            ? (waiting.filter { $0.path != file.path }, "Approved \(file.name). Check again to use it.")
            : (waiting, "Could not approve \(file.name). Its file may be gone, or your Keychain refused Sweep.")
    }
}
