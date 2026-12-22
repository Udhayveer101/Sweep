import Foundation

/// Time Machine's local snapshots, for explaining hidden space. Read only: Sweep removes none.
public enum LocalSnapshots: Sendable, Equatable {
    case listed([String])
    case couldNotCheck

    /// Waits for `tmutil`, so call it off the main actor.
    public static func check(
        run: (String, [String], TimeInterval) -> CommandOutput? = { SystemCommand.run($0, $1, timeout: $2) }
    ) -> LocalSnapshots {
        guard let output = run("/usr/bin/tmutil", ["listlocalsnapshots", "/"], 10), output.status == 0
        else { return .couldNotCheck }
        var lines = output.text.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard lines.first?.hasPrefix("Snapshots for disk") == true else { return .couldNotCheck }
        lines.removeFirst()
        return lines.allSatisfy { $0.hasPrefix("com.apple.") } ? .listed(lines) : .couldNotCheck
    }
}
