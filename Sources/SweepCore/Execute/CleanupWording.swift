import Foundation

/// What a cleanup achieved, in words. Moving something to the Trash frees no space until the
/// Trash is emptied, so the two are always said apart.
extension CleanupReport {
    public static func sizePhrase(moved: Int64, freed: Int64, upTo: Bool) -> String {
        func amount(_ bytes: Int64) -> String { (upTo ? "up to " : "") + Format.bytes(bytes) }
        var parts: [String] = []
        if freed > 0 { parts.append("\(amount(freed)) freed") }
        if moved > 0 { parts.append("\(amount(moved)) moved to Trash") }
        let phrase = parts.isEmpty ? "nothing freed" : parts.joined(separator: ", ")
        return phrase.prefix(1).uppercased() + phrase.dropFirst()
    }

    public var sizePhrase: String {
        Self.sizePhrase(moved: movedToTrashBytes, freed: freedBytes, upTo: sizeIsUpperBound == true)
    }

    /// The headline after a cleanup.
    public var sizeSentence: String {
        sizePhrase + "." + (movedToTrashBytes > 0 ? " Empty the Trash to free it." : "")
    }
}

extension Array where Element == CleanupReport {
    /// Every cleanup added together.
    public var sizePhrase: String {
        CleanupReport.sizePhrase(moved: reduce(0) { $0 + $1.movedToTrashBytes },
                                 freed: reduce(0) { $0 + $1.freedBytes },
                                 upTo: contains { $0.sizeIsUpperBound == true })
    }
}
