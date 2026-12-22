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

extension CleanupReport {
    /// Said above Put Back: never "everything" when some of it was deleted for good.
    public var putBackHeadline: String {
        let deleted = outcomes.filter { $0.status == .deleted }.count
        let trashed = outcomes.filter { $0.status == .trashed }.count
        guard deleted > 0 else { return "\(trashed) item(s) went to the Trash" }
        return "\(trashed) item(s) went to the Trash. \(deleted) deleted for good cannot be put back"
    }
}

extension ScanReport {
    /// The one collapsed line for what was found and not offered. Nil when nothing was hidden.
    public var hiddenLine: String? {
        guard hiddenCount > 0 else { return nil }
        return "\(hiddenCount) protected item(s), \(Format.bytes(hiddenBytes)), hidden in the folders Sweep checks"
    }
}

extension ScanReport {
    /// Folders Sweep could not look into, whatever it found elsewhere.
    public var uncheckedRoots: [String] { categories.flatMap(\.unreadableRoots) }

    /// True only when an empty result means there is nothing: every folder was read and every
    /// scanner finished.
    public var checkedEverything: Bool {
        categories.allSatisfy(\.readInFull) && !cancelled && !limitedByPermissions
    }

    /// Takes out rows that are no longer where the scan saw them, and returns them.
    public mutating func remove(under paths: Set<String>) -> [Item] {
        func gone(_ item: Item) -> Bool {
            paths.contains { item.path == $0 || FS.isDescendant(item.path, of: $0) }
        }
        let removed = allItems.filter(gone)
        for index in categories.indices { categories[index].items.removeAll(where: gone) }
        return removed
    }
}

extension CategoryResult {
    /// Nothing went unread. Only then does an empty list mean there is nothing there.
    public var readInFull: Bool {
        unreadableRoots.isEmpty && failure == nil
            && skipped.allSatisfy { $0.reason == .vanished || $0.reason == .symlink }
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
