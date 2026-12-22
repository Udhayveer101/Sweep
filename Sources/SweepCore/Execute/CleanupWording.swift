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
        // Said by the list of protected items instead, when there is one.
        guard hiddenCount > 0, protectedItems.isEmpty else { return nil }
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

extension CategoryResult {
    /// Rows Sweep could clean. Shown-only rows are never counted among them.
    public var removableCount: Int { items.count(where: \.isSelectable) }
    public var shownOnlyBytes: Int64 { items.reduce(0) { $0 + ($1.isSelectable ? 0 : $1.bytes) } }

    /// "+ 2 GB shown only", or nil. Without it a total could read zero above large rows.
    public var shownOnlyNote: String? {
        items.allSatisfy(\.isSelectable) ? nil : "+ \(Format.bytes(shownOnlyBytes)) shown only"
    }
}

extension Item {
    /// Said on a row, and again before cleaning, for anything iCloud also holds.
    public static let everywhereNote = "Synced with iCloud: removes it on every device."

    /// Why a row has no checkbox, or how to remove it in the app that owns it.
    public var shownOnlyHelp: String? { isSelectable ? nil : rationale.first?.detail }
}

extension ItemSelection {
    /// What the clean confirmation says. What cannot be undone comes first.
    public var confirmMessage: String {
        var text = ""
        if trashCount > 0 {
            text += "\(trashCount) item(s) already in the Trash will be deleted for good. This cannot be undone. "
        }
        if !syncedNames.isEmpty {
            let named = syncedNames.prefix(3).joined(separator: ", ")
                + (syncedNames.count > 3 ? " and \(syncedNames.count - 3) more" : "")
            text += "\(syncedNames.count) item(s) synced with iCloud (\(named)): cleaning removes it on every device. "
        }
        let others = count - trashCount
        if others > 0 {
            text += "\(trashCount > 0 ? "The other \(others) item(s) go" : "Everything goes") to the Trash. You can put it back on the next screen, or recover it from the Trash until you empty it."
        }
        return text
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
