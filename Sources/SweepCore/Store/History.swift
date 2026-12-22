import Foundation

/// Local-only, append-only record of every cleanup run.
///
/// A history log is itself sensitive. It describes what was on the user's Mac, so it never
/// leaves the machine: Sweep only downloads (threat definitions and its own updates), and sends
/// nothing about the user's files.
/// (Vault: Improvement Opportunities #7, plus its stated privacy caveat.)
public actor HistoryStore {
    public let fileURL: URL
    private var cache: [CleanupReport]?
    /// The file holds something this version could not read, so it is set aside before the next
    /// write instead of being overwritten.
    private var fileIsDamaged = false

    static var defaultDirectory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Sweep", isDirectory: true)
    }

    public init(directory: URL? = nil) {
        self.fileURL = (directory ?? Self.defaultDirectory).appendingPathComponent("history.json")
    }

    public func all() -> [CleanupReport] {
        if let cache { return cache }
        var loaded: [CleanupReport] = []
        if FS.exists(fileURL.path) {
            // Entry by entry, so one run this version cannot read does not hide the others.
            if let data = try? Data(contentsOf: fileURL),
               let decoded = try? JSONDecoder.sweep.decode([Lossy<CleanupReport>].self, from: data) {
                loaded = decoded.compactMap(\.value)
                fileIsDamaged = loaded.count != decoded.count
            } else {
                fileIsDamaged = true
            }
        }
        cache = loaded
        return loaded
    }

    @discardableResult
    public func record(_ report: CleanupReport) -> Bool {
        var reports = all().filter { $0.id != report.id }
        reports.insert(report, at: 0)
        // Bounded so the log cannot grow without limit on a long-lived install.
        if reports.count > 200 { reports.removeLast(reports.count - 200) }
        cache = reports
        do {
            try FileManager.default.createDirectory(at: fileURL.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            if fileIsDamaged {
                guard FileSafekeeping.moveAside(fileURL) else { return false }
                fileIsDamaged = false
            }
            let data = try JSONEncoder.sweep.encode(reports)
            try data.write(to: fileURL, options: [.atomic])
            // Owner-only: the log lists paths that existed on this Mac.
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
            return true
        } catch {
            return false
        }
    }

    /// Case-insensitive search across item names, paths and categories.
    public func search(_ query: String) -> [ItemOutcome] {
        let q = query.lowercased()
        guard !q.isEmpty else { return all().flatMap(\.outcomes) }
        return all().flatMap(\.outcomes).filter {
            $0.displayName.lowercased().contains(q)
                || $0.path.lowercased().contains(q)
                || $0.categoryTitle.lowercased().contains(q)
        }
    }

    public func totalBytesFreed() -> Int64 {
        all().reduce(0) { $0 + $1.verifiedBytesFreed }
    }

    public func clear() {
        cache = []
        try? FileManager.default.removeItem(at: fileURL)
        // Or the cleared paths would come back at the next launch.
        try? FileManager.default.removeItem(at: CleanupJournal(directory: fileURL.deletingLastPathComponent()).fileURL)
    }
}

/// Decodes to nil instead of failing the array it sits in.
struct Lossy<Value: Decodable>: Decodable {
    let value: Value?
    init(from decoder: Decoder) throws { value = try? Value(from: decoder) }
}

extension JSONEncoder {
    static var sweep: JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        return e
    }
}

extension JSONDecoder {
    static var sweep: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }
}
