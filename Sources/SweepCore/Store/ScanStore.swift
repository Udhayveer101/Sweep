import CryptoKit
import Foundation

/// What one malware check looked at, as the scanner hands it over.
public struct ScanSnapshot: Codable, Sendable {
    public struct Item: Codable, Sendable {
        public var path: String
        public var cdhash: String?
        public var teamID: String?
        public init(path: String, cdhash: String?, teamID: String?) {
            self.path = path
            self.cdhash = cdhash
            self.teamID = teamID
        }
    }

    public var items: [Item]
    public var startup: [PersistenceEntry]
    /// Files and folders the check could not read or finish.
    public var unchecked: [String]
    /// False for a check that was cancelled or cut short.
    public var complete: Bool

    public init(items: [Item], startup: [PersistenceEntry], unchecked: [String] = [], complete: Bool) {
        self.items = items
        self.startup = startup
        self.unchecked = unchecked
        self.complete = complete
    }
}

/// What differs from the last complete check.
public struct ScanComparison: Sendable {
    public struct Change: Sendable, Identifiable {
        public enum State: Sendable, Equatable { case new, changed, removed }
        public let id: String
        public let state: State
        /// The item, or the file that declares the startup entry.
        public let path: String
        public let program: String?
        /// Nil for an item that is not a startup entry.
        public let mechanism: PersistenceEntry.Mechanism?
        /// The entry as it is now, for showing its command. Never stored.
        public let entry: PersistenceEntry?
        public let modified: Date?
    }

    /// Newest first.
    public var changes: [Change] = []
    /// When the check being compared with ran. Nil when there is nothing to compare with.
    public var since: Date?
    /// Set when the stored check was edited or cannot be verified. Say it: startup entries are then
    /// all listed as new.
    public var problem: String?
}

/// The last complete check, signed, so that a later one can say what is new.
///
/// Arguments, shell lines and cron lines can hold passwords, so only a keyed fingerprint of them
/// is kept.
public struct ScanStore: Sendable {
    private struct Record: Codable {
        var id: String
        var path: String
        var program: String?
        var mechanism: PersistenceEntry.Mechanism?
        var mark: String
        var modified: Date?
    }

    private struct Stored: Codable {
        var date: Date
        var records: [Record]
    }

    private static let purpose = "scans"
    private let url: URL
    private let integrity: Integrity?

    public init(directory: URL? = nil, integrity: Integrity? = .app) {
        url = (directory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Sweep", isDirectory: true)).appendingPathComponent("last-scan.json")
        self.integrity = integrity
    }

    /// Compares with the stored check, then stores this one if it was complete.
    public func update(with snapshot: ScanSnapshot, at date: Date = Date()) -> ScanComparison {
        let key = integrity?.key(create: true)
        let records = self.records(of: snapshot, key: key ?? SymmetricKey(data: Data()))
        let entries = Dictionary(snapshot.startup.map { (identity(of: $0, key: key), $0) },
                                 uniquingKeysWith: { first, _ in first })
        var result = ScanComparison()
        var old: [Record] = []
        var rejected = false

        if let found = integrity.map({ $0.read(url, purpose: Self.purpose) })
            ?? (try? Data(contentsOf: url)).map({ (data: $0, seal: Seal.verified) }) {
            if found.seal == .verified, let stored = try? JSONDecoder.sweep.decode(Stored.self, from: found.data) {
                old = stored.records
                result.since = stored.date
            } else {
                rejected = true
                result.problem = "Sweep's record of the last check was changed or cannot be verified, so every startup entry is listed as new."
            }
        } else if integrity != nil, FS.exists(Integrity.signatureURL(for: url).path) {
            rejected = true
            result.problem = "Sweep's record of the last check is gone, so every startup entry is listed as new."
        }

        let before = Dictionary(old.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        if result.since != nil || rejected {
            for record in records where rejected ? record.mechanism != nil : before[record.id]?.mark != record.mark {
                result.changes.append(change(record, before[record.id] == nil ? .new : .changed,
                                             entry: entries[record.id]))
            }
        }
        // Not looked at is not gone.
        let current = Set(records.map(\.id))
        let unseen = old.filter { !current.contains($0.id) }
        let unchecked = unseen.filter { record in
            snapshot.unchecked.contains { record.path == $0 || FS.isDescendant(record.path, of: $0) }
        }
        if snapshot.complete {
            let carried = Set(unchecked.map(\.id))
            result.changes += unseen.filter { !carried.contains($0.id) }.map { change($0, .removed, entry: nil) }
        }
        result.changes.sort { ($0.modified ?? .distantPast, $1.path) > ($1.modified ?? .distantPast, $0.path) }

        if snapshot.complete, integrity == nil || key != nil {
            write(Stored(date: date, records: records + unchecked), keepingOld: rejected)
        } else if integrity != nil, key == nil {
            result.problem = "Sweep has no signing key, so it cannot keep a record to compare the next check with."
        }
        return result
    }

    private func change(_ record: Record, _ state: ScanComparison.Change.State,
                        entry: PersistenceEntry?) -> ScanComparison.Change {
        ScanComparison.Change(id: record.id, state: state, path: record.path, program: record.program,
                              mechanism: record.mechanism, entry: entry, modified: record.modified)
    }

    /// One plist declares one entry. A shell or cron file declares one per line, so the line is
    /// part of which entry it is.
    private func identity(of entry: PersistenceEntry, key: SymmetricKey?) -> String {
        let base = "startup \(entry.mechanism.rawValue) \(entry.configPath)"
        guard entry.mechanism == .shellInit || entry.mechanism == .cron else { return base }
        return base + " " + mark(of: entry, key: key ?? SymmetricKey(data: Data()))
    }

    private func mark(of entry: PersistenceEntry, key: SymmetricKey) -> String {
        let loaded = entry.environment.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }
        let parts = [entry.programPath ?? "", entry.scriptPath ?? "", entry.plistDigest ?? "",
                     entry.disabled ? "off" : "on"] + entry.arguments + loaded
        return Integrity.tag(Data(parts.joined(separator: "\0").utf8), purpose: "scan-line", key: key)
    }

    private func records(of snapshot: ScanSnapshot, key: SymmetricKey) -> [Record] {
        let items = snapshot.items.map { item in
            let modified = FS.meta(item.path)?.modified
            // Unsigned things have no identity, so their change date stands in for one.
            let mark = item.cdhash.map { "\($0) \(item.teamID ?? "")" }
                ?? "\(item.teamID ?? "") \(modified?.timeIntervalSince1970 ?? 0)"
            return Record(id: "item " + item.path, path: item.path, mark: mark, modified: modified)
        }
        let startup = snapshot.startup.map { entry in
            Record(id: identity(of: entry, key: key), path: entry.configPath, program: entry.programPath,
                   mechanism: entry.mechanism, mark: mark(of: entry, key: key),
                   modified: FS.meta(entry.configPath)?.modified)
        }
        var seen = Set<String>()
        return (startup + items).filter { seen.insert($0.id).inserted }
    }

    private func write(_ stored: Stored, keepingOld rejected: Bool) {
        guard let data = try? JSONEncoder.sweep.encode(stored) else { return }
        if rejected { FileSafekeeping.moveAside(url) }
        if let integrity {
            _ = try? integrity.write(data, to: url, purpose: Self.purpose)
        } else {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                     withIntermediateDirectories: true)
            try? Integrity.writeOwnerOnly(data, to: url)
        }
    }
}
