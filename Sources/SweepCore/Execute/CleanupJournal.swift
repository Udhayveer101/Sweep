import Foundation

/// Written and flushed before each move and completed after it, so a crash in the middle of a
/// cleanup cannot lose track of where something went. One JSON object per line.
public struct CleanupJournal: Sendable {
    public let fileURL: URL

    public init(directory: URL? = nil) {
        fileURL = (directory ?? HistoryStore.defaultDirectory).appendingPathComponent("cleanup-journal.jsonl")
    }

    struct Entry: Codable, Sendable {
        enum Step: String, Codable { case moving, moved, abandoned }
        var step: Step
        var run: UUID
        var path: String
        var time = Date()
        var displayName: String?
        var category: String?
        var bytes: Int64?
        var identity: FS.FileIdentity?
        var permanent: Bool?
        var trashPath: String?
    }

    /// Open for as long as a cleanup runs. It holds a shared lock, so that recovery can tell a
    /// run that is still going from one that died.
    final class Writer {
        let descriptor: Int32

        fileprivate init?(_ url: URL, lock: Int32) {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                     withIntermediateDirectories: true)
            // Owner-only, like the history: it lists paths that existed on this Mac.
            // Close-on-exec: a program Sweep starts must not be handed the file and its lock.
            descriptor = open(url.path, O_RDWR | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard descriptor >= 0 else { return nil }
            guard flock(descriptor, lock) == 0 else { close(descriptor); return nil }
        }

        deinit {
            // Closing is not enough: while another thread is starting a program, the child holds
            // a second reference until it execs, and the lock would live on with it.
            flock(descriptor, LOCK_UN)
            close(descriptor)
        }

        /// True only once the line is on disk.
        func append(_ entry: Entry) -> Bool {
            guard var line = try? JSONEncoder().encode(entry) else { return false }
            line.append(0x0A)
            // A line torn by a crash must not swallow the one written after it.
            let end = lseek(descriptor, 0, SEEK_END)
            var last: UInt8 = 0x0A
            if end > 0, pread(descriptor, &last, 1, end - 1) == 1, last != 0x0A { line.insert(0x0A, at: 0) }
            let written = line.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
            return written == line.count && fsync(descriptor) == 0
        }

        /// Lines that cannot be read, such as a torn last one, are passed over. Nil when the
        /// file itself cannot be read, which must not be mistaken for an empty one.
        func entries() -> [Entry]? {
            let size = lseek(descriptor, 0, SEEK_END)
            guard size >= 0 else { return nil }
            var data = Data(count: Int(size))
            let read = data.withUnsafeMutableBytes { pread(descriptor, $0.baseAddress, $0.count, 0) }
            guard read == Int(size) else { return nil }
            return data.split(separator: 0x0A).compactMap { try? JSONDecoder().decode(Entry.self, from: Data($0)) }
        }

        func empty() { _ = ftruncate(descriptor, 0) }
    }

    func writer() -> Writer? { Writer(fileURL, lock: LOCK_SH) }
    /// Nil while a cleanup is writing.
    func exclusive() -> Writer? { Writer(fileURL, lock: LOCK_EX | LOCK_NB) }
}

extension HistoryStore {
    /// Puts any cleanup that never reached the history, because Sweep crashed or was killed, into
    /// it, so Put Back can be offered. Call once at launch. Returns what it recovered.
    @discardableResult
    public func recoverInterrupted(home: String = NSHomeDirectory()) -> [CleanupReport] {
        let journal = CleanupJournal(directory: fileURL.deletingLastPathComponent())
        guard FS.exists(journal.fileURL.path), let locked = journal.exclusive(),
              let entries = locked.entries() else { return [] }
        let known = Set(all().map(\.id))
        let runs = Dictionary(grouping: entries, by: \.run).filter { !known.contains($0.key) }
        var recovered: [CleanupReport] = []
        // Synced folders have their own Trash. These are only ever read.
        let trashes = [".Trash", "Library/Mobile Documents/.Trash",
                       "Library/Mobile Documents/com~apple~CloudDocs/.Trash"].map { home + "/" + $0 }
        var saved = true
        for (run, entries) in runs.sorted(by: { $0.value[0].time < $1.value[0].time }) {
            let finished = Dictionary(entries.filter { $0.step != .moving }.map { ($0.path, $0) },
                                      uniquingKeysWith: { _, later in later })
            let outcomes = entries.filter { $0.step == .moving }.compactMap {
                Self.outcome(of: $0, finished: finished[$0.path], trashes: trashes)
            }
            guard !outcomes.isEmpty else { continue }
            let report = CleanupReport(
                id: run, started: entries[0].time, finished: entries[entries.count - 1].time,
                outcomes: outcomes,
                verifiedBytesFreed: outcomes.filter { $0.status == .deleted }.reduce(0) { $0 + $1.bytes },
                cancelled: true,
                bytesMovedToTrash: outcomes.filter { $0.status == .trashed }.reduce(0) { $0 + $1.bytes },
                // Never measured, so no promise.
                sizeIsUpperBound: true)
            saved = record(report) && saved
            recovered.append(report)
        }
        if saved { locked.empty() }
        return recovered
    }

    /// What became of one item whose move was announced. Nil when nothing happened to it.
    private static func outcome(of intent: CleanupJournal.Entry, finished: CleanupJournal.Entry?,
                                trashes: [String]) -> ItemOutcome? {
        func result(_ status: ItemOutcome.Status, at trashPath: String? = nil, reason: String? = nil) -> ItemOutcome {
            ItemOutcome(path: intent.path,
                        displayName: intent.displayName ?? (intent.path as NSString).lastPathComponent,
                        category: intent.category.flatMap(SweepCategory.init(rawValue:)),
                        bytes: finished?.bytes ?? intent.bytes ?? 0, status: status, reason: reason,
                        trashPath: trashPath, identity: intent.identity)
        }
        let permanent = intent.permanent == true
        if let finished {
            guard finished.step == .moved else { return nil }
            return result(permanent ? .deleted : .trashed, at: finished.trashPath)
        }
        func isIt(_ path: String) -> Bool { FS.meta(path).map(FS.FileIdentity.init) == intent.identity }
        if isIt(intent.path) { return nil }
        if permanent { return result(.deleted) }
        // Moved but never written down. The file number survives the move, so look for it.
        for trash in trashes {
            if case .success(let trashed) = FS.children(of: trash), let found = trashed.first(where: isIt) {
                return result(.trashed, at: found)
            }
        }
        return result(.failed, reason: "Sweep was interrupted while moving this. Look for it in the Trash.")
    }
}
