import Foundation

/// Filesystem primitives shared by every scanner. All traversal here is symlink-refusing,
/// depth-bounded and budget-bounded so that a hostile or merely pathological directory tree
/// cannot hang or exhaust the app.
public enum FS {

    // MARK: - Paths

    /// Absolute, symlink-resolved, trailing-slash-free path. Does not require the file to exist.
    public static func normalize(_ path: String) -> String {
        let expanded = (path as NSString).expandingTildeInPath
        let absolute = expanded.hasPrefix("/") ? expanded : FileManager.default.currentDirectoryPath + "/" + expanded
        let standardized = (absolute as NSString).standardizingPath
        // `standardizingPath` resolves symlinks only for existing paths; realpath the deepest
        // existing ancestor so a non-existent leaf still ends up under a resolved parent.
        let resolved = (standardized as NSString).resolvingSymlinksInPath
        var out = resolved.isEmpty ? standardized : resolved
        while out.count > 1 && out.hasSuffix("/") { out.removeLast() }
        return out
    }

    /// Absolute path with `~`, `.` and `..` resolved purely lexically: no filesystem access,
    /// and crucially no symlink resolution, so a symlink still appears as its own component.
    /// Used to detect symlinks *before* `normalize` would resolve them away.
    public static func lexical(_ path: String) -> String {
        let expanded = (path as NSString).expandingTildeInPath
        let absolute = expanded.hasPrefix("/") ? expanded : FileManager.default.currentDirectoryPath + "/" + expanded
        var stack: [Substring] = []
        for component in absolute.split(separator: "/") {
            switch component {
            case ".": continue
            case "..": if !stack.isEmpty { stack.removeLast() }
            default: stack.append(component)
            }
        }
        return "/" + stack.joined(separator: "/")
    }

    /// True when `path` is strictly inside `ancestor`. Component-aware, so `/a/bc` is not
    /// considered a descendant of `/a/b`.
    public static func isDescendant(_ path: String, of ancestor: String) -> Bool {
        guard path != ancestor else { return false }
        let a = ancestor.hasSuffix("/") ? ancestor : ancestor + "/"
        return path.hasPrefix(a)
    }

    /// True when any component of `path` below `root` is a symbolic link.
    public static func containsSymlink(_ path: String, upTo root: String) -> Bool {
        guard isDescendant(path, of: root) else { return isSymlink(path) }
        var current = root
        for component in path.dropFirst(root.count + 1).split(separator: "/") {
            current += "/" + component
            if isSymlink(current) { return true }
        }
        return false
    }

    public static func isSymlink(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    /// Identifier of the volume a path lives on, used to refuse cross-volume traversal.
    public static func volumeIdentifier(of path: String) -> String? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        return "\(st.st_dev)"
    }

    // MARK: - Metadata

    public struct Meta: Sendable {
        public let isDirectory: Bool
        public let isSymlink: Bool
        public let bytes: Int64
        public let modified: Date
        public let deviceID: Int32
        public let inode: UInt64
        public let owner: uid_t
        public let linkCount: UInt16
        public let flags: UInt32

        /// Someone set the Finder's "Locked" box, or the system made it immutable.
        public var isLocked: Bool { flags & UInt32(UF_IMMUTABLE | SF_IMMUTABLE) != 0 }
        /// Protected by System Integrity Protection.
        public var isRestricted: Bool { flags & 0x0008_0000 != 0 } // SF_RESTRICTED
        /// The contents live in the cloud only. Opening it would download it.
        public var isCloudOnly: Bool { flags & 0x4000_0000 != 0 } // SF_DATALESS
    }

    /// `lstat`-based metadata: never follows symlinks, so a link is reported as a link.
    public static func meta(_ path: String) -> Meta? {
        var st = stat()
        guard lstat(path, &st) == 0 else { return nil }
        let kind = st.st_mode & S_IFMT
        return Meta(isDirectory: kind == S_IFDIR,
                    isSymlink: kind == S_IFLNK,
                    // Allocated blocks rather than apparent size: it is what actually frees up.
                    bytes: Int64(st.st_blocks) * 512,
                    modified: Date(timeIntervalSince1970: TimeInterval(st.st_mtimespec.tv_sec)),
                    deviceID: st.st_dev, inode: st.st_ino, owner: st.st_uid,
                    linkCount: st.st_nlink, flags: st.st_flags)
    }

    public static func exists(_ path: String) -> Bool {
        var st = stat()
        return lstat(path, &st) == 0
    }

    /// Runs `body` with this thread told not to download cloud-only files. The setting is per
    /// thread and restored before returning, so `body` must not suspend.
    static func withoutDownloading<T>(_ body: () throws -> T) rethrows -> T {
        let kind = Int32(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES)
        let scope = Int32(IOPOL_SCOPE_THREAD)
        let previous = getiopolicy_np(kind, scope)
        _ = setiopolicy_np(kind, scope, Int32(IOPOL_MATERIALIZE_DATALESS_FILES_OFF))
        defer { _ = setiopolicy_np(kind, scope, previous < 0 ? Int32(IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT) : previous) }
        return try body()
    }

    /// The first bytes of a regular file, without downloading it. Nil when it cannot be read.
    public static func head(_ path: String, count: Int) -> Data? {
        withoutDownloading {
            guard let m = meta(path), !m.isDirectory, !m.isSymlink, !m.isCloudOnly else { return nil }
            let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
            guard fd >= 0 else { return nil }
            defer { close(fd) }
            var data = Data(count: count)
            let got = data.withUnsafeMutableBytes { read(fd, $0.baseAddress, count) }
            return got >= 0 ? data.prefix(got) : nil
        }
    }

    // MARK: - Traversal

    public struct WalkLimits: Sendable {
        public var maxDepth: Int
        public var maxEntries: Int
        /// Give up after this long. Nil means no time limit.
        public var maxSeconds: TimeInterval?
        public init(maxDepth: Int = 24, maxEntries: Int = 400_000, maxSeconds: TimeInterval? = nil) {
            self.maxDepth = maxDepth
            self.maxEntries = maxEntries
            self.maxSeconds = maxSeconds
        }
        public static let `default` = WalkLimits()
    }

    /// Why a walk did not see everything. Any of these means the numbers are a lower bound and
    /// the tree may hold something nobody looked at.
    public enum Incomplete: String, Sendable, Codable {
        case tooManyFiles, tooDeep, unreadable, cancelled, timedOut
    }

    /// What a walk should watch for besides size. Checked by name only, so it costs no I/O.
    public struct Watch: Sendable {
        /// True for a name that must never be removed along with its parent.
        public var isProtectedName: @Sendable (String) -> Bool
        /// True for a name that marks user data: a database, a virtual disk, a wallet.
        public var isUserDataName: @Sendable (String) -> Bool
        public init(isProtectedName: @escaping @Sendable (String) -> Bool,
                    isUserDataName: @escaping @Sendable (String) -> Bool) {
            self.isProtectedName = isProtectedName
            self.isUserDataName = isUserDataName
        }
    }

    /// Aggregate of a directory subtree, computed without following symlinks or crossing volumes.
    public struct Aggregate: Sendable {
        /// Space that goes away with this tree. Hard links are counted once, and a file that is
        /// also linked from somewhere else is not counted, because removing this copy frees nothing.
        public var bytes: Int64 = 0
        public var fileCount: Int = 0
        public var newestModification: Date = .distantPast
        public var skipped: [SkipRecord] = []
        public var incomplete: Incomplete?
        public var truncated: Bool { incomplete != nil }
        /// First protected thing found inside, if any. The walk does not descend into it.
        public var protectedInside: String?
        /// First database, virtual disk or wallet found inside, if any.
        public var userDataInside: String?
        /// Something inside is locked, so a permanent delete would stop half way.
        public var containsLocked = false
        /// Entries whose contents are only in the cloud.
        public var cloudOnlyCount = 0
        /// Volume and file number of the root, so a swapped item can be told from the scanned one.
        public var identity: FileIdentity?
    }

    public struct FileIdentity: Sendable, Codable, Hashable {
        public let device: Int32
        public let inode: UInt64
        public init(_ meta: Meta) { device = meta.deviceID; inode = meta.inode }
    }

    /// Recursively measures `root`. Symlinks are counted as their own (tiny) size and never
    /// followed; entries on another device are skipped; cloud-only files are never downloaded;
    /// the walk stops at the entry budget. Cancellation is cooperative via `Task.isCancelled`.
    public static func aggregate(_ root: String, limits: WalkLimits = .default, watch: Watch? = nil) -> Aggregate {
        withoutDownloading { walk(root, limits: limits, watch: watch) }
    }

    private static func walk(_ root: String, limits: WalkLimits, watch: Watch?) -> Aggregate {
        var out = Aggregate()
        guard let rootMeta = meta(root) else {
            out.skipped.append(SkipRecord(path: root, reason: .vanished))
            return out
        }
        out.identity = FileIdentity(rootMeta)
        out.containsLocked = rootMeta.isLocked
        out.newestModification = rootMeta.modified
        let device = rootMeta.deviceID
        guard rootMeta.isDirectory else {
            out.bytes = rootMeta.linkCount > 1 ? 0 : rootMeta.bytes
            out.fileCount = 1
            if rootMeta.isCloudOnly { out.cloudOnlyCount = 1 }
            return out
        }

        let deadline = limits.maxSeconds.map { Date().addingTimeInterval($0) }
        var hardLinks: [UInt64: (seen: UInt16, total: UInt16, bytes: Int64)] = [:]
        var stack: [(path: String, depth: Int)] = [(root, 0)]

        func finish() -> Aggregate {
            out.bytes += hardLinks.values.reduce(0) { $0 + ($1.seen >= $1.total ? $1.bytes : 0) }
            return out
        }

        while let (dir, depth) = stack.popLast() {
            if Task.isCancelled { out.incomplete = .cancelled; return finish() }
            if let deadline, Date() > deadline { out.incomplete = .timedOut; return finish() }
            if depth >= limits.maxDepth {
                out.incomplete = .tooDeep
                out.skipped.append(SkipRecord(path: dir, reason: .depthLimit))
                continue
            }
            let names: [String]
            do {
                names = try entryNames(of: dir)
            } catch {
                let reason = error.reason
                // Vanishing is normal for a live cache; not being allowed to look is not.
                if reason == .cloudOnly {
                    out.cloudOnlyCount += 1
                } else if reason != .vanished {
                    out.incomplete = .unreadable
                }
                out.skipped.append(error)
                continue
            }
            for name in names {
                // Checked per entry, not just per directory: a single directory holding a
                // million files must not blow the budget before the next loop iteration.
                if out.fileCount >= limits.maxEntries {
                    out.incomplete = .tooManyFiles
                    out.skipped.append(SkipRecord(path: dir, reason: .budgetExceeded))
                    return finish()
                }
                if Task.isCancelled { out.incomplete = .cancelled; return finish() }
                let child = dir + "/" + name
                guard let m = meta(child) else {
                    out.skipped.append(SkipRecord(path: child, reason: .vanished))
                    continue
                }
                if m.isSymlink {
                    // Counted but never traversed: following it could escape the scan root.
                    out.fileCount += 1
                    out.bytes += m.bytes
                    continue
                }
                if m.deviceID != device {
                    out.skipped.append(SkipRecord(path: child, reason: .crossedVolume))
                    continue
                }
                if m.isLocked { out.containsLocked = true }
                if m.modified > out.newestModification { out.newestModification = m.modified }
                if let watch {
                    if out.userDataInside == nil, watch.isUserDataName(name) { out.userDataInside = child }
                    if watch.isProtectedName(name) {
                        if out.protectedInside == nil { out.protectedInside = child }
                        continue
                    }
                }
                if m.isDirectory {
                    out.bytes += m.bytes
                    stack.append((child, depth + 1))
                    continue
                }
                out.fileCount += 1
                if m.isCloudOnly { out.cloudOnlyCount += 1 }
                if m.linkCount > 1 {
                    hardLinks[m.inode, default: (0, m.linkCount, m.bytes)].seen += 1
                } else {
                    out.bytes += m.bytes
                }
            }
        }
        return finish()
    }

    /// Entry names of a directory, read without converting through `NSError`.
    static func entryNames(of dir: String) throws(SkipRecord) -> [String] {
        guard let handle = opendir(dir) else {
            throw SkipRecord(path: dir, reason: skipReason(errno: errno))
        }
        defer { closedir(handle) }
        var names: [String] = []
        errno = 0
        while let entry = readdir(handle) {
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) { String(cString: $0) }
            }
            if name != "." && name != ".." { names.append(name) }
            errno = 0
        }
        if errno != 0 { throw SkipRecord(path: dir, reason: skipReason(errno: errno)) }
        return names
    }

    /// Immediate children of a directory, sorted for stable output.
    public static func children(of dir: String) -> Result<[String], SkipRecord> {
        withoutDownloading {
            Result { () throws(SkipRecord) in try entryNames(of: dir).sorted().map { dir + "/" + $0 } }
        }
    }

    static func skipReason(errno code: Int32) -> SkipRecord.Reason {
        switch code {
        case EPERM, EACCES: .permissionDenied
        case ENOENT: .vanished
        case EDEADLK: .cloudOnly
        default: .unreadable
        }
    }

    // MARK: - Extended attributes

    /// The raw value of an extended attribute, or nil when it is absent or unreadable.
    public static func attribute(_ name: String, of path: String) -> Data? {
        let size = getxattr(path, name, nil, 0, 0, XATTR_NOFOLLOW)
        guard size >= 0, size < 1 << 20 else { return nil }
        var data = Data(count: size)
        let read = data.withUnsafeMutableBytes { getxattr(path, name, $0.baseAddress, size, 0, XATTR_NOFOLLOW) }
        return read == size ? data : nil
    }
}

public enum Format {
    public static func bytes(_ n: Int64) -> String {
        let f = ByteCountFormatter()
        f.countStyle = .file
        f.allowedUnits = [.useKB, .useMB, .useGB]
        return f.string(fromByteCount: n)
    }
}
