import Darwin
import Foundation

/// Whether something is using an item. "Could not tell" is its own answer, never "free".
public enum ProcessUse: Sendable, Equatable {
    case free
    case inUse(by: String)
    case unknown(String)
}

/// What the user's own processes are running from, sitting in and holding open.
/// Taking one costs a few hundred system calls, so call it off the main actor.
// ponytail: memory-mapped files whose descriptor was closed are not seen; add
// PROC_PIDREGIONPATHINFO if that ever costs someone a database.
public struct ProcessSnapshot: Sendable {
    public struct Process: Sendable {
        public var name: String
        /// Executable, current folder and open files, as the kernel reports them.
        public var paths: [String]
        /// macOS refused to say something about this process.
        public var blind: Bool
        public init(name: String, paths: [String], blind: Bool = false) {
            self.name = name
            self.paths = paths
            self.blind = blind
        }
    }

    public var processes: [Process]
    /// False when the processes could not be listed at all.
    public var listed: Bool

    public init(processes: [Process], listed: Bool = true) {
        self.processes = processes
        self.listed = listed
    }

    public func use(of item: Item, runningApps: RunningApps) -> ProcessUse {
        if let bundle = CleanupExecutor.runningBundle(item, runningApps) { return .inUse(by: bundle) }
        let target = Self.bare(FS.normalize(item.path))
        func holds(_ path: String) -> Bool {
            let p = Self.bare(path)
            return p == target || FS.isDescendant(p, of: target)
        }
        for app in runningApps.bundlePaths {
            let p = Self.bare(FS.normalize(app))
            if holds(p) || FS.isDescendant(target, of: p) {
                return .inUse(by: ((app as NSString).lastPathComponent as NSString).deletingPathExtension)
            }
        }
        guard listed else { return .unknown("another process") }
        if let holder = processes.first(where: { $0.paths.contains(where: holds) }) {
            return .inUse(by: holder.name)
        }
        // Refusing everything whenever one system daemon hides a file would mean never cleaning
        // anything, so a hidden process only blocks what is recognisably its own.
        let names = (target.split(separator: "/").map(String.init) + [item.owningBundleID].compactMap(\.self))
            .map { $0.lowercased() }
        for process in processes where process.blind {
            // With no name there is nothing to match it by, so it could be anything's.
            guard !process.name.isEmpty else { return .unknown("an unnamed process") }
            let own = process.name.lowercased()
            if names.contains(where: { $0 == own || $0.hasSuffix("." + own) }) { return .unknown(process.name) }
        }
        return .free
    }

    /// The kernel says `/private/var`, the rest of Sweep says `/var`.
    private static func bare(_ path: String) -> String {
        path.hasPrefix("/private/") ? String(path.dropFirst("/private".count)) : path
    }

    // MARK: - libproc

    public static func current() -> ProcessSnapshot {
        let uid = getuid(), me = getpid()
        var pids: [pid_t] = []
        var capacity = 4096
        while true {
            pids = [pid_t](repeating: 0, count: capacity)
            let used = proc_listpids(UInt32(PROC_UID_ONLY), uid, &pids, Int32(capacity * MemoryLayout<pid_t>.stride))
            guard used > 0 else { return ProcessSnapshot(processes: [], listed: false) }
            let count = Int(used) / MemoryLayout<pid_t>.stride
            if count < capacity { pids.removeSubrange(count...); break }
            capacity *= 2
        }
        return ProcessSnapshot(processes: pids.filter { $0 > 0 && $0 != me }.compactMap(inspect))
    }

    /// Nil when the process has already exited.
    private static func inspect(_ pid: pid_t) -> Process? {
        var paths: [String] = []
        var blind = false
        // A process or descriptor that is gone is not one that is hidden.
        func refused() {
            if errno != ESRCH && errno != EBADF && errno != ENOENT { blind = true }
        }

        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        errno = 0
        if proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 { paths.append(string(buffer)) } else { refused() }
        var name = paths.first.map { ($0 as NSString).lastPathComponent } ?? ""
        if name.isEmpty, proc_name(pid, &buffer, UInt32(buffer.count)) > 0 { name = string(buffer) }

        var folder = proc_vnodepathinfo()
        errno = 0
        if proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &folder, Int32(MemoryLayout.size(ofValue: folder))) > 0 {
            paths.append(path(&folder.pvi_cdir.vip_path))
        } else {
            refused()
        }

        errno = 0
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        if size > 0 {
            let stride = MemoryLayout<proc_fdinfo>.stride
            // Room to spare: the process may open more between the two calls.
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(size) / stride + 64)
            errno = 0
            let used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * stride))
            if used <= 0 { refused() }
            for fd in fds.prefix(max(0, Int(used)) / stride) where fd.proc_fdtype == UInt32(PROX_FDTYPE_VNODE) {
                var info = vnode_fdinfowithpath()
                errno = 0
                if proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDVNODEPATHINFO, &info,
                                  Int32(MemoryLayout.size(ofValue: info))) > 0 {
                    paths.append(path(&info.pvip.vip_path))
                } else {
                    refused()
                }
            }
        } else if size < 0 || errno != 0 {
            refused()
        }

        if paths.isEmpty && !blind { return nil }
        return Process(name: name, paths: paths.filter { $0.hasPrefix("/") && $0 != "/" }, blind: blind)
    }

    private static func string(_ buffer: [CChar]) -> String {
        String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func path<T>(_ tuple: inout T) -> String {
        withUnsafeBytes(of: &tuple) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }
}

extension CleanupExecutor {
    /// The running app this item belongs to, by bundle identifier.
    static func runningBundle(_ item: Item, _ apps: RunningApps) -> String? {
        if let id = item.owningBundleID, apps.bundleIDs.contains(id) { return id }
        return item.path.split(separator: "/").map(String.init).first { apps.bundleIDs.contains($0) }
    }
}
