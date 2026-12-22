import Darwin
import Foundation

/// Space that does not simply belong to the item being removed: files with more than one name,
/// and APFS clones or snapshots that keep the blocks alive after the file is gone.
struct SharedSpace {
    struct Linked {
        var names: Int
        var seen = 0
        var bytes: Int64
    }
    /// Files with several names, by volume and file number, so each is counted once.
    var linked: [FS.FileIdentity: Linked] = [:]
    /// Some file shares blocks, or Sweep could not tell. The sizes are then upper bounds.
    var mayShareBlocks = false

    /// Looks through `root`, which the re-check has just shown to be readable to the bottom.
    static func measure(_ root: String, seconds: TimeInterval) -> SharedSpace {
        let deadline = Date().addingTimeInterval(seconds)
        return FS.withoutDownloading {
            var out = SharedSpace()
            var stack = [root]
            while let path = stack.popLast() {
                if Task.isCancelled || Date() > deadline { out.mayShareBlocks = true; break }
                guard let meta = FS.meta(path) else { continue }
                if meta.isDirectory {
                    guard case .success(let children) = FS.children(of: path) else {
                        out.mayShareBlocks = true
                        continue
                    }
                    stack += children
                } else if !meta.isSymlink {
                    if meta.linkCount > 1 {
                        out.linked[FS.FileIdentity(meta),
                                   default: Linked(names: Int(meta.linkCount), bytes: meta.bytes)].seen += 1
                    }
                    if !out.mayShareBlocks, privateBytes(path).map({ $0 < meta.bytes }) ?? true {
                        out.mayShareBlocks = true
                    }
                }
            }
            return out
        }
    }

    /// What removing this one file is certain to free. Zero for either half of a clone.
    private static func privateBytes(_ path: String) -> Int64? {
        var wanted = attrlist()
        wanted.bitmapcount = u_short(ATTR_BIT_MAP_COUNT)
        wanted.forkattr = attrgroup_t(ATTR_CMNEXT_PRIVATESIZE)
        var reply = [UInt8](repeating: 0, count: 32) // a length, then the size
        guard getattrlist(path, &wanted, &reply, reply.count,
                          UInt32(FSOPT_ATTR_CMN_EXTENDED | FSOPT_NOFOLLOW)) == 0 else { return nil }
        return reply.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 4, as: Int64.self) }
    }

    /// Bytes of files whose every name has now gone. An item's own size leaves these out when
    /// they were spread over several items.
    static func freedTogether(_ linked: [FS.FileIdentity: Linked]) -> Int64 {
        linked.values.reduce(0) { $0 + ($1.seen >= $1.names ? $1.bytes : 0) }
    }
}
