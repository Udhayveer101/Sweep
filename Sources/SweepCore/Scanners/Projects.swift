import CryptoKit
import Foundation

extension Rationale {
    public static let projectRule = "Project build folder"
    public static let activeProjectRule = "In active use"
}

extension Item {
    /// The project a build folder belongs to, to group rows by. Nil for everything else.
    public var project: String? {
        rationale.contains { $0.rule == Rationale.projectRule } ? (path as NSString).deletingLastPathComponent : nil
    }
    public var inActiveProject: Bool { rationale.contains { $0.rule == Rationale.activeProjectRule } }
}

// MARK: - Build folders, by project

extension DeveloperJunkScanner {
    /// A folder counts as build output only beside the file that says what builds it.
    static let buildMarkers = [
        "node_modules": "package.json", "dist": "package.json", "target": "Cargo.toml",
        ".build": "Package.swift", "Pods": "Podfile",
    ]
    /// Folders of home that hold no projects, or would ask for a permission this does not need.
    /// Tool installs with their own `node_modules` are left alone too.
    static let unsearched: Set<String> = [
        "library", "applications", "pictures", "music", "public", "miniconda3", "anaconda3", "miniforge3",
    ]

    /// Never ticked, and nothing Git may track.
    func projectFolders(_ ctx: ScanContext) async -> CategoryResult {
        var result = CategoryResult(category: category)
        var git = GitIndex()
        let deadline = Date().addingTimeInterval(12)
        // Shallow projects first, so running out of time loses the least likely ones.
        var queue = [(ctx.home, 0)]
        var next = 0
        while next < queue.count {
            if Task.isCancelled { return result }
            if Date() > deadline {
                result.skipped.append(SkipRecord(path: ctx.home, reason: .budgetExceeded))
                break
            }
            let (dir, depth) = queue[next]
            next += 1
            guard case .success(let entries) = FS.children(of: dir) else { continue }
            let names = entries.map { ($0 as NSString).lastPathComponent }
            for (entry, name) in zip(entries, names) {
                guard let meta = FS.meta(entry), meta.isDirectory, !meta.isSymlink,
                      meta.owner == ctx.userID else { continue }
                if let marker = Self.buildMarkers[name], names.contains(marker),
                   FS.meta(dir + "/" + marker)?.isDirectory == false {
                    offer(entry, project: dir, siblings: names, ctx: ctx, git: &git, into: &result)
                    continue
                }
                guard depth < 6, !name.hasPrefix("."), name != "node_modules",
                      !(depth == 0 && Self.unsearched.contains(name.lowercased())),
                      entry != ctx.path("go/pkg"),
                      !ctx.safety.blocksWalk(entry), !LargeFileScanner.isOneObject(entry) else { continue }
                queue.append((entry, depth + 1))
            }
        }
        return result
    }

    private func offer(_ path: String, project: String, siblings: [String], ctx: ScanContext,
                       git: inout GitIndex, into result: inout CategoryResult) {
        let folder = (path as NSString).lastPathComponent
        func names(_ dir: String) -> [String]? {
            guard case .success(let entries) = FS.children(of: dir) else { return nil }
            return entries.map { ($0 as NSString).lastPathComponent }
        }
        // Only direct children: packages ship test keys deeper down. Cargo writes key pairs to `deploy`.
        guard !siblings.contains(where: Self.isSecret), let inside = names(path),
              !inside.contains(where: Self.isSecret),
              !(folder == "target" && names(path + "/deploy")?.contains(where: Self.isSecret) == true),
              !git.mayTrack(path, home: ctx.home) else { return }
        // A repository of its own, like a `dist` used to publish a site. SwiftPM keeps clones
        // deep inside `.build`, so only its top is looked at.
        let swift = folder == ".build"
        if swift && inside.contains(".git") { return }
        let name = (project as NSString).lastPathComponent
        var notes = [Rationale(rule: Rationale.projectRule, detail: "Belongs to the project at \(project).")]
        if Self.changed(project, since: ctx.now.addingTimeInterval(-7 * 86_400)) {
            notes.append(Rationale(rule: Rationale.activeProjectRule,
                                   detail: "This project changed in the last 7 days."))
        }
        ctx.offerForReview(path, category: category, name: "\(name): \(folder)",
                           why: "The next build or install makes this again. It may need the network.",
                           notes: notes, unlessHolding: { [swift] in
                               (!swift && $0.lowercased() == ".git") || SafetyEngine.isMediaLibrary($0)
                           }, into: &result)
    }

    /// An `.env` file or a key: something no build makes again.
    static func isSecret(_ name: String) -> Bool {
        let lower = name.lowercased()
        let ext = (lower as NSString).pathExtension
        if lower == ".env" || lower.hasPrefix(".env.") { return !["example", "sample", "template"].contains(ext) }
        return ["pem", "key", "p12", "pfx", "p8", "keystore", "jks"].contains(ext) || lower.hasSuffix("-keypair.json")
            || ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"].contains(lower)
    }

    /// Whether anything but build output changed. A project too big to check counts as changed.
    static func changed(_ project: String, since cutoff: Date) -> Bool {
        var queue = [project]
        var seen = 0
        while let dir = queue.popLast() {
            guard case .success(let entries) = FS.children(of: dir) else { return true }
            for entry in entries {
                let name = (entry as NSString).lastPathComponent
                if buildMarkers[name] != nil || name == ".DS_Store" { continue }
                // A commit or checkout writes the index. The rest of `.git` changes on its own.
                let looked = name == ".git" ? entry + "/index" : entry
                seen += 1
                if seen > 5_000 { return true }
                guard let meta = FS.meta(looked) else { continue }
                if meta.modified >= cutoff { return true }
                if meta.isDirectory && name != ".git" { queue.append(entry) }
            }
        }
        return false
    }
}

// MARK: - Git index

/// Reads `.git/index` itself: running `/usr/bin/git` can open the Command Line Tools installer.
struct GitIndex {
    private var repos: [String: [String]?] = [:]

    /// True when Git may track something at or under `folder`, which includes every case where
    /// Sweep cannot tell. Looks at each repository from the folder up to home.
    mutating func mayTrack(_ folder: String, home: String) -> Bool {
        var dir = (folder as NSString).deletingLastPathComponent
        while dir == home || FS.isDescendant(dir, of: home) {
            var st = stat()
            if lstat(dir + "/.git", &st) == 0 {
                if repos[dir] == nil { repos[dir] = .some(Self.read(dir)) }
                guard let tracked = repos[dir] ?? nil else { return true }
                let relative = Self.key(String(folder.dropFirst(dir.count + 1)))
                if tracked.contains(where: { $0 == relative || $0.hasPrefix(relative + "/") }) { return true }
            } else if errno != ENOENT && errno != ENOTDIR {
                return true
            }
            dir = (dir as NSString).deletingLastPathComponent
        }
        return false
    }

    /// The disk usually ignores case and how accents are composed.
    static func key(_ path: String) -> String { path.precomposedStringWithCanonicalMapping.lowercased() }

    private static func read(_ repo: String) -> [String]? {
        var gitDir = repo + "/.git"
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: gitDir, isDirectory: &isDirectory) else { return nil }
        if !isDirectory.boolValue {
            // A worktree or submodule: the file says where the repository is.
            guard let text = try? String(contentsOfFile: gitDir, encoding: .utf8), text.hasPrefix("gitdir: ")
            else { return nil }
            let target = text.dropFirst(8).trimmingCharacters(in: .whitespacesAndNewlines)
            gitDir = target.hasPrefix("/") ? target : repo + "/" + target
        }
        let index = gitDir + "/index"
        guard let meta = FS.meta(index), meta.bytes < 200_000_000, !meta.isCloudOnly,
              let data = try? Data(contentsOf: URL(fileURLWithPath: index)) else { return nil }
        return parse(data)?.map(key)
    }

    /// Versions 2 to 4 of the SHA-1 format. Nil for anything else, including a split or sparse
    /// index, whose lowercase extension says the list here is not the whole one.
    static func parse(_ data: Data) -> [String]? {
        let bytes = [UInt8](data)
        let end = bytes.count - 20
        guard end >= 12, bytes[0..<4].elementsEqual("DIRC".utf8),
              Insecure.SHA1.hash(data: data.prefix(end)).elementsEqual(bytes[end...]) else { return nil }
        func number(_ at: Int) -> Int { bytes[at..<at + 4].reduce(0) { $0 << 8 | Int($1) } }
        let version = number(4)
        guard (2...4).contains(version) else { return nil }
        var paths: [String] = []
        var previous: [UInt8] = []
        var i = 12
        for _ in 0..<number(8) {
            let start = i
            guard i + 64 <= end else { return nil }
            let flags = Int(bytes[i + 60]) << 8 | Int(bytes[i + 61])
            i += flags & 0x4000 != 0 && version > 2 ? 64 : 62
            var strip = 0
            if version == 4 {
                // Git's offset varint: how much of the previous path to drop.
                var byte = Int(bytes[i])
                i += 1
                strip = byte & 127
                while byte & 128 != 0 {
                    guard i < end, strip <= previous.count else { return nil }
                    byte = Int(bytes[i])
                    i += 1
                    strip = (strip + 1) << 7 + byte & 127
                }
                guard strip <= previous.count else { return nil }
            }
            guard i < end, let nul = bytes[i..<end].firstIndex(of: 0) else { return nil }
            if version == 4 {
                previous.removeLast(strip)
                previous += bytes[i..<nul]
                i = nul + 1
            } else {
                previous = Array(bytes[i..<nul])
                // Padded with one to eight NULs to a multiple of eight.
                i = start + ((nul - start) / 8 + 1) * 8
            }
            paths.append(String(decoding: previous, as: UTF8.self))
        }
        while i < end {
            guard i + 8 <= end, (65...90).contains(bytes[i]) else { return nil }
            i += 8 + number(i + 4)
        }
        return i == end ? paths : nil
    }
}
