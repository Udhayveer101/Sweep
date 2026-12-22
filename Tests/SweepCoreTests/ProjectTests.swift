import CryptoKit
import Foundation
import Testing
@testable import SweepCore

/// A `.git/index` as Git writes it, so no test runs Git.
private func gitIndex(_ paths: [String], version: UInt8 = 2, extension signature: String? = nil) -> Data {
    var out = Array("DIRC".utf8) + [0, 0, 0, version]
    func be32(_ n: Int) -> [UInt8] { [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: n >> $0) } }
    out += be32(paths.count)
    var previous: [UInt8] = []
    for path in paths {
        let name = Array(path.utf8)
        out += [UInt8](repeating: 0, count: 60) + [0, UInt8(min(name.count, 255))]
        if version == 4 {
            let shared = zip(previous, name).prefix { $0 == $1 }.count
            var strip = previous.count - shared
            var number = [UInt8(strip & 127)]
            strip >>= 7
            while strip > 0 {
                strip -= 1
                number.insert(UInt8(128 | strip & 127), at: 0)
                strip >>= 7
            }
            out += number + name.dropFirst(shared) + [0]
        } else {
            out += name + [UInt8](repeating: 0, count: 8 - (62 + name.count) % 8)
        }
        previous = name
    }
    if let signature { out += Array(signature.utf8) + be32(4) + [1, 2, 3, 4] }
    return Data(out + Array(Insecure.SHA1.hash(data: out)))
}

@Suite("Developer cleanup by project")
struct ProjectTests {
    private func write(_ data: Data, _ f: Fixture, _ relative: String) {
        let path = f.file(relative, bytes: 1)
        try? data.write(to: URL(fileURLWithPath: path))
    }

    private func builds(_ f: Fixture) async -> [Item] {
        let result = await DeveloperJunkScanner().scan(f.context())
        return RecommendationEngine().apply(to: [result])[0].items.filter { $0.project != nil }
    }

    private func names(_ items: [Item]) -> Set<String> { Set(items.map(\.displayName)) }

    @Test("Listed only beside its marker, never ticked, and never with a tracked file or a key")
    func guards() async {
        let f = Fixture()
        f.file("code/web/package.json", bytes: 10)
        f.file("code/web/node_modules/pkg/test/key.pem", bytes: 10)
        f.file("code/web/node_modules/pkg/index.js")
        f.file("code/web/dist/committed.js")
        write(gitIndex(["package.json", "Dist/committed.js"]), f, "code/web/.git/index")
        f.file("code/rust/Cargo.toml", bytes: 10)
        f.file("code/rust/target/debug/app")
        f.file("code/solana/Cargo.toml", bytes: 10)
        f.file("code/solana/target/deploy/program-keypair.json", bytes: 10)
        f.file("code/notrust/target/out")
        f.file("code/nopackage/dist/out")
        f.file("code/secret/package.json", bytes: 10)
        f.file("code/secret/.env", bytes: 10)
        f.file("code/secret/node_modules/a")
        f.file("code/site/package.json", bytes: 10)
        f.file("code/site/dist/index.html")
        f.file("code/site/dist/.git/HEAD", bytes: 10)
        f.file("code/swift/Package.swift", bytes: 10)
        f.file("code/swift/.build/checkouts/dep/.git/HEAD", bytes: 10)
        f.file("code/ios/Podfile", bytes: 10)
        f.file("code/ios/Pods/lib/a")

        let items = await builds(f)

        #expect(names(items) == ["web: node_modules", "rust: target", "swift: .build", "ios: Pods"])
        #expect(items.allSatisfy { $0.risk == .review && !$0.autoSelected && $0.isSelectable })
        #expect(items.first { $0.displayName == "web: node_modules" }?.project == f.root + "/code/web")
    }

    @Test("A project changed this week is marked, an old one is not")
    func activeUse() async {
        let f = Fixture()
        f.file("old/package.json", bytes: 10)
        f.file("old/node_modules/a")
        f.file("new/package.json", bytes: 10)
        f.file("new/node_modules/a")
        f.file("new/src/deep/main.js", bytes: 10)
        f.ageTree("old", age: 40 * days)
        f.ageTree("new", age: 40 * days)
        f.touch(f.root + "/new/src/deep/main.js", age: 0)

        let active = await builds(f).filter(\.inActiveProject)

        #expect(names(active) == ["new: node_modules"])
    }

    @Test("A repository Sweep cannot read is skipped whole, and a worktree's index is followed")
    func unreadableRepository() async {
        let f = Fixture()
        for project in ["garbage", "split", "linked", "empty"] {
            f.file("\(project)/package.json", bytes: 10)
            f.file("\(project)/node_modules/a")
            f.file("\(project)/dist/a")
        }
        write(Data("not an index".utf8), f, "garbage/.git/index")
        write(gitIndex([], extension: "link"), f, "split/.git/index")
        write(gitIndex(["dist/a"], extension: "TREE"), f, "stores/linked/index")
        write(Data("gitdir: ../stores/linked\n".utf8), f, "linked/.git")
        f.dir("empty/.git")

        #expect(await names(builds(f)) == ["linked: node_modules"])
    }

    @Test("Index versions 2, 3 and 4 give the same paths", arguments: [2, 3, 4] as [UInt8])
    func indexVersions(version: UInt8) {
        let long = "src/" + String(repeating: "x", count: 200)
        let paths = [".gitignore", long + "/a", long + "/b", "z"]
        #expect(GitIndex.parse(gitIndex(paths, version: version)) == paths)
        #expect(GitIndex.parse(gitIndex(paths, version: version, extension: "sdir")) == nil)
        #expect(GitIndex.parse(gitIndex(paths, version: version).dropLast(30)) == nil)
    }
}
