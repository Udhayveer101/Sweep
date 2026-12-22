import Foundation
import Testing
@testable import SweepCore

@Suite("Scan speed keeps what it checks")
struct ScanSpeedTests {

    @Test("The walk finds every candidate and steps over a pipe without waiting on it")
    func walk() async throws {
        let f = Fixture("speed-walk")
        for n in 0..<700 { f.file("tools/\(n % 7)/\(n).sh", bytes: 4) }
        #expect(mkfifo(f.dir("tools") + "/pipe.sh", 0o600) == 0)
        #expect(mkfifo(f.dir("tools") + "/pipe", 0o700) == 0)
        var coverage = ScanCoverage()
        let found = await MalwareScanner().inventory(
            context: ProtectionContext(home: f.root, roots: [f.root], scanSystemDomains: false), coverage: &coverage)
        #expect(found.count == 700)
        #expect(Set(found.map(\.path)).count == 700)
    }

    @Test("Compiled rules are reused, and compiled again when the rule file changes")
    func rulesCache() throws {
        let f = Fixture("speed-rules")
        let target = f.file("target", bytes: 4)
        let path = f.dir("rules") + "/set.yar"
        func engine(_ rule: String) throws -> YaraEngine {
            try "rule \(rule) { condition: true }".write(toFile: path, atomically: true, encoding: .utf8)
            return YaraEngine(ruleSets: [.init(name: "Set", path: path, licence: "test")])
        }
        let first = try engine("First")
        #expect(try engine("First").scan(path: target).matches.map(\.rule) == ["First"])
        #expect(try engine("Second").scan(path: target).matches.map(\.rule) == ["Second"])
        // The replaced rules stay alive for the engine still using them.
        #expect(first.scan(path: target).matches.map(\.rule) == ["First"])
    }

    @Test("An app's main program reuses the app's signature, and a nested helper does not")
    func signatureReuse() throws {
        let f = Fixture("speed-signature")
        let app = f.dir("Tool.app")
        let main = f.dir("Tool.app/Contents/MacOS") + "/Tool"
        let helper = f.dir("Tool.app/Contents/Helpers") + "/helper"
        for path in [main, helper] { try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: path) }
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleExecutable": "Tool",
                                                              "CFBundleIdentifier": "test.tool"],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: app + "/Contents/Info.plist"))
        for target in [helper, app] {
            let sign = try Process.run(URL(fileURLWithPath: "/usr/bin/codesign"),
                                       arguments: ["--force", "--sign", "-", target])
            sign.waitUntilExit()
            #expect(sign.terminationStatus == 0)
        }
        // The reuse is only sound because both paths read as the same thing.
        #expect(CodeSignatureInspector.inspect(path: main) == CodeSignatureInspector.inspect(path: app))

        let inspected = Paths()
        let memo = SignatureMemo { path in
            inspected.add(path)
            return CodeSignatureInspector.inspect(path: path)
        }
        _ = [app, main, helper].map(memo.signature)
        #expect(inspected.all == [app, helper])
    }

    @Test("A program already read inside its bundle is not read again, unless it changed")
    func rulesReuse() throws {
        let f = Fixture("speed-reuse")
        let program = f.dir("Tool.app/Contents/MacOS") + "/Tool"
        try "marker".write(toFile: program, atomically: true, encoding: .utf8)
        let path = f.dir("rules") + "/set.yar"
        try "rule Marker { strings: $a = \"marker\" condition: $a }".write(toFile: path, atomically: true, encoding: .utf8)
        let engine = YaraEngine(ruleSets: [.init(name: "Set", path: path, licence: "test")])
        #expect(engine.scan(path: f.root + "/Tool.app").matches.map(\.rule) == ["Marker"])
        #expect(engine.scan(path: program).matches.map(\.rule) == ["Marker"])
        #expect(engine.filesRead == 1)
        try "clean now".write(toFile: program, atomically: false, encoding: .utf8)
        #expect(engine.scan(path: program).matches.isEmpty)
        #expect(engine.filesRead == 2)
    }

    @Test("Items are checked side by side, not one at a time")
    func concurrent() async throws {
        let f = Fixture("speed-concurrent")
        f.file("tools/a.sh", bytes: 4)
        f.file("tools/b.sh", bytes: 4)
        let arrived = DispatchGroup(), met = Counter()
        arrived.enter()
        arrived.enter()
        _ = try await MalwareScanner(maxConcurrent: 2).scan(context: ProtectionContext(
            home: f.root, roots: [f.root], scanSystemDomains: false,
            signature: { _ in
                // Each waits for the other to have started. One at a time, the wait times out.
                arrived.leave()
                met.add(arrived.wait(timeout: .now() + 5) == .success)
                return fakeSignature(.unsigned)
            }))
        #expect(met.all)
    }
}

private final class Paths: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String] = []
    func add(_ value: String) { lock.withLock { values.append(value) } }
    var all: [String] { lock.withLock { values } }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var results: [Bool] = []
    func add(_ value: Bool) { lock.withLock { results.append(value) } }
    var all: Bool { results.count == 2 && results.allSatisfy { $0 } }
}
