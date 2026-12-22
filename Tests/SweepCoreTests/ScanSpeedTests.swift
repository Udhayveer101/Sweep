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

    private func scan(_ f: Fixture, budget: TimeInterval, roots: [String], clock: Ticks,
                      processes: [String] = []) async throws -> MalwareReport {
        try await MalwareScanner(maxConcurrent: 1).scan(context: ProtectionContext(
            home: f.root, roots: roots, scanSystemDomains: false,
            signature: { clock.check($0); return fakeSignature(.adHoc, cdhash: ($0 as NSString).lastPathComponent) },
            processes: { processes.enumerated().map { .init(pid: Int32($0.offset + 1), path: $0.element) } },
            budget: budget, clock: { clock.now }))
    }

    @Test("Startup items come first, then running programs, new downloads, /tmp and the rest")
    func order() async throws {
        let f = Fixture("speed-order")
        let tools = f.dir("tools"), downloads = f.dir("Downloads")
        let startup = f.file("tools/z-startup.sh", bytes: 4), running = f.file("tools/y-running.sh", bytes: 4)
        f.file("tools/a.sh", bytes: 4)
        let old = f.file("Downloads/a-old.sh", bytes: 4)
        f.file("Downloads/b-new.sh", bytes: 4)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -86_400)], ofItemAtPath: old)
        let temporary = URL(fileURLWithPath: "/tmp/sweep-order-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: temporary) }
        try "x".write(to: temporary.appendingPathComponent("t.sh"), atomically: true, encoding: .utf8)
        try PropertyListSerialization.data(fromPropertyList: ["Label": "a", "ProgramArguments": [startup]],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: f.dir("Library/LaunchAgents") + "/a.plist"))

        let clock = Ticks()
        let report = try await scan(f, budget: 1_000, roots: [tools, temporary.path, downloads], clock: clock,
                                    processes: [running])
        #expect(clock.checked.map { ($0 as NSString).lastPathComponent }
                == ["z-startup.sh", "y-running.sh", "b-new.sh", "a-old.sh", "t.sh", "a.sh"])
        #expect(report.coverage.unchecked == nil)
        #expect(report.cleanCDHashes?.count == 6)
    }

    @Test("What the budget cuts off is counted, is not clean and never becomes a baseline")
    func budget() async throws {
        let f = Fixture("speed-budget")
        for name in ["a", "b", "c", "d"] { f.file("tools/\(name).sh", bytes: 4) }
        // Each check takes ten seconds, so a budget of fifteen is spent after the second.
        let report = try await scan(f, budget: 15, roots: [f.root + "/tools"], clock: Ticks(step: 10))
        #expect(report.coverage.unchecked?.map { ($0 as NSString).lastPathComponent } == ["c.sh", "d.sh"])
        #expect(report.coverage.artifactsExamined == 2)
        #expect(!report.coverage.wasComplete)
        #expect(!report.isTrulyClean)
        #expect(!report.cancelled)
        #expect(report.cleanCDHashes == nil)
    }

    @Test("A walk that runs out of time names the folders it did not open")
    func walkBudget() async throws {
        let f = Fixture("speed-walk-budget")
        f.file("tools/a.sh", bytes: 4)
        let report = try await scan(f, budget: 0, roots: [f.root + "/tools"], clock: Ticks())
        #expect(report.coverage.unchecked == [f.root + "/tools"])
        #expect(!report.isTrulyClean)
        #expect(report.cleanCDHashes == nil)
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

/// A clock that only a check moves, and the order the checks happened in.
private final class Ticks: @unchecked Sendable {
    private let lock = NSLock()
    private let step: TimeInterval
    private var time = Date(timeIntervalSince1970: 0)
    private var paths: [String] = []
    init(step: TimeInterval = 0) { self.step = step }
    var now: Date { lock.withLock { time } }
    var checked: [String] { lock.withLock { paths } }
    func check(_ path: String) { lock.withLock { paths.append(path); time += step } }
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

/// Read-only, and only when asked: how long a scan of this Mac takes and how far it gets.
@Suite("Live scan timing", .enabled(if: ProcessInfo.processInfo.environment["SWEEP_SPEED_LIVE"] == "1"))
struct LiveScanTimingTests {

    private static func cpu() -> Double {
        var u = rusage()
        getrusage(RUSAGE_SELF, &u)
        return Double(u.ru_utime.tv_sec + u.ru_stime.tv_sec) + Double(u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6
    }

    private static func load() -> Int {
        var values = [0.0, 0, 0]
        getloadavg(&values, 3)
        return Int(values[0])
    }

    @Test("Times one scan of this Mac")
    func timeThisMac() async throws {
        let engine = YaraEngine(ruleSets: YaraEngine.availableSets(definitionsDirectory: DefinitionsStore.defaultDirectory))
        let before = (load: Self.load(), cpu: Self.cpu(), at: Date())
        let report = try await MalwareScanner().scan(context: ProtectionContext(
            definitions: DefinitionsStore.load(), yara: engine.isLoaded ? engine : nil))
        print(String(format: "elapsed %.0fs, cpu %.0fs", Date().timeIntervalSince(before.at), Self.cpu() - before.cpu)
              + ", load \(before.load) then \(Self.load())")
        print("examined \(report.coverage.artifactsExamined), trusted \(report.coverage.artifactsTrusted), "
              + "unchecked \(report.coverage.unchecked?.count ?? 0), unreadable \(report.coverage.unreadable.count)")
        print("threats \(report.threats.count), unknown \(report.findings.filter { $0.threat == .unknown }.count)")
        for finding in report.threats {
            print("  [\(finding.threat.rawValue)/\(finding.confidence.rawValue)] \(finding.displayName): \(finding.summary)")
        }
        #expect(report.findings.allSatisfy { !$0.autoSelected || $0.signals.contains(where: \.isExactIdentity) })
    }
}
