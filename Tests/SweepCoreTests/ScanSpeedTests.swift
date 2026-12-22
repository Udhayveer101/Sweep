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

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var results: [Bool] = []
    func add(_ value: Bool) { lock.withLock { results.append(value) } }
    var all: Bool { results.count == 2 && results.allSatisfy { $0 } }
}
