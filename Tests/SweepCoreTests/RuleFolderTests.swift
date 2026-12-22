import Foundation
import Testing
@testable import SweepCore

private let rule = #"rule Marker { strings: $a = "sweep-marker" condition: $a }"#

@Suite("Integrity: rules folder")
struct RuleFolderTests {
    private let integrity = Integrity(keys: MemoryKeys())

    private func engine(_ f: Fixture, integrity: Integrity?) -> YaraEngine {
        YaraEngine(ruleSets: YaraEngine.availableSets(definitionsDirectory: URL(fileURLWithPath: f.root),
                                                      integrity: integrity)
            .filter { !YaraEngine.RuleSet.appleNames.contains($0.name) })
    }

    private func put(_ f: Fixture, _ text: String, at name: String = "rules/mine.yar") -> String {
        _ = f.dir("rules")
        let path = f.root + "/" + name
        try? text.write(toFile: path, atomically: true, encoding: .utf8)
        return path
    }

    @Test("A file nobody approved is not used, and is named with the reason")
    func unapproved() {
        let f = Fixture("rules-unapproved")
        let path = put(f, rule)
        let engine = engine(f, integrity: integrity)
        #expect(engine.loadedSets.isEmpty)
        #expect(engine.failedSets.isEmpty, "not a failed set: it must not block the baseline")
        #expect(engine.unusedSets.map(\.path) == [path])
        #expect(!engine.unusedSets[0].reason.isEmpty)
    }

    @Test("An approved file is used until it is edited")
    func approved() {
        let f = Fixture("rules-approved")
        let path = put(f, rule)
        #expect(YaraEngine.approveRuleFile(path, integrity: integrity))
        #expect(engine(f, integrity: integrity).loadedSets == ["mine"])
        _ = put(f, rule + "\nrule Other { condition: true }")
        let edited = engine(f, integrity: integrity)
        #expect(edited.loadedSets.isEmpty)
        #expect(edited.unusedSets.count == 1)
        #expect(engine(f, integrity: nil).loadedSets.isEmpty, "no way to check means not used")
    }

    @Test("An approval does not carry over to another file name")
    func renamed() throws {
        let f = Fixture("rules-renamed")
        let path = put(f, rule)
        #expect(YaraEngine.approveRuleFile(path, integrity: integrity))
        try FileManager.default.moveItem(atPath: path, toPath: f.root + "/rules/other.yar")
        try FileManager.default.moveItem(atPath: path + ".mac", toPath: f.root + "/rules/other.yar.mac")
        #expect(engine(f, integrity: integrity).loadedSets.isEmpty)
    }

    @Test("The bytes that were checked are compiled, not a second read of the file")
    func sameBytes() {
        let f = Fixture("rules-same-bytes")
        let path = put(f, rule)
        #expect(YaraEngine.approveRuleFile(path, integrity: integrity))
        let sets = YaraEngine.availableSets(definitionsDirectory: URL(fileURLWithPath: f.root),
                                            integrity: integrity)
            .filter { $0.path == path }
        _ = put(f, "rule {")
        #expect(YaraEngine(ruleSets: sets).loadedSets == ["mine"])
    }

    @Test("An approved file cannot include one that was not checked")
    func include() {
        let f = Fixture("rules-include")
        let other = put(f, rule, at: "extra.txt")
        let path = put(f, "include \"\(other)\"")
        #expect(YaraEngine.approveRuleFile(path, integrity: integrity))
        let engine = engine(f, integrity: integrity)
        #expect(engine.loadedSets.isEmpty)
        #expect(engine.failedSets.count == 1)
    }
}
