import Foundation
import Testing
@testable import SweepCore

/// A signature the scanner is told it read, so no test depends on a real identity.
func fakeSignature(_ status: CodeSignature.Status, cdhash: String? = nil, teamID: String? = nil,
                   signingID: String? = nil, leaf: String? = nil) -> CodeSignature {
    CodeSignature(status: status, cdhash: cdhash, teamID: teamID, signingID: signingID,
                  leafCertificateSHA256: leaf, isHardenedRuntime: false,
                  designatedRequirementMismatch: false, rawStatus: 0)
}

/// A scan confined to the fixture: no system domains, so no real processes or startup items.
private func scanContext(_ f: Fixture, baseline: TrustBaseline = TrustBaseline(),
                         definitions: DefinitionsStore = DefinitionsStore(),
                         signature: @escaping @Sendable (String) -> CodeSignature) -> ProtectionContext {
    ProtectionContext(home: f.root, roots: [f.root], definitions: definitions, baseline: baseline,
                      scanSystemDomains: false, signature: signature)
}

@Suite("Trust baseline")
struct TrustBaselineBuildTests {

    @Test("Built from what a finished scan found clean, never from the findings")
    func cleanOnly() async throws {
        let f = Fixture("detect-baseline")
        f.file("tools/good.sh", bytes: 10)
        f.file("tools/.hidden.sh", bytes: 10)
        let context = scanContext(f) { path in
            path.hasSuffix("good.sh") ? fakeSignature(.adHoc, cdhash: "good")
                                      : fakeSignature(.revoked, cdhash: "bad")
        }
        let report = try await MalwareScanner().scan(context: context)
        #expect(report.cleanCDHashes == ["good"])

        let store = BaselineStore(directory: URL(fileURLWithPath: f.dir("data")))
        #expect(!store.establishIfNeeded(from: report, rulesLoaded: false))
        #expect(store.establishIfNeeded(from: report, rulesLoaded: true))
        #expect(store.load().knownCDHashes == ["good"])
        // Never replaced once it exists.
        #expect(!store.establishIfNeeded(from: report, rulesLoaded: true))
    }

    @Test("A scan cut short gives no baseline")
    func incomplete() async throws {
        let f = Fixture("detect-baseline-cut")
        f.file("tools/a.sh", bytes: 10)
        let context = ProtectionContext(home: f.root, roots: [f.root],
                                        limits: FS.WalkLimits(maxDepth: 8, maxEntries: 1),
                                        scanSystemDomains: false,
                                        signature: { _ in fakeSignature(.adHoc, cdhash: "a") })
        let report = try await MalwareScanner().scan(context: context)
        #expect(report.cleanCDHashes == nil)
        let store = BaselineStore(directory: URL(fileURLWithPath: f.dir("data")))
        #expect(!store.establishIfNeeded(from: report, rulesLoaded: true))
    }

    @Test("A baseline without a version is discarded and rebuilt")
    func unversioned() throws {
        let f = Fixture("detect-baseline-old")
        let store = BaselineStore(directory: URL(fileURLWithPath: f.dir("data")))
        try Data(#"{"cdhashes":["bad"],"established":"2026-01-01T00:00:00Z"}"#.utf8).write(to: store.fileURL)
        #expect(!store.exists)
        #expect(store.load().knownCDHashes.isEmpty)
        #expect(store.establish(cdhashes: ["good"]))
        #expect(store.load().knownCDHashes == ["good"])
    }

    @Test("The baseline never vouches for tampered, revoked or unreadable code")
    func neverForBroken() {
        let baseline = TrustBaseline(knownCDHashes: ["x"], established: .now)
        for status in [CodeSignature.Status.tampered, .revoked, .undetermined] {
            #expect(baseline.evaluate(signature: fakeSignature(status, cdhash: "x"), exactMatch: false) == .untrusted)
        }
        #expect(baseline.evaluate(signature: fakeSignature(.adHoc, cdhash: "x"), exactMatch: false) != .untrusted)
        #expect(baseline.evaluate(signature: fakeSignature(.adHoc, cdhash: "x"), exactMatch: true) == .untrusted)
    }
}

@Suite("Apple's blocked extensions")
struct BlockedExtensionTests {

    @Test("Each identifier keeps every team it is blocked for, and needs one")
    func readsTeams() throws {
        let f = Fixture("detect-xprotect-meta")
        let path = f.dir("x") + "/XProtect.meta.plist"
        let entries: [[String: String]] = [
            ["CFBundleIdentifier": "com.bad.ext", "Developer Identifier": "AAA"],
            ["CFBundleIdentifier": "com.bad.ext", "Developer Identifier": "BBB"],
            ["CFBundleIdentifier": "com.noteam.ext"],
        ]
        try PropertyListSerialization.data(fromPropertyList: ["ExtensionBlacklist": ["Extensions": entries]],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: path))
        #expect(XProtectStatus.readBlockedExtensions(at: path) == ["com.bad.ext": ["AAA", "BBB"]])
    }

    @Test("Same identifier from another team, or with no team, is not blocked")
    func teamMustMatch() async throws {
        let f = Fixture("detect-blocked-team")
        let contents = f.dir("Applications/Helper.app/Contents")
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.bad.ext"],
                                           format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: contents + "/Info.plist"))

        func blocked(team: String?) async throws -> Bool {
            let context = ProtectionContext(
                home: f.root, roots: [f.root], scanSystemDomains: false,
                appleBlockedExtensions: ["com.bad.ext": ["AAA", "BBB"]],
                signature: { _ in fakeSignature(.developerID, cdhash: "c", teamID: team) })
            return try await MalwareScanner().scan(context: context).findings
                .contains { $0.signals.contains { $0.kind == .appleBlockedExtension } }
        }
        #expect(try await blocked(team: "BBB"))
        #expect(try await !blocked(team: "OTHER"))
        #expect(try await !blocked(team: nil))
    }
}

/// Runs a system developer tool on fixture files only.
@discardableResult
func run(_ tool: String, _ arguments: [String]) throws -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: tool)
    process.arguments = arguments
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    return process.terminationStatus
}

@Suite("Sweep's own signature")
struct SelfCheckTests {

    @Test("The running build passes, and a changed copy of an ad-hoc bundle does not")
    func changedCopy() throws {
        #expect(CodeSignatureInspector.selfProblem() == nil)

        let f = Fixture("detect-self")
        let app = f.dir("Sweep.app/Contents/MacOS")
        let binary = app + "/Sweep"
        try FileManager.default.copyItem(atPath: "/bin/ls", toPath: binary)
        try PropertyListSerialization.data(
            fromPropertyList: ["CFBundleExecutable": "Sweep", "CFBundleIdentifier": "test.sweep",
                               "CFBundlePackageType": "APPL"], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: f.root + "/Sweep.app/Contents/Info.plist"))
        try Data("original".utf8).write(to: URL(fileURLWithPath: f.dir("Sweep.app/Contents/Resources") + "/a.txt"))
        #expect(try run("/usr/bin/codesign", ["-f", "-s", "-", f.root + "/Sweep.app"]) == 0)
        #expect(CodeSignatureInspector.selfProblem(at: f.root + "/Sweep.app") == nil)

        try Data("changed".utf8).write(to: URL(fileURLWithPath: f.root + "/Sweep.app/Contents/Resources/a.txt"))
        #expect(CodeSignatureInspector.selfProblem(at: f.root + "/Sweep.app") != nil)
    }
}

@Suite("Revocation and broken signatures")
struct RevocationTests {

    private func scan(_ name: String, _ signature: CodeSignature) async throws -> MalwareReport {
        let f = Fixture(name)
        f.file("tools/tool.sh", bytes: 10)
        try FileManager.default.moveItem(atPath: f.root + "/tools/tool.sh", toPath: f.root + "/tools/tool")
        try run("/bin/chmod", ["755", f.root + "/tools/tool"])
        return try await MalwareScanner().scan(context: ProtectionContext(
            home: f.root, roots: [f.root], scanSystemDomains: false, signature: { _ in signature }))
    }

    @Test("A revoked certificate is a finding of its own, for review only")
    func revoked() async throws {
        let report = try await scan("detect-revoked", fakeSignature(.revoked, cdhash: "r"))
        let finding = try #require(report.threats.first)
        #expect(finding.threat == .suspicious)
        #expect(!finding.autoSelected)
        #expect(finding.signals.first?.kind == .signatureRevoked)
    }

    @Test("A developer's broken signature is a finding; a strict-only failure is not")
    func broken() async throws {
        var signature = fakeSignature(.tampered, cdhash: "b", teamID: "TEAM")
        #expect(try await scan("detect-strict", signature).threats.isEmpty)
        signature.signatureBroken = true
        let finding = try #require(try await scan("detect-broken", signature).threats.first)
        #expect(finding.threat == .suspicious)
        #expect(!finding.autoSelected)
    }

    @Test("Offline is unknown, never clean")
    func offline() async throws {
        #expect(CodeSignatureInspector.revocation(failure: -67635) == .unknown)
        #expect(CodeSignatureInspector.revocation(failure: -67820) == .revoked)
        #expect(CodeSignatureInspector.revocation(failure: -2_147_409_652) == .revoked)

        var signature = fakeSignature(.developerID, cdhash: "d", teamID: "TEAM")
        signature.revocationUnknown = true
        let report = try await scan("detect-offline", signature)
        #expect(report.threats.isEmpty)
        #expect(report.coverage.revocationUnchecked == 1)
        #expect(report.coverage.artifactsTrusted == 0)
        #expect(!report.coverage.wasComplete)
        #expect(!report.isTrulyClean)
    }

    @Test("Apple's own code stays Apple's, and a re-signed copy is ad-hoc with nothing to revoke")
    func realSignatures() throws {
        #expect(CodeSignatureInspector.inspect(path: "/bin/ls").status == .appleSystem)
        let f = Fixture("detect-adhoc-copy")
        let copy = f.dir("x") + "/tool"
        try FileManager.default.copyItem(atPath: "/bin/ls", toPath: copy)
        #expect(try run("/usr/bin/codesign", ["-f", "-s", "-", copy]) == 0)
        let signature = CodeSignatureInspector.inspect(path: copy)
        #expect(signature.status == .adHoc)
        #expect(!signature.revocationUnknown && !signature.signatureBroken)
    }
}

@Suite("Running programs")
struct RunningProgramTests {

    @Test("The user's own programs are checked wherever they live, each once")
    func outsideRoots() async throws {
        let f = Fixture("detect-running")
        let mine = f.file("elsewhere/mine", bytes: 10)
        let theirs = f.file("elsewhere/theirs", bytes: 10)
        let context = ProtectionContext(
            home: f.root, roots: [f.dir("Downloads")], scanSystemDomains: false,
            signature: { _ in fakeSignature(.revoked, cdhash: "r") },
            processes: {
                // The same file spelled both ways, and another user's program.
                [.init(pid: 10, path: mine), .init(pid: 11, path: "/private" + mine),
                 .init(pid: 12, path: theirs, uid: getuid() &+ 1),
                 .init(pid: 13, path: "/bin/sleep")]
            })
        let report = try await MalwareScanner().scan(context: context)
        #expect(report.findings.map(\.path) == [mine])
        #expect(report.coverage.artifactsExamined == 1)
        #expect(report.findings.first?.runningPID != nil)
    }

    @Test("The real process list names this user as its own owner")
    func owners() {
        let own = ProcessInventory.running().first { $0.pid == getpid() }
        #expect(own?.uid == getuid())
    }
}

private let marker = "SWEEP-TEST-MARKER"

/// A one-rule set that matches the marker above.
private func ruleSet(_ f: Fixture, _ name: String, source: String? = nil) throws -> YaraEngine.RuleSet {
    let path = f.dir("rules") + "/\(name).yar"
    let rule = source ?? "rule Test_Marker { strings: $a = \"\(marker)\" condition: $a }"
    try rule.write(toFile: path, atomically: true, encoding: .utf8)
    return YaraEngine.RuleSet(name: name, path: path, licence: "test")
}

private func marked(_ f: Fixture, _ relative: String) throws -> String {
    f.dir((relative as NSString).deletingLastPathComponent)
    let path = f.root + "/" + relative
    try "#!/bin/sh\n# \(marker)\n".write(toFile: path, atomically: true, encoding: .utf8)
    return path
}

@Suite("Content rules")
struct ContentRuleTests {

    @Test("One bad rule file leaves the others working, and matches name their set")
    func separateCompilers() throws {
        let f = Fixture("detect-yara-sets")
        let engine = YaraEngine(ruleSets: [try ruleSet(f, "Bad", source: "rule {"), try ruleSet(f, "Good"),
                                           try ruleSet(f, "Also")])
        #expect(engine.failedSets.map(\.name) == ["Bad"])
        #expect(engine.loadedSets == ["Good", "Also"])
        let scan = engine.scan(path: try marked(f, "x/a.sh"))
        #expect(scan.complete)
        #expect(Set(scan.matches.map(\.ruleSet)) == ["Good", "Also"])
        #expect(engine.scan(path: try marked(f, "x/b.sh"), only: ["Also"]).matches.map(\.ruleSet) == ["Also"])
    }

    @Test("A bundle is read through its executables, helpers and applet scripts")
    func bundles() throws {
        let f = Fixture("detect-yara-app")
        _ = try marked(f, "App.app/Contents/Library/LoginItems/H.app/Contents/MacOS/H")
        let engine = YaraEngine(ruleSets: [try ruleSet(f, "Good")])
        #expect(engine.scan(path: f.root + "/App.app").matches.count == 1)

        _ = try marked(f, "Applet.app/Contents/Resources/Scripts/main.scpt")
        #expect(engine.scan(path: f.root + "/Applet.app").matches.count == 1)

        // Nothing to read is not the same as nothing found.
        f.dir("Empty.app/Contents")
        #expect(!engine.scan(path: f.root + "/Empty.app").complete)
    }

    @Test("A file over the size cap could not be checked")
    func sizeCap() async throws {
        let f = Fixture("detect-yara-cap")
        let file = try marked(f, "tools/a.sh")
        let engine = YaraEngine(ruleSets: [try ruleSet(f, "Good")], maxFileBytes: 4)
        #expect(!engine.scan(path: file).complete)

        let report = try await MalwareScanner().scan(context: ProtectionContext(
            home: f.root, roots: [f.root + "/tools"], yara: engine, scanSystemDomains: false))
        #expect(report.coverage.unchecked == [file])
        #expect(report.coverage.artifactsTrusted == 0)
        #expect(!report.isTrulyClean)
        #expect(report.cleanCDHashes?.isEmpty == true)
    }

    @Test("Apple's rules accuse signed and baseline-trusted code; other rules do not")
    func appleBeatsTrust() async throws {
        let f = Fixture("detect-yara-trust")
        _ = try marked(f, "apps/Signed.app/Contents/MacOS/Signed")
        func scan(_ set: String, status: CodeSignature.Status, cdhash: String = "c") async throws -> [Finding] {
            let engine = YaraEngine(ruleSets: [try ruleSet(f, set)])
            return try await MalwareScanner().scan(context: ProtectionContext(
                home: f.root, roots: [f.root + "/apps"],
                baseline: TrustBaseline(knownCDHashes: ["c"], established: .now),
                yara: engine, scanSystemDomains: false,
                signature: { _ in fakeSignature(status, cdhash: cdhash) })).threats
        }
        for status in [CodeSignature.Status.developerID, .notarized, .adHoc] {
            let apple = try await scan("XProtect", status: status)
            #expect(apple.count == 1)
            #expect(apple.allSatisfy { !$0.autoSelected })
            #expect(try await scan("Third", status: status).isEmpty)
        }
        #expect(try await scan("Third", status: .unsigned, cdhash: "new").count == 1)
    }

    @Test("Quarantine offers nothing back when the re-check could not finish")
    func recheck() async throws {
        let f = Fixture("detect-yara-recheck")
        let file = try marked(f, "tools/a.sh")
        let store = QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { $0 })
        let finding = Finding(path: file, displayName: "a.sh", bytes: 8, threat: .knownMalware,
                              confidence: .medium,
                              signals: [Signal(kind: .contentRuleMatch, detail: "", name: "Test_Marker", source: "Good")],
                              sha256: SHA256Digest.hex(ofFileAt: file))
        #expect(await store.quarantine(finding).status == .quarantined)
        let withdrawn = try ruleSet(f, "Other", source: "rule Nothing { condition: false }")
        let capped = YaraEngine(ruleSets: [withdrawn], maxFileBytes: 4)
        #expect(await store.recheck(with: DefinitionsStore(), engine: capped).isEmpty)
        let broken = YaraEngine(ruleSets: [withdrawn, try ruleSet(f, "Bad", source: "rule {")])
        #expect(await store.recheck(with: DefinitionsStore(), engine: broken).isEmpty)
        #expect(await store.recheck(with: DefinitionsStore(), engine: YaraEngine(ruleSets: [withdrawn])).count == 1)
    }
}

/// The false-positive budget: what an ordinary developer's Mac holds must not raise an alarm.
/// Real compiler output, real signatures and the real XProtect rules.
@Suite("Developer builds raise no alarm")
struct FalsePositiveBudgetTests {

    private func launchAgent(_ f: Fixture, _ label: String, _ arguments: [String],
                             extra: [String: Any] = [:]) throws {
        var plist: [String: Any] = ["Label": label, "ProgramArguments": arguments, "RunAtLoad": true]
        plist.merge(extra) { $1 }
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: f.dir("Library/LaunchAgents") + "/\(label).plist"))
    }

    private func script(_ f: Fixture, _ relative: String, _ body: String) throws -> String {
        f.dir((relative as NSString).deletingLastPathComponent)
        let path = f.root + "/" + relative
        try body.write(toFile: path, atomically: true, encoding: .utf8)
        try run("/bin/chmod", ["755", path])
        return path
    }

    @Test("Ad-hoc and unsigned builds, run by hand, at login or right now")
    func developerMac() async throws {
        let f = Fixture("detect-budget")
        let source = f.dir("src") + "/main.c"
        try "int main(void) { return 0; }".write(toFile: source, atomically: true, encoding: .utf8)
        let adHoc = f.dir("Projects/app/.build/debug") + "/tool"
        #expect(try run("/usr/bin/xcrun", ["clang", "-o", adHoc, source]) == 0)
        func copy(_ relative: String) throws -> String {
            f.dir((relative as NSString).deletingLastPathComponent)
            try FileManager.default.copyItem(atPath: adHoc, toPath: f.root + "/" + relative)
            return f.root + "/" + relative
        }
        let unsigned = try copy("Projects/legacy/build/legacy")
        #expect(try run("/usr/bin/codesign", ["--remove-signature", unsigned]) == 0)
        let shared = try copy(".local/share/mytool/bin/mytool")
        let daemon = try copy("homebrew/Cellar/syncd/1.0/bin/syncd")
        let devApp = try copy("Projects/app/build/Debug/Demo.app/Contents/MacOS/Demo")
        try PropertyListSerialization.data(
            fromPropertyList: ["CFBundleExecutable": "Demo", "CFBundleIdentifier": "dev.demo",
                               "CFBundlePackageType": "APPL"], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: f.root + "/Projects/app/build/Debug/Demo.app/Contents/Info.plist"))
        #expect(try run("/usr/bin/codesign", ["-f", "-s", "-",
                                              f.root + "/Projects/app/build/Debug/Demo.app"]) == 0)

        let python = try script(f, "Projects/bot/bot.py", "print('hello')\n")
        let venv = try copy("Projects/bot/.venv/bin/python3")
        let server = try script(f, "Projects/web/server.js", "console.log('listening')\n")
        let backup = try script(f, "bin/backup.sh", "#!/bin/sh\nrsync -a ~/Documents /Volumes/Backup\n")

        try launchAgent(f, "dev.syncd", [daemon])
        try launchAgent(f, "dev.legacy", [unsigned])
        try launchAgent(f, "dev.mytool", [shared, "--serve"])
        try launchAgent(f, "dev.bot", [venv, python])
        try launchAgent(f, "dev.web", ["/usr/local/bin/node", server])
        try launchAgent(f, "dev.backup", ["/bin/sh", backup])
        try launchAgent(f, "dev.inline", ["/bin/sh", "-c", "cd ~/Projects && ./run"])

        let engine = YaraEngine(ruleSets: YaraEngine.availableSets(
            definitionsDirectory: URL(fileURLWithPath: f.dir("definitions"))))
        let running = [adHoc, unsigned, shared, devApp, venv].enumerated().map {
            ProcessInventory.Process(pid: Int32(100 + $0.offset), path: $0.element)
        }
        let report = try await MalwareScanner().scan(context: ProtectionContext(
            home: f.root, roots: [f.root], yara: engine.isLoaded ? engine : nil,
            scanSystemDomains: false, processes: { running }))

        #expect(report.coverage.artifactsExamined > 8)
        #expect(report.threats.allSatisfy { $0.confidence == .low && !$0.autoSelected })
        // Without a startup item nothing about these is worth a word.
        let bare = [adHoc, devApp, f.root + "/Projects/app/build/Debug/Demo.app"]
        #expect(!report.threats.contains { bare.contains($0.path) })
    }
}
