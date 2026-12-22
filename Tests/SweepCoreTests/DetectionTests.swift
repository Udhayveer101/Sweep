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

    @Test("Code whose revocation could not be checked is not recorded as clean")
    func offlineIsNotClean() async throws {
        let f = Fixture("detect-baseline-offline")
        f.file("tools/a.sh", bytes: 10)
        let report = try await MalwareScanner().scan(context: scanContext(f) { _ in
            var signature = fakeSignature(.unverifiedSigner, cdhash: "a")
            signature.revocationUnknown = true
            return signature
        })
        #expect(report.cleanCDHashes == [])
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
        let store = QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { $0 }, home: f.root)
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

        // Web apps a browser makes: ad-hoc, under the browser maker's identifier.
        func app(_ name: String, _ identifier: String) throws -> String {
            let root = f.root + "/Applications/\(name).app"
            _ = try copy("Applications/\(name).app/Contents/MacOS/\(name)")
            try PropertyListSerialization.data(
                fromPropertyList: ["CFBundleExecutable": name, "CFBundleIdentifier": identifier,
                                   "CFBundlePackageType": "APPL"], format: .xml, options: 0)
                .write(to: URL(fileURLWithPath: root + "/Contents/Info.plist"))
            #expect(try run("/usr/bin/codesign", ["-f", "-s", "-", root]) == 0)
            return root
        }
        let shims = [try app("Mail", "com.google.Chrome.app.abcdef"), try app("News", "com.apple.Safari.WebApp.1F")]

        // A Homebrew service, started at login and kept running.
        let service = try copy("homebrew/Cellar/redis/7.0/bin/redis-server")
        try launchAgent(f, "homebrew.mxcl.redis", [service], extra: ["KeepAlive": true])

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
        let noted = report.review ?? []
        #expect(noted.allSatisfy { $0.confidence == .low && !$0.autoSelected })
        #expect(!noted.contains { (bare + shims).contains($0.path) })
    }
}

@Suite("Interpreters")
struct InterpreterTests {

    @Test("Finds the script behind each interpreter, and guesses nothing")
    func resolves() throws {
        let f = Fixture("detect-interpreter")
        let script = f.file("jobs/run.py", bytes: 8)
        let jobs = f.root + "/jobs"
        func target(_ program: String, _ arguments: [String]) -> String? {
            Interpreter.script(program: program, arguments: [program] + arguments, cwd: jobs, home: f.root)
        }
        #expect(target("/bin/sh", [script]) == script)
        #expect(target("/bin/zsh", ["-l", "run.py"]) == script)
        #expect(target("/usr/bin/python3.12", ["-u", "-W", "ignore", "run.py"]) == script)
        #expect(target("/Library/Frameworks/Python.app/Contents/MacOS/Python", [script]) == script)
        #expect(target("/usr/local/bin/node", ["--require", "other", script]) == script)
        #expect(target("/usr/bin/osascript", ["-l", "JavaScript", script]) == script)
        #expect(target("/usr/bin/php", ["-f", script]) == script)
        #expect(target("/usr/bin/env", ["A=1", "-i", "/bin/sh", script]) == script)
        #expect(target("/usr/bin/env", ["-S", "bash -x \(script)"]) == script)
        #expect(target("/bin/sh", ["-c", "exec ~/jobs/run.py --quiet"]) == script)

        #expect(target("/bin/sh", ["-c", "echo \(script)"]) == nil)
        #expect(target("/usr/bin/python3", ["-m", "http.server"]) == nil)
        #expect(target("/usr/bin/python3", ["-c", script]) == nil)
        #expect(target("/usr/bin/osascript", ["-e", script]) == nil)
        #expect(target("/usr/local/bin/tool", [script]) == nil)
        #expect(target("/bin/sh", ["missing.sh"]) == nil)
    }

    @Test("A bare program name is found on launchd's path, never in Sweep's folder")
    func bareNames() throws {
        let f = Fixture("detect-bare")
        #expect(Interpreter.locate("sh", cwd: "/", searchPath: ["/bin"]) == "/bin/sh")
        // `Package.swift` sits in the folder the tests run from.
        #expect(Interpreter.locate("Package.swift", cwd: f.root, searchPath: ["/bin"]) == f.root + "/Package.swift")

        let plist = f.dir("Library/LaunchAgents") + "/a.plist"
        try PropertyListSerialization.data(
            fromPropertyList: ["Label": "a", "ProgramArguments": ["sh", "run.sh"], "WorkingDirectory": f.root,
                               "EnvironmentVariables": ["TOKEN": "secret", "DYLD_INSERT_LIBRARIES": "/x"]],
            format: .xml, options: 0).write(to: URL(fileURLWithPath: plist))
        let script = f.file("run.sh", bytes: 8)
        let entry = try #require(PersistenceEnumerator(home: f.root, includeSystemDomains: false)
            .enumerate().entries.first)
        #expect(entry.programPath == "/bin/sh")
        #expect(entry.scriptPath == script)
        #expect(entry.injectedLibraries == ["DYLD_INSERT_LIBRARIES": "/x"])
    }

    private func procargs(_ argc: Int32, _ strings: [String], padding: Int = 3) -> [UInt8] {
        var out = withUnsafeBytes(of: argc) { Array($0) } + Array("/bin/sh".utf8) + [0]
        out += [UInt8](repeating: 0, count: padding)
        for string in strings { out += Array(string.utf8) + [0] }
        return out
    }

    @Test("Command-line buffers are bounds-checked and the environment is never returned")
    func parsing() {
        let parse = ProcessInventory.arguments(procargs:)
        #expect(parse(procargs(2, ["sh", "a.sh", "TOKEN=secret"])) == ["sh", "a.sh"])
        #expect(parse([]) == nil)
        #expect(parse([1, 0, 0]) == nil)
        #expect(parse([1, 0, 0, 0]) == nil)
        #expect(parse(procargs(-1, ["sh"])) == nil)
        #expect(parse(procargs(0, ["sh"])) == nil)
        #expect(parse(procargs(Int32.max, ["sh"])) == nil)
        #expect(parse(procargs(3, ["sh", "a.sh"])) == nil)
        #expect(parse(Array(procargs(1, ["sh"]).dropLast())) == nil)
        #expect(parse([2, 0, 0, 0] + Array("no terminator".utf8)) == nil)
        #expect(parse([1, 0, 0, 0, 0, 0, 0, 0]) == nil)
        for length in 0..<procargs(2, ["sh", "a.sh"]).count {
            _ = parse(Array(procargs(2, ["sh", "a.sh"]).prefix(length)))
        }
    }

    @Test("The command line of this process can be read")
    func live() throws {
        let command = try #require(ProcessInventory.command(of: getpid()))
        #expect(!command.arguments.isEmpty)
        #expect(command.cwd.hasPrefix("/"))
    }
}

@Suite("Scripts behind interpreters")
struct InterpreterScanTests {

    private func agent(_ f: Fixture, _ label: String, _ arguments: [String]) throws -> String {
        let path = f.dir("Library/LaunchAgents") + "/\(label).plist"
        try PropertyListSerialization.data(fromPropertyList: ["Label": label, "ProgramArguments": arguments],
                                           format: .xml, options: 0).write(to: URL(fileURLWithPath: path))
        return path
    }

    @Test("A startup script is judged itself, and every startup item that runs it is kept and moved")
    func startupScript() async throws {
        let f = Fixture("detect-startup-script")
        let script = f.file("payload/run", bytes: 64)
        try run("/bin/chmod", ["755", script])
        let first = try agent(f, "a", ["/bin/sh", script])
        let second = try agent(f, "b", ["/usr/bin/env", "bash", script])
        let hash = try #require(SHA256Digest.hex(ofFileAt: script))

        let report = try await MalwareScanner().scan(context: ProtectionContext(
            home: f.root, roots: [f.root + "/payload"],
            definitions: DefinitionsStore(malwareHashes: [hash]), scanSystemDomains: false))
        let finding = try #require(report.threats.first { $0.path == script })
        #expect(finding.threat == .maliciousPersistence)
        // Named a script, so never accused of being an unsigned program.
        #expect(!finding.signals.contains { $0.kind == .unsigned })
        #expect(Set([finding.persistence, finding.otherPersistence?.first].compactMap { $0?.configPath })
                == [first, second])

        let store = QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { $0 }, home: f.root,
                                    launchctl: { _ in 0 }, processes: { [] })
        let outcome = await store.quarantine(finding)
        #expect(outcome.status == .quarantined, "\(outcome.reason ?? "")")
        #expect(!FS.exists(script), "\(outcome.reason ?? "")")
        #expect(!FS.exists(first), "\(outcome.reason ?? "")")
        #expect(!FS.exists(second), "\(outcome.reason ?? "")")
    }

    @Test("Every startup item that runs one program goes with it, however it names it")
    func sharedProgram() async throws {
        let f = Fixture("detect-shared-program")
        let program = f.file("payload/helperd", bytes: 64)
        try run("/bin/chmod", ["755", program])
        let first = try agent(f, "a", [program])
        let second = f.dir("Library/LaunchAgents") + "/b.plist"
        try PropertyListSerialization.data(
            fromPropertyList: ["Label": "b", "ProgramArguments": ["helperd"],
                               "EnvironmentVariables": ["PATH": f.root + "/payload"]],
            format: .xml, options: 0).write(to: URL(fileURLWithPath: second))
        let hash = try #require(SHA256Digest.hex(ofFileAt: program))
        let report = try await MalwareScanner().scan(context: ProtectionContext(
            home: f.root, roots: [f.root + "/payload"],
            definitions: DefinitionsStore(malwareHashes: [hash]), scanSystemDomains: false))
        let finding = try #require(report.threats.first { $0.path == program })

        let store = QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { $0 }, home: f.root,
                                    launchctl: { _ in 0 }, processes: { [] })
        let outcome = await store.quarantine(finding)
        #expect(outcome.status == .quarantined, "\(outcome.reason ?? "")")
        for path in [program, first, second] { #expect(!FS.exists(path), "\(outcome.reason ?? "")") }
    }

    @Test("Only the accused startup item moves when the program is a shared interpreter")
    func sharedInterpreter() async throws {
        let f = Fixture("detect-shared-interpreter")
        let python = f.file("payload/python3", bytes: 64)
        try run("/bin/chmod", ["755", python])
        let innocent = try agent(f, "a", [python, "-V"])
        let accused = f.dir("Library/LaunchAgents") + "/b.plist"
        try PropertyListSerialization.data(
            fromPropertyList: ["Label": "b", "ProgramArguments": [python],
                               "EnvironmentVariables": ["DYLD_INSERT_LIBRARIES": "/x"]],
            format: .xml, options: 0).write(to: URL(fileURLWithPath: accused))
        let report = try await MalwareScanner().scan(context: ProtectionContext(
            home: f.root, roots: [f.root + "/payload"], scanSystemDomains: false))
        let finding = try #require(report.findings.first { $0.path == python })
        #expect(finding.persistence?.configPath == accused)

        let store = QuarantineStore(directory: URL(fileURLWithPath: f.root + "/q"), trash: { $0 }, home: f.root,
                                    launchctl: { _ in 0 }, processes: { [] })
        let outcome = await store.quarantine(finding)
        #expect(outcome.status == .quarantined, "\(outcome.reason ?? "")")
        #expect(!FS.exists(accused))
        #expect(FS.exists(innocent))
        #expect(FS.exists(python))
    }

    @Test("A running script is checked wherever it lives")
    func runningScript() async throws {
        let f = Fixture("detect-running-script")
        let script = f.file("elsewhere/job.py", bytes: 64)
        let folder = f.root + "/elsewhere"
        let hash = try #require(SHA256Digest.hex(ofFileAt: script))
        let report = try await MalwareScanner().scan(context: ProtectionContext(
            home: f.root, roots: [f.dir("Downloads")],
            definitions: DefinitionsStore(malwareHashes: [hash]), scanSystemDomains: false,
            processes: { [.init(pid: 42, path: "/usr/bin/python3")] },
            command: { _ in .init(arguments: ["python3", "job.py"], cwd: folder) }))
        #expect(report.findings.map(\.path) == [script])
        #expect(report.findings.first?.runningPID == 42)
    }
}
