import Foundation
import Testing
@testable import SweepCore

@Suite("Shown-only and synced wording")
struct ShownOnlyWordingTests {
    private func item(_ name: String, _ bytes: Int64, category: SweepCategory = .largeOldFiles,
                      synced: Bool = false) -> Item {
        Item(category: category, path: "/x/" + name, displayName: name, bytes: bytes, modified: Date(),
             risk: .review, rationale: synced ? [Rationale(rule: Rationale.syncedRule, detail: "")] : [])
    }

    @Test("Shown-only rows are left out of counts and added to totals as a note")
    func shownOnly() {
        let shown = item("sim", 1_000_000).shownOnly("Delete it in Xcode.")
        let mixed = CategoryResult(category: .largeOldFiles, items: [item("a", 10), shown])
        #expect(mixed.removableCount == 1 && mixed.shownOnlyBytes == 1_000_000 && mixed.totalBytes == 10)
        #expect(mixed.shownOnlyNote == "+ \(Format.bytes(1_000_000)) shown only")
        #expect(shown.shownOnlyHelp == "Delete it in Xcode.")
        let summary = RecommendationEngine().summary(for: mixed)
        #expect(summary.hasPrefix("1 item(s),") && summary.hasSuffix("shown only."))
        let only = CategoryResult(category: .largeOldFiles, items: [shown])
        #expect(RecommendationEngine().summary(for: only).hasPrefix("Nothing Sweep can clean. + "))
        #expect(CategoryResult(category: .largeOldFiles, items: [item("a", 10)]).shownOnlyNote == nil)
    }

    @Test("A row Sweep cannot identify is left out of totals and noted beside them")
    func unknown() {
        let why = Rationale(rule: "Unattributed", detail: "Sweep will not act on it.")
        let odd = item("odd", 500).with(risk: .unknown, rationale: [why], autoSelected: false)
        #expect(!odd.isSelectable && odd.shownOnlyHelp == why.detail)
        let mixed = CategoryResult(category: .largeOldFiles, items: [item("a", 10), odd])
        #expect(mixed.totalBytes == 10 && mixed.removableCount == 1 && mixed.shownOnlyBytes == 500)
        #expect(mixed.shownOnlyNote != nil)
    }

    @Test("Cancel is the default when a clean cannot be taken back")
    func cancelDefault() {
        let plain = item("b", 3), trash = item("old", 1, category: .trash)
        var selection = ItemSelection([plain])
        #expect(!selection.cancelIsDefault)
        for risky in [trash, item("a.pdf", 2, synced: true), item("Thing.app", 4)] {
            selection.set(risky, to: true)
            #expect(selection.cancelIsDefault)
            selection.set(risky, to: false)
            #expect(!selection.cancelIsDefault)
        }
    }

    @Test("The confirmation names synced items and follows unticking")
    func confirm() {
        let trash = item("old", 1, category: .trash), cloud = item("a.pdf", 2, synced: true), plain = item("b", 3)
        var selection = ItemSelection([trash, cloud, plain])
        #expect(selection.confirmMessage.hasPrefix("1 item(s) already in the Trash will be deleted for good."))
        #expect(selection.confirmMessage.contains("(a.pdf): cleaning removes it on every device."))
        #expect(selection.confirmMessage.contains("The other 2 item(s) go to the Trash."))
        selection.set(cloud, to: false)
        #expect(!selection.confirmMessage.contains("every device"))
    }
}

@Suite("Opening a category during a scan")
struct ScanProgressListTests {
    @Test("A finished category lists what the report would, not what is inside another")
    func listed() {
        func item(_ path: String, _ category: SweepCategory, _ bytes: Int64) -> Item {
            Item(category: category, path: path, displayName: path, bytes: bytes, modified: Date(),
                 risk: .safe, rationale: [])
        }
        var progress = ScanProgress()
        progress.add(CategoryResult(category: .largeOldFiles, items: [item("/x/a/b", .largeOldFiles, 4)]))
        #expect(progress.result(for: .largeOldFiles)?.items.count == 1)
        progress.add(CategoryResult(category: .userCaches,
                                    items: [item("/x/c", .userCaches, 1), item("/x/a", .userCaches, 10)]))
        #expect(progress.result(for: .largeOldFiles)?.items.isEmpty == true)
        #expect(progress.result(for: .userCaches)?.items.map(\.path) == ["/x/a", "/x/c"])
        #expect(progress.totalBytes == 11)
        #expect(progress.result(for: .trash) == nil)
    }
}

@Suite("macOS protection status")
struct SystemProtectionTests {
    private static let gatekeeperOn = CommandOutput(status: 0, text: "assessments enabled\n")
    private static let sipOn = CommandOutput(status: 0, text: "System Integrity Protection status: enabled.\n")

    private func check(_ spctl: CommandOutput?, _ csrutil: CommandOutput?) -> SystemProtection {
        SystemProtection.check { path, arguments in
            #expect(arguments == (path.hasSuffix("spctl") ? ["--status"] : ["status"]))
            return path == "/usr/sbin/spctl" ? spctl : csrutil
        }
    }

    private func report(cancelled: Bool = false, complete: Bool = true,
                        _ edit: (inout ScanCoverage) -> Void = { _ in }) -> MalwareReport {
        var coverage = ScanCoverage()
        edit(&coverage)
        var report = MalwareReport(started: Date(), finished: Date(), findings: [], coverage: coverage,
                                   cancelled: cancelled, definitions: nil)
        report.cleanCDHashes = complete ? [] : nil
        return report
    }

    private func rules(age: TimeInterval = 0, version: String? = "1", reason: String? = nil) -> XProtectStatus {
        XProtectStatus(rulesVersion: version, rulesUpdated: Date().addingTimeInterval(-age), ruleCount: 5,
                       blockedExtensions: [:], remediatorPresent: true, unavailableReason: reason)
    }

    private var allOn: SystemProtection { check(Self.gatekeeperOn, Self.sipOn) }

    @Test("Only an exact answer counts as on or off")
    func parsing() {
        #expect(allOn == SystemProtection(gatekeeper: .on, integrity: .on))
        let off = check(CommandOutput(status: 1, text: "assessments disabled\n"),
                        CommandOutput(status: 0, text: "System Integrity Protection status: disabled.\n"))
        #expect(off == SystemProtection(gatekeeper: .off, integrity: .off))
        let custom = """
        System Integrity Protection status: unknown (Custom Configuration).

        Configuration:
            Apple Internal: enabled
            Filesystem Protections: disabled
        """
        #expect(check(nil, CommandOutput(status: 0, text: custom)).integrity == .off)
        for bad in [nil, CommandOutput(status: 0, text: ""), CommandOutput(status: 0, text: "enabled"),
                    CommandOutput(status: 1, text: "assessments enabled\n"),
                    CommandOutput(status: 1, text: "System Integrity Protection status: enabled.")] {
            #expect(check(bad, bad) == SystemProtection(gatekeeper: .couldNotCheck, integrity: .couldNotCheck))
        }
    }

    @Test("A command that hangs or cannot start gives no answer")
    func timeBox() {
        let started = Date()
        #expect(SystemCommand.run("/bin/sleep", ["5"], timeout: 0.2) == nil)
        #expect(Date().timeIntervalSince(started) < 4)
        #expect(SystemCommand.run("/no/such/program", [], timeout: 1) == nil)
        #expect(SystemCommand.run("/bin/echo", ["$HOME"], timeout: 5)?.text == "$HOME\n")
    }

    @Test("A protection that is off leads, and never shares the screen with the clean message")
    func weakness() {
        let sipOff = SystemProtection(gatekeeper: .on, integrity: .off)
        let verdict = ProtectionVerdict.judge(report: report(), system: sipOff, xprotect: rules())
        #expect(verdict.level == .warning)
        #expect(verdict.headline == "System Integrity Protection is off or weakened")
        let gatekeeper = SystemProtection(gatekeeper: .off, integrity: .on)
        #expect(ProtectionVerdict.judge(report: report(), system: gatekeeper, xprotect: rules()).headline
            == "Gatekeeper is off")
        let stale = ProtectionVerdict.judge(report: report(), system: allOn, xprotect: rules(age: 61 * 86_400))
        #expect(stale.headline == "XProtect's malware rules are out of date" && stale.level == .warning)
    }

    @Test("Nothing unanswered reads as fine")
    func couldNotCheck() {
        let verdicts = [
            ProtectionVerdict.judge(report: report(), system: nil, xprotect: rules()),
            ProtectionVerdict.judge(report: report(), system: check(nil, Self.sipOn), xprotect: rules()),
            ProtectionVerdict.judge(report: report(), system: allOn, xprotect: nil),
            ProtectionVerdict.judge(report: report(), system: allOn, xprotect: rules(version: nil)),
            ProtectionVerdict.judge(report: report(), system: allOn, xprotect: rules(reason: "gone")),
            ProtectionVerdict.judge(report: report(), system: allOn, xprotect: rules(), rulesFailed: true),
            ProtectionVerdict.judge(report: report { $0.unreadable = [SkipRecord(path: "/x", reason: .permissionDenied)] },
                                    system: allOn, xprotect: rules()),
        ]
        for verdict in verdicts {
            #expect(!verdict.headline.contains("No known threats"))
            #expect(verdict.level == .partial && !verdict.unchecked.isEmpty)
        }
        #expect(ProtectionVerdict.systemLines(nil, xprotect: nil).allSatisfy { $0.contains("could not check") })
        #expect(rules(version: nil).summary.contains("could not check"))
    }

    @Test("All fine says what was checked and when; a partial check is not green")
    func clean() {
        let verdict = ProtectionVerdict.judge(report: report(), system: allOn, xprotect: rules())
        #expect(verdict.level == .clean)
        #expect(verdict.headline.hasPrefix("No known threats found by these checks on "))
        let cloud = report { $0.unchecked = ["/x"] }
        // The same shape a scan that ran out of time leaves behind.
        let partial = ProtectionVerdict.judge(report: cloud, system: allOn, xprotect: rules())
        #expect(partial.level == .partial && partial.headline == "Could not check everything")
        #expect(partial.unchecked == ["1 item(s) in full"])
        // Cut at the entry limit: nothing listed, but the scanner offers no clean hashes.
        let capped = ProtectionVerdict.judge(report: report(complete: false), system: allOn, xprotect: rules())
        #expect(capped.level == .partial && !capped.headline.contains("No known threats"))
        #expect(!ProtectionVerdict.judge(report: report(cancelled: true), system: allOn, xprotect: rules())
            .headline.contains("No known threats"))
    }

    @Test("Entries worth a look stop a clean headline without being called threats")
    func review() {
        var noted = report()
        noted.review = [Finding(path: "/a", displayName: "a", bytes: 1, threat: .unknown, confidence: .low,
                                signals: [], persistence: nil)]
        let verdict = ProtectionVerdict.judge(report: noted, system: allOn, xprotect: rules()).noting(review: noted)
        #expect(verdict.level == .partial && verdict.headline == "1 item(s) worth a look")
        #expect(noted.threats.isEmpty)
        // A warning is not softened, and nothing changes without entries.
        let off = ProtectionVerdict.judge(report: noted, flagged: 1, system: allOn, xprotect: rules())
        #expect(off.noting(review: noted) == off)
        let clean = ProtectionVerdict.judge(report: report(), system: allOn, xprotect: rules())
        #expect(clean.noting(review: report()) == clean)
    }

    @Test("Quarantining everything found does not turn the result clean")
    func handled() {
        let verdict = ProtectionVerdict.judge(report: report(), flagged: 2, system: allOn, xprotect: rules())
        #expect(verdict.level == .warning && verdict.headline == "This check flagged 2 item(s)")
    }
}

@Suite("Advice after a hit")
struct AfterAHitTests {
    @Test("The advice stays once the finding has been quarantined")
    func stays() {
        #expect(!ProtectionVerdict.advisesAfterAHit(flagged: 0))
        #expect(ProtectionVerdict.advisesAfterAHit(flagged: 1))
        // An old quarantined file: the sheet still advises, a clean result screen does not.
        #expect(ProtectionVerdict.advisesAfterAHit(flagged: 0, quarantined: 1))
        for step in ["another device", "sign out other sessions", "crypto wallets"] {
            #expect(ProtectionVerdict.afterAHit.contains(step))
        }
    }
}

@Suite("Cloud-only previews")
struct CloudOnlyPreviewTests {
    @Test("A file whose contents are only in the cloud is never opened for a preview")
    func refused() {
        let fixture = Fixture()
        let photo = fixture.file("Pictures/a.jpg", bytes: 10)
        let local = PreviewPolicy(home: fixture.root, excluded: [], sweepData: fixture.root + "/data")
        // The same file, with only the dataless flag added.
        let cloud = PreviewPolicy(home: fixture.root, excluded: [], sweepData: fixture.root + "/data") { path in
            FS.meta(path).map {
                FS.Meta(isDirectory: $0.isDirectory, isSymlink: $0.isSymlink, bytes: $0.bytes, modified: $0.modified,
                        deviceID: $0.deviceID, inode: $0.inode, owner: $0.owner, linkCount: $0.linkCount,
                        flags: $0.flags | 0x4000_0000)
            }
        }
        #expect(local.allows(photo))
        #expect(!cloud.allows(photo))
    }
}
