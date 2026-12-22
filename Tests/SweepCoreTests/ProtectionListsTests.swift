import Foundation
import Testing
@testable import SweepCore

@Suite("Protection lists")
struct ProtectionListsTests {
    private func log(_ statuses: String...) -> CommandOutput {
        let lines = statuses.map {
            #"{"processImagePath":"/x/Scanner\#($0)","eventMessage":"{\"status_message\":\"\#($0)\"}"}"#
        }
        return CommandOutput(status: 0, text: (lines + [#"{"count":2,"finished":1}"#]).joined(separator: "\n"))
    }

    @Test("A missing setting is never read as on")
    func updates() {
        let none = ProtectionLists.updateLines(softwareUpdate: nil, appStore: nil)
        #expect(none.allSatisfy { $0.hasSuffix("could not check") })
        let mixed = ProtectionLists.updateLines(
            softwareUpdate: ["AutomaticDownload": true, "AutomaticallyInstallMacOSUpdates": false,
                             "CriticalUpdateInstall": true],
            appStore: ["AutoUpdate": true])
        #expect(mixed.map { $0.components(separatedBy: ": ")[1] } == ["on", "off", "could not check", "on"])
    }

    @Test("The Remediator log repeats what it does not know, and says when it cannot be read")
    func remediator() {
        for failed in [nil, CommandOutput(status: 64, text: "Must be admin")] {
            #expect(ProtectionLists.remediatorLine(failed).hasSuffix("could not check."))
        }
        #expect(ProtectionLists.remediatorLine(log()).contains("no scans"))
        #expect(ProtectionLists.remediatorLine(log("NoThreatDetected", "Success"))
            .hasSuffix("NoThreatDetected: 1; Success from ScannerSuccess: 1."))
        // A changed or redacted format must not read as "nothing ran".
        let odd = #"{"eventMessage":"<private>"}"#
        #expect(ProtectionLists.remediatorLine(CommandOutput(status: 0, text: odd)).hasSuffix("could not check."))
        let some = log("NoThreatDetected").text + "\n" + odd
        #expect(ProtectionLists.remediatorLine(CommandOutput(status: 0, text: some)).hasSuffix("could not read: 1."))
    }

    @Test("Startup items are listed, with what could not be read counted")
    func startup() {
        var found = PersistenceEnumerator.Result()
        found.entries = [PersistenceEntry(mechanism: .launchAgent, configPath: "/a.plist", programPath: nil,
                                          arguments: [], label: "a", disabled: true)]
        found.unreadable = [SkipRecord(path: "/b", reason: .permissionDenied)]
        let lists = ProtectionLists(persistence: found, softwareUpdate: nil, appStore: nil, log: nil)
        #expect(lists.startsItself.map(\.path) == ["/a.plist"] && lists.startsItself[0].how.hasSuffix("switched off"))
        #expect(lists.unreadableStartup == 1)
    }

    @Test("Output larger than a pipe holds does not stall the command")
    func largeOutput() {
        let output = SystemCommand.run("/usr/bin/head", ["-c", "300000", "/dev/zero"], timeout: 10)
        #expect(output?.status == 0 && output?.text.utf8.count == 300_000)
    }
}
