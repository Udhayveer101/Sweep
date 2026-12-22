import Foundation
import Testing
@testable import SweepCore

@Suite("Put Back asks what the record allows")
struct PutBackStepTests {
    private func entry(_ path: String, linked: UUID? = nil) -> QuarantineEntry {
        var entry = QuarantineEntry(originalPath: path, displayName: "x", bytes: 1, sha256: nil, threat: .suspicious,
                                    confidence: .low, detectionName: nil, originalMode: 0o755, storedName: "s")
        entry.linked = linked
        return entry
    }

    @Test("A trusted record that no longer matches goes straight back, one that still does is asked about")
    func verified() {
        let one = entry("/x/a")
        let trust = [one.id: QuarantineTrust.verified]
        #expect(PutBackStep.decide(one, partner: nil, trust: trust, stoppedMatching: true) == .now)
        #expect(PutBackStep.decide(one, partner: nil, trust: trust, stoppedMatching: false)
            == .ask("Sweep flagged this. Putting it back lets it run again.", confirmed: false))
    }

    @Test("An unconfirmed record names both places and is passed as confirmed only after a yes")
    func unverified() {
        let program = entry("/x/program")
        let plist = entry("/x/agent.plist", linked: program.id)
        for trust in [[plist.id: QuarantineTrust.verified, program.id: .unverified], [:]] {
            let step = PutBackStep.decide(plist, partner: program, trust: trust, stoppedMatching: true)
            guard case .ask(let message, true) = step else { Issue.record("\(step)"); continue }
            #expect(message.contains("/x/agent.plist and /x/program"))
            #expect(message.contains("start automatically again"))
        }
    }

    @Test("A changed record, or a changed partner, can only go to a folder the user picks")
    func tampered() {
        let program = entry("/x/program")
        let plist = entry("/x/agent.plist", linked: program.id)
        let step = PutBackStep.decide(plist, partner: program,
                                      trust: [plist.id: .verified, program.id: .tampered], stoppedMatching: true)
        guard case .chooseFolder(let message) = step else { Issue.record("\(step)"); return }
        #expect(message.contains("changed outside Sweep") && !message.contains("/x/"))
    }
}
