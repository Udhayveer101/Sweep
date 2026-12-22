import Foundation
import Testing
@testable import SweepCore

@Suite("Trust controls")
struct TrustControlsTests {
    let item = TrustRule(name: "Tool", path: "/tmp/tool", teamID: "TEAM1", signingID: "com.example.tool")
    let exact = TrustRule(name: "Tool", path: "/tmp/tool", digest: "abc")
    let developer = TrustRule(name: "Tool", teamID: "TEAM1", signingID: "com.example.tool")

    @Test("No rule is used while the settings await confirmation")
    func activeRules() {
        #expect(TrustControls.active([item], needsReview: true).isEmpty)
        #expect(TrustControls.active([item], needsReview: false) == [item])
        #expect(TrustControls.active(nil, needsReview: false).isEmpty)
    }

    @Test("The same rule is kept once")
    func adding() {
        let again = TrustRule(name: "Other name", path: "/tmp/tool", teamID: "TEAM1", signingID: "com.example.tool")
        #expect(TrustControls.adding(again, to: [item]) == [item])
        #expect(TrustControls.adding(developer, to: [item]) == [item, developer])
        #expect(TrustControls.adding(item, to: nil) == [item])
    }

    @Test("Only a threat's row offers trust")
    func rows() {
        #expect(TrustControls.offers(for: finding(.suspicious), needsReview: false))
        #expect(!TrustControls.offers(for: finding(.unknown), needsReview: false))
        #expect(!TrustControls.offers(for: finding(.suspicious), needsReview: true))
    }

    @Test("Each question says what the rule covers and no more")
    func questions() {
        let signed = TrustControls.question(for: item).message
        #expect(signed.contains("newer versions included"))
        let unsigned = TrustControls.question(for: exact).message
        #expect(unsigned.contains("If it changes, it is listed again."))
        let anywhere = TrustControls.question(for: developer).message
        #expect(anywhere.contains("wherever it is"))
        #expect(anywhere.contains("does not cover their other programs"))
        for message in [signed, unsigned, anywhere] {
            #expect(message.contains("still reported"))
            #expect(message.contains("Nothing on this Mac changes"))
        }
    }

    @Test("The list in Settings tells an item from a developer")
    func scopes() {
        #expect(TrustControls.scope(of: exact) == "/tmp/tool")
        #expect(TrustControls.scope(of: developer) == "Developer team TEAM1, anywhere on this Mac")
    }

    private func finding(_ threat: ThreatClass) -> Finding {
        Finding(path: "/tmp/tool", displayName: "Tool", bytes: 1, threat: threat, confidence: .low, signals: [])
    }
}
