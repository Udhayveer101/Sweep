import Testing
@testable import SweepCore

@Suite("Rule file approval, on screen")
struct RuleApprovalTests {
    private let file = RuleApproval.File(name: "mine", path: "/tmp/mine.yar", reason: "Not approved.")

    @Test("The question names the file")
    func question() {
        #expect(RuleApproval.question(for: file).contains("/tmp/mine.yar"))
    }

    @Test("A file leaves the list only when approved")
    func result() {
        #expect(RuleApproval.result(of: file, approved: true, waiting: [file]).waiting.isEmpty)
        let failed = RuleApproval.result(of: file, approved: false, waiting: [file])
        #expect(failed.waiting == [file])
        #expect(failed.note.hasPrefix("Could not approve"))
    }
}
