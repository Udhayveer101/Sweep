import Darwin
import Foundation
import Testing
@testable import SweepCore

/// A lock left behind makes recovery report nothing to recover.
@Suite("Cleanup journal lock")
struct CleanupJournalLockTests {

    @Test("A second reference to the file does not keep the lock once the writer is gone")
    func releasedDespiteCopy() throws {
        let f = Fixture()
        var writer = f.journal.writer()
        // What a child process holds between being spawned and starting its own program.
        let copy = dup(try #require(writer?.descriptor))
        defer { close(copy) }
        writer = nil
        #expect(f.journal.exclusive() != nil)
    }

    @Test("A program Sweep starts is not handed the journal")
    func notInherited() throws {
        let f = Fixture()
        let writer = try #require(f.journal.writer())
        #expect(fcntl(writer.descriptor, F_GETFD) & FD_CLOEXEC != 0)
    }
}
