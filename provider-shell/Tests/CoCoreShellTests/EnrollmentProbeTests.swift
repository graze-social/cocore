import XCTest

@testable import CoCoreShell

/// Unit coverage for reading this Mac's enrollment safely.
///
/// Two things can go wrong when the app asks `profiles status` a question, and
/// both used to be invisible:
///
///   • the tool might not answer at all. Whoever is waiting must stop waiting,
///     and the child must not be left behind;
///   • "no answer" might be taken for "not enrolled". It isn't — and acting as
///     if it were is how an enrolled Mac ends up offered a second profile.
///
/// So a read has three outcomes (enrolled, not enrolled, unknown), an unknown
/// one changes nothing that was known before, and every run is bounded.
final class EnrollmentProbeTests: XCTestCase {
    // Placeholder hosts only: the app has no address built in.
    private let current = "mdm.example.test"
    private let former = "old-mdm.example.test"

    private func enrolledOutput(at host: String) -> String {
        "Enrolled via DEP: No\nMDM enrollment: Yes (User Approved)\nMDM server: https://\(host)/mdm\n"
    }

    private let notEnrolledOutput = "Enrolled via DEP: No\nMDM enrollment: No\n"

    // MARK: a finished run → a reading

    func testCleanRunIsAnAnswer() {
        XCTAssertEqual(
            EnrollmentProbe.reading(from: .exited(status: 0, output: enrolledOutput(at: current))),
            .known(EnrollmentStatus(enrolled: true, serverHost: current)))
        XCTAssertEqual(
            EnrollmentProbe.reading(from: .exited(status: 0, output: notEnrolledOutput)),
            .known(.notEnrolled))
    }

    func testTimedOutRunIsUnknown() {
        XCTAssertEqual(EnrollmentProbe.reading(from: .timedOut), .unknown)
    }

    func testRunThatCouldNotStartIsUnknown() {
        XCTAssertEqual(EnrollmentProbe.reading(from: .failedToStart), .unknown)
    }

    /// A failed run's output is not an answer, whatever it happens to say.
    func testFailedExitIsUnknownWhateverItPrinted() {
        XCTAssertEqual(
            EnrollmentProbe.reading(from: .exited(status: 1, output: notEnrolledOutput)), .unknown)
        XCTAssertEqual(
            EnrollmentProbe.reading(from: .exited(status: 1, output: enrolledOutput(at: current))),
            .unknown)
    }

    /// A clean exit that never mentions enrollment hasn't answered either.
    func testOutputWithoutTheEnrollmentLineIsUnknown() {
        XCTAssertEqual(EnrollmentProbe.reading(from: .exited(status: 0, output: "")), .unknown)
        XCTAssertEqual(
            EnrollmentProbe.reading(from: .exited(status: 0, output: "Enrolled via DEP: No\n")),
            .unknown)
    }

    /// The callers that predate the three-way answer still get a plain yes/no,
    /// and no answer still reads as "no" for them.
    func testTheYesNoQuestionReadsUnknownAsNo() {
        XCTAssertFalse(EnrollmentReading.unknown.saysEnrolled)
        XCTAssertFalse(EnrollmentReading.known(.notEnrolled).saysEnrolled)
        XCTAssertTrue(
            EnrollmentReading.known(EnrollmentStatus(enrolled: true, serverHost: current)).saysEnrolled)
    }

    // MARK: what is remembered

    func testUnknownKeepsTheLastKnownAnswer() {
        let enrolled = EnrollmentStatus(enrolled: true, serverHost: former)
        XCTAssertEqual(EnrollmentReading.unknown.remembered(after: enrolled), enrolled)
        XCTAssertEqual(EnrollmentReading.unknown.remembered(after: .notEnrolled), .notEnrolled)
    }

    func testUnknownBeforeAnyAnswerStaysUnknown() {
        XCTAssertNil(EnrollmentReading.unknown.remembered(after: nil))
    }

    func testAnAnswerReplacesWhatWasRemembered() {
        let enrolled = EnrollmentStatus(enrolled: true, serverHost: current)
        XCTAssertEqual(EnrollmentReading.known(enrolled).remembered(after: .notEnrolled), enrolled)
        XCTAssertEqual(EnrollmentReading.known(.notEnrolled).remembered(after: enrolled), .notEnrolled)
        XCTAssertEqual(EnrollmentReading.known(enrolled).remembered(after: nil), enrolled)
    }

    // MARK: the shared copy (AppState)

    /// A read that fails must not turn "enrolled at a former address" into
    /// "not enrolled": the prompt stays, and nothing offers to enroll.
    @MainActor
    func testFailedReadKeepsTheLastKnownEnrollment() {
        let state = AppState()
        state.managementPolicy = ManagementPolicy(host: current, formerHosts: [former])
        let enrolled = EnrollmentStatus(enrolled: true, serverHost: former)

        state.noteEnrollment(.known(enrolled))
        XCTAssertTrue(state.needsReenroll)
        XCTAssertFalse(state.enrollmentReadFailing)

        state.noteEnrollment(.unknown)
        XCTAssertEqual(state.enrollment, enrolled)
        XCTAssertTrue(state.needsReenroll)
        XCTAssertTrue(state.enrollmentReadFailing)
        XCTAssertFalse(state.knownNotEnrolled)

        // …and a later answer is taken as usual.
        state.noteEnrollment(.known(.notEnrolled))
        XCTAssertEqual(state.enrollment, .notEnrolled)
        XCTAssertFalse(state.needsReenroll)
        XCTAssertFalse(state.enrollmentReadFailing)
    }

    /// Before any answer, a failed read leaves the Mac "unknown" — which is
    /// never "not enrolled" and never a prompt.
    @MainActor
    func testFailedFirstReadIsUnknownNotNotEnrolled() {
        let state = AppState()
        state.managementPolicy = ManagementPolicy(host: current, formerHosts: [former])
        state.noteEnrollment(.unknown)
        XCTAssertNil(state.enrollment)
        XCTAssertFalse(state.knownNotEnrolled)
        XCTAssertFalse(state.needsReenroll)
    }

    /// "Not enrolled" only counts while it is fresh: if the next read fails,
    /// the remembered "not enrolled" is no longer grounds to offer enrolling.
    @MainActor
    func testKnownNotEnrolledNeedsAFreshAnswer() {
        let state = AppState()
        XCTAssertFalse(state.knownNotEnrolled, "nothing read yet")

        state.noteEnrollment(.known(.notEnrolled))
        XCTAssertTrue(state.knownNotEnrolled)

        state.noteEnrollment(.unknown)
        XCTAssertEqual(state.enrollment, .notEnrolled, "the last answer is still remembered")
        XCTAssertFalse(state.knownNotEnrolled, "but it is no longer fresh")

        state.noteEnrollment(.known(EnrollmentStatus(enrolled: true, serverHost: current)))
        XCTAssertFalse(state.knownNotEnrolled)
    }

    // MARK: the bounded run

    /// What "came back promptly" means below. Loose on purpose: these tests
    /// also run on shared CI machines, where starting a process can take a
    /// while. It only has to be well short of how long the run would last if
    /// it waited for the child (60 s) or for its own timer (30 s).
    private let promptly: TimeInterval = 15

    /// How long a child that is going to be cut off is given first. Long
    /// enough for a slow machine to start it and let it record its pid.
    private let cutOffAfter: TimeInterval = 3

    func testRunReturnsOutputAndStatus() {
        let started = Date()
        XCTAssertEqual(
            EnrollmentProbe.run("/bin/echo", ["hello"], timeout: 30),
            .exited(status: 0, output: "hello\n"))
        // A tool that answers at once is not made to wait out any timer.
        XCTAssertLessThan(Date().timeIntervalSince(started), promptly)
    }

    func testRunReportsAFailingExitAndCollectsStderr() {
        XCTAssertEqual(
            EnrollmentProbe.run("/bin/sh", ["-c", "echo oops >&2; exit 3"], timeout: 10),
            .exited(status: 3, output: "oops\n"))
    }

    func testRunThatCannotStartSaysSo() {
        XCTAssertEqual(
            EnrollmentProbe.run("/nonexistent/cocore-test-tool", [], timeout: 10), .failedToStart)
    }

    /// The reason this exists: a tool that hangs must cost its caller the
    /// timeout, once, and must not be left running.
    func testRunStopsWaitingAtTheDeadlineAndEndsTheChild() throws {
        let pidFile = try temporaryPidFile()
        let started = Date()
        let result = EnrollmentProbe.run(
            "/bin/sh", ["-c", "echo $$ > \"$0\"; exec sleep 60", pidFile.path],
            timeout: cutOffAfter)
        XCTAssertEqual(result, .timedOut)
        XCTAssertLessThan(Date().timeIntervalSince(started), promptly)
        try assertChildIsGone(pidFile)
        // …and the whole thing reads as "no answer".
        XCTAssertEqual(EnrollmentProbe.reading(from: result), .unknown)
    }

    /// A child that ignores the polite request is ended anyway.
    func testRunEndsAChildThatIgnoresTermination() throws {
        let pidFile = try temporaryPidFile()
        let started = Date()
        let result = EnrollmentProbe.run(
            "/bin/sh", ["-c", "trap '' TERM; echo $$ > \"$0\"; exec sleep 60", pidFile.path],
            timeout: cutOffAfter)
        XCTAssertEqual(result, .timedOut)
        XCTAssertLessThan(Date().timeIntervalSince(started), promptly)
        try assertChildIsGone(pidFile)
    }

    /// This runs every 30 seconds for as long as the app is open, so a run
    /// must give back everything it took: however it ends, no descriptor may
    /// stay open behind it.
    func testRunsLeaveNoDescriptorsOpen() {
        func openDescriptors() -> Int {
            (try? FileManager.default.contentsOfDirectory(atPath: "/dev/fd").count) ?? -1
        }
        // One of each first, so anything opened lazily is already counted.
        _ = EnrollmentProbe.run("/bin/echo", ["warm"], timeout: 10)
        usleep(200_000)
        let before = openDescriptors()
        for _ in 0..<40 {
            XCTAssertEqual(
                EnrollmentProbe.run("/bin/echo", ["hello"], timeout: 10),
                .exited(status: 0, output: "hello\n"))
        }
        for _ in 0..<5 {
            XCTAssertEqual(EnrollmentProbe.run("/bin/sleep", ["60"], timeout: 0.1), .timedOut)
            XCTAssertEqual(
                EnrollmentProbe.run("/nonexistent/cocore-test-tool", [], timeout: 10), .failedToStart)
        }
        // The read end is closed on the reader's own queue, just after a run
        // returns. Wait for the last few instead of guessing how long a busy
        // machine takes to get to them.
        var after = openDescriptors()
        let settleBy = Date().addingTimeInterval(5)
        while after > before + 5, Date() < settleBy {
            usleep(100_000)
            after = openDescriptors()
        }
        // 50 runs: a run that kept even one descriptor would show as 50 here.
        XCTAssertLessThanOrEqual(after, before + 5)
    }

    /// A child can exit while something it started still holds the pipe open.
    /// The run must not wait for that: it returns what the child wrote.
    func testRunDoesNotWaitForALingeringGrandchild() {
        let started = Date()
        let result = EnrollmentProbe.run(
            "/bin/sh", ["-c", "echo first; (sleep 30 &); exit 0"], timeout: 30)
        XCTAssertEqual(result, .exited(status: 0, output: "first\n"))
        // Well short of the 30 s the grandchild keeps the pipe open.
        XCTAssertLessThan(Date().timeIntervalSince(started), promptly)
    }

    // MARK: helpers

    private func temporaryPidFile() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("cocore-probe-test-\(UUID().uuidString).pid")
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    /// The child wrote its own pid before it started sleeping; once the run
    /// has returned, no process with that pid may be left.
    private func assertChildIsGone(_ pidFile: URL, file: StaticString = #filePath, line: UInt = #line) throws {
        let text = try String(contentsOf: pidFile, encoding: .utf8)
        let pid = try XCTUnwrap(
            pid_t(text.trimmingCharacters(in: .whitespacesAndNewlines)), file: file, line: line)
        // Signal 0 only asks "does this process exist?".
        var gone = false
        for _ in 0..<40 where !gone {
            gone = kill(pid, 0) == -1 && errno == ESRCH
            if !gone { usleep(50_000) }
        }
        XCTAssertTrue(gone, "child \(pid) is still running", file: file, line: line)
    }
}
