import XCTest

@testable import CoCoreShell

/// Unit coverage for "is this Mac enrolled at an address co/core no longer
/// uses?" — the pure pieces behind the Secure Mode re-enroll prompt.
///
/// A management profile keeps the address it was issued with; macOS won't
/// re-point it. So when the management address changes, an already-enrolled
/// Mac keeps reporting "enrolled" while its attestation can no longer renew.
/// The app compares the address in its own enrollment (`profiles status`)
/// with what the console's policy says and prompts the owner to enroll again.
///
/// The prompt asks the owner to REMOVE a management profile, so the cases
/// that must stay silent matter more than the one that speaks: a Mac enrolled
/// anywhere else (an employer's management, say) must never be told to remove
/// anything, and a console that says nothing must mean no prompt.
final class ManagementAddressTests: XCTestCase {
    // Placeholder hosts only: the app has no address built in.
    private let current = "mdm.example.test"
    private let former = "old-mdm.example.test"
    private let elsewhere = "mdm.employer.example"

    private func enrolledOutput(server: String) -> String {
        """
        Enrolled via DEP: No
        MDM enrollment: Yes (User Approved)
        MDM server: \(server)

        """
    }

    private let notEnrolledOutput = """
        Enrolled via DEP: No
        MDM enrollment: No

        """

    private func policy(host: String?, former: [String]) -> ManagementPolicy {
        ManagementPolicy(host: host, formerHosts: former)
    }

    private func enrolled(at host: String?) -> EnrollmentStatus {
        EnrollmentStatus(enrolled: true, serverHost: host)
    }

    // MARK: `MDM server:` parser

    func testParsesServerHostFromEnrolledOutput() {
        let status = EnrollmentProbe.parse(enrolledOutput(server: "https://\(current)/mdm"))
        XCTAssertEqual(status, EnrollmentStatus(enrolled: true, serverHost: current))
    }

    func testServerLineLabelIsCaseInsensitive() {
        XCTAssertEqual(EnrollmentProbe.parseServerHost("mdm SERVER: https://\(current)/mdm"), current)
        XCTAssertEqual(EnrollmentProbe.parseServerHost("  MDM Server:https://\(current)/mdm  "), current)
    }

    func testServerHostIsLowercasedAndStrippedToTheHost() {
        // Port, credentials, path, query and a trailing dot all go.
        XCTAssertEqual(
            EnrollmentProbe.parseServerHost("MDM server: https://user:pw@MDM.Example.TEST.:8443/mdm?x=1"),
            current)
    }

    func testServerHostToleratesCRLFAndTrailingText() {
        XCTAssertEqual(
            EnrollmentProbe.parseServerHost("MDM enrollment: Yes\r\nMDM server: https://\(current)/mdm\r\n"),
            current)
        XCTAssertEqual(
            EnrollmentProbe.parseServerHost("MDM server: https://\(current)/mdm (User Approved)"),
            current)
    }

    func testNoServerHostWhenNotEnrolledOrLineMissingOrEmpty() {
        XCTAssertEqual(EnrollmentProbe.parse(notEnrolledOutput), .notEnrolled)
        XCTAssertNil(EnrollmentProbe.parseServerHost("MDM enrollment: Yes (User Approved)"))
        XCTAssertNil(EnrollmentProbe.parseServerHost("MDM server:"))
        XCTAssertNil(EnrollmentProbe.parseServerHost("MDM server:    "))
        XCTAssertNil(EnrollmentProbe.parseServerHost(""))
    }

    /// The enrollment parse was moved into a pure function; pin that it still
    /// reads only the "MDM enrollment:" line (the "Enrolled via DEP: No" line
    /// every Mac prints must not count — ticket br_23e56917).
    func testEnrolledParseStillKeysOnTheEnrollmentLine() {
        XCTAssertTrue(EnrollmentProbe.parseEnrolled("MDM enrollment: Yes (User Approved)"))
        XCTAssertTrue(EnrollmentProbe.parseEnrolled("mdm ENROLLMENT: YES"))
        XCTAssertFalse(EnrollmentProbe.parseEnrolled(notEnrolledOutput))
        XCTAssertFalse(EnrollmentProbe.parseEnrolled("Enrolled via DEP: No"))
        XCTAssertFalse(EnrollmentProbe.parseEnrolled(""))
        // CRLF-ended lines still separate ("\r\n" is one Character in Swift).
        XCTAssertTrue(EnrollmentProbe.parseEnrolled("Enrolled via DEP: No\r\nMDM enrollment: Yes\r\n"))
    }

    // MARK: decision

    /// The one case that prompts.
    func testEnrolledAtFormerHostNeedsReenroll() {
        XCTAssertTrue(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: former), policy: policy(host: current, former: [former])))
    }

    func testEnrolledAtCurrentHostDoesNot() {
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: current), policy: policy(host: current, former: [former])))
    }

    /// The safety case: someone else's management is never ours to remove.
    func testEnrolledElsewhereIsNeverPrompted() {
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: elsewhere), policy: policy(host: current, former: [former])))
        // …even when the console lists no former hosts at all.
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: elsewhere), policy: policy(host: current, former: [])))
    }

    func testNotEnrolledDoesNot() {
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: .notEnrolled, policy: policy(host: current, former: [former])))
        // "Not enrolled" wins even if a stale server line were somehow present.
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: EnrollmentStatus(enrolled: false, serverHost: former),
                policy: policy(host: current, former: [former])))
    }

    func testNotProbedYetDoesNot() {
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: nil, policy: policy(host: current, former: [former])))
    }

    /// A missing field means we don't know — and not knowing means no prompt.
    func testMissingFieldsNeverPrompt() {
        // Console predates the fields entirely.
        XCTAssertFalse(
            ManagementAddress.needsReenroll(enrollment: enrolled(at: former), policy: .unknown))
        // Former hosts listed, but the current host is missing or blank.
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: former), policy: policy(host: nil, former: [former])))
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: former), policy: policy(host: "", former: [former])))
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: former), policy: policy(host: "   ", former: [former])))
        // Current host known, but no former hosts listed.
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: former), policy: policy(host: current, former: [])))
        // Enrolled, but the Mac's own server line couldn't be read.
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: nil), policy: policy(host: current, former: [former])))
    }

    /// If the current host is (mis)listed as former too, the address in use
    /// still wins: nobody is asked to leave the server they should be on.
    func testCurrentHostListedAsFormerDoesNotPrompt() {
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: current),
                policy: policy(host: current, former: [current, former])))
    }

    func testHostComparisonIgnoresCaseAndURLDecoration() {
        XCTAssertTrue(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: "OLD-MDM.example.test"),
                policy: policy(host: "https://MDM.example.test/mdm", former: ["https://Old-MDM.Example.Test:443/mdm"])))
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: "MDM.EXAMPLE.TEST"),
                policy: policy(host: current, former: [former])))
    }

    /// A former host must match exactly — not as a suffix or a prefix.
    func testFormerHostMatchIsExact() {
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: "not-\(former)"), policy: policy(host: current, former: [former])))
        XCTAssertFalse(
            ManagementAddress.needsReenroll(
                enrollment: enrolled(at: "\(former).evil.example"),
                policy: policy(host: current, former: [former])))
    }

    /// End to end over the two pure halves: real-shaped `profiles` output in,
    /// decision out.
    func testParsedOutputFeedsTheDecision() {
        let p = policy(host: current, former: [former])
        func decide(_ output: String) -> Bool {
            ManagementAddress.needsReenroll(enrollment: EnrollmentProbe.parse(output), policy: p)
        }
        XCTAssertTrue(decide(enrolledOutput(server: "https://\(former)/mdm")))
        XCTAssertFalse(decide(enrolledOutput(server: "https://\(current)/mdm")))
        XCTAssertFalse(decide(enrolledOutput(server: "https://\(elsewhere)/mdm")))
        XCTAssertFalse(decide(notEnrolledOutput))
    }

    // MARK: not going round in circles

    /// The ordinary case: walk the owner through removing the old profile.
    func testReenrollAdviceIsNormallyToRemoveTheOldProfile() {
        XCTAssertEqual(
            ManagementAddress.reenrollAdvice(
                justEnrolledHere: false, alreadyFailedUnder: nil,
                policy: policy(host: current, former: [former])),
            .removeOldProfile)
    }

    /// Just enrolled and STILL at a former address: another removal would end
    /// the same way, so stop rather than send the owner round again.
    func testReenrollAdviceStopsRightAfterEnrollingHere() {
        XCTAssertEqual(
            ManagementAddress.reenrollAdvice(
                justEnrolledHere: true, alreadyFailedUnder: nil,
                policy: policy(host: current, former: [former])),
            .stop)
    }

    /// Having failed that way once, keep stopping for as long as the policy
    /// says what it said then — reopening the wizard must not restart the loop.
    func testReenrollAdviceKeepsStoppingWhileThePolicyIsUnchanged() {
        let p = policy(host: current, former: [former])
        XCTAssertEqual(
            ManagementAddress.reenrollAdvice(justEnrolledHere: false, alreadyFailedUnder: p, policy: p),
            .stop)
    }

    /// Once the policy changes, the earlier failure says nothing about the new
    /// facts, so the owner can be walked through it again.
    func testReenrollAdviceAllowsAnotherTryOnceThePolicyChanges() {
        XCTAssertEqual(
            ManagementAddress.reenrollAdvice(
                justEnrolledHere: false,
                alreadyFailedUnder: policy(host: current, former: [former]),
                policy: policy(host: "mdm-2.example.test", former: [former, current])),
            .removeOldProfile)
    }

    // MARK: how it surfaces (AppState)

    /// AppState with the two inputs set. Every case below resolves from cached
    /// state alone, before `secureModePhase` reaches a live `profiles` probe.
    @MainActor
    private func appState(
        attested: Bool, desired: Bool, enrolledAt host: String?, policy: ManagementPolicy
    ) -> AppState {
        let state = AppState()
        state.trustLevel = attested ? .hardwareAttested : .selfAttested
        state.secureModeDesired = desired
        state.enrollment = host.map { EnrollmentStatus(enrolled: true, serverHost: $0) }
        state.managementPolicy = policy
        return state
    }

    /// Still attested: say so, but flag it — the attestation can't renew.
    @MainActor
    func testAttestedAtFormerHostSurfacesAsNeedsReenroll() {
        let state = appState(
            attested: true, desired: true, enrolledAt: former,
            policy: policy(host: current, former: [former]))
        XCTAssertEqual(state.secureModePhase, .needsReenroll(attested: true))
        XCTAssertTrue(state.secureModeNeedsReenroll)
    }

    /// Already lapsed, owner still wants Secure Mode: this replaces the old
    /// "re-attesting in the background…" claim, which could never come true.
    @MainActor
    func testLapsedAtFormerHostSurfacesAsNeedsReenroll() {
        let state = appState(
            attested: false, desired: true, enrolledAt: former,
            policy: policy(host: current, former: [former]))
        XCTAssertEqual(state.secureModePhase, .needsReenroll(attested: false))
        XCTAssertTrue(state.secureModeNeedsReenroll)
    }

    /// Secure Mode off by the owner's choice: stays "Off" (a note, no alert).
    @MainActor
    func testOffAtFormerHostStaysOffWithoutAnAlert() {
        let state = appState(
            attested: false, desired: false, enrolledAt: former,
            policy: policy(host: current, former: [former]))
        XCTAssertEqual(state.secureModePhase, .off)
        XCTAssertTrue(state.needsReenroll)
        XCTAssertFalse(state.secureModeNeedsReenroll)
    }

    /// Everything that must leave an attested Mac simply "On".
    @MainActor
    func testAttestedElsewhereOrCurrentOrUnknownStaysOn() {
        let known = policy(host: current, former: [former])
        for (host, p) in [(current, known), (elsewhere, known), (former, ManagementPolicy.unknown)] {
            let state = appState(attested: true, desired: true, enrolledAt: host, policy: p)
            XCTAssertEqual(state.secureModePhase, .on, "enrolled at \(host)")
            XCTAssertFalse(state.secureModeNeedsReenroll, "enrolled at \(host)")
        }
        // Not probed yet (launch): nothing is claimed.
        let unprobed = appState(attested: true, desired: true, enrolledAt: nil, policy: known)
        XCTAssertEqual(unprobed.secureModePhase, .on)
    }

    // MARK: policy decoding

    private func decode(_ json: String) -> ManagementPolicy {
        ManagementPolicy.decode(fromPolicy: Data(json.utf8))
    }

    /// An older console sends no mdm* fields: that must decode, to "unknown".
    func testPolicyWithoutTheFieldsDecodesToUnknown() {
        XCTAssertEqual(
            decode(#"{"latest":"v1.2.3","minSupported":"0.0.0","notice":null}"#), .unknown)
    }

    func testPolicyWithTheFieldsDecodes() {
        XCTAssertEqual(
            decode(
                #"{"latest":"v1.2.3","minSupported":"0.0.0","notice":null,"mdmHost":"MDM.example.test","mdmFormerHosts":["old-mdm.example.test",""]}"#
            ),
            ManagementPolicy(host: current, formerHosts: [former]))
    }

    func testPolicyWithNullHostOrMalformedFieldsIsHarmless() {
        XCTAssertEqual(
            decode(#"{"latest":"","minSupported":"0.0.0","mdmHost":null,"mdmFormerHosts":[]}"#),
            .unknown)
        // Only one of the two present.
        XCTAssertEqual(
            decode(#"{"mdmFormerHosts":["old-mdm.example.test"]}"#),
            ManagementPolicy(host: nil, formerHosts: [former]))
        // Wrong types, or not JSON at all → unknown, never a throw.
        XCTAssertEqual(decode(#"{"mdmHost":7,"mdmFormerHosts":"old-mdm.example.test"}"#), .unknown)
        XCTAssertEqual(decode("not json"), .unknown)
    }
}
