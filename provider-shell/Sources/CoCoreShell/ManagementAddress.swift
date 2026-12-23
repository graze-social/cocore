// ManagementAddress: notice when this Mac is enrolled in co/core's device
// management at an address co/core no longer uses.
//
// A management profile carries the address it was issued with, and macOS does
// not let that address be changed once the profile is installed. So if the
// management address changes, a Mac that enrolled earlier keeps talking to the
// previous one: it still reports "enrolled", but its hardware attestation can
// no longer be renewed, and Secure Mode quietly falls back to self-attested
// when the current attestation expires. The only fix is the owner's: remove
// the profile in System Settings and enroll again. The app cannot do that for
// them, so its job is to say so, clearly, and point at the right pane.
//
// Everything here is a pure function of two inputs, so it is easy to test:
//   • what this Mac reports (`EnrollmentStatus`, from `profiles status`), and
//   • what the console's /agent/policy says (`ManagementPolicy`).
// No address is built into the app.

import AppKit
import Foundation

/// What the console's `/agent/policy` says about co/core's device management.
struct ManagementPolicy: Equatable {
    /// Host of the address new enrollments are issued with today. Nil when the
    /// console doesn't say (an older console, or device management not set up).
    var host: String?
    /// Hosts that address used before. Empty when the console lists none.
    var formerHosts: [String]

    /// Nothing known — which always means "nothing to do".
    static let unknown = ManagementPolicy(host: nil, formerHosts: [])

    /// Only the two fields this type needs. Both optional, so a policy from a
    /// console that predates them decodes to `.unknown`.
    private struct Wire: Decodable {
        let mdmHost: String?
        let mdmFormerHosts: [String]?
    }

    /// Read the device-management fields out of a `/agent/policy` body. Decoded
    /// apart from the update policy on purpose: whatever shape these fields
    /// arrive in, they can never get in the way of an update check.
    static func decode(fromPolicy data: Data) -> ManagementPolicy {
        guard let wire = try? JSONDecoder().decode(Wire.self, from: data) else { return .unknown }
        return ManagementPolicy(
            host: ManagementAddress.host(of: wire.mdmHost),
            formerHosts: (wire.mdmFormerHosts ?? []).compactMap { ManagementAddress.host(of: $0) })
    }
}

enum ManagementAddress {
    /// The bare lower-case host of `raw`, which may be a full URL or just a
    /// host. Nil when there's nothing usable.
    static func host(of raw: String?) -> String? {
        // First token only: tolerate anything a tool prints after the address.
        guard
            let token = raw?.split(whereSeparator: { $0 == " " || $0 == "\t" || $0.isNewline }).first
        else { return nil }
        let value = token.lowercased()
        guard let parsed = URLComponents(string: value.contains("://") ? value : "https://\(value)")?.host
        else { return nil }
        let host = parsed.hasSuffix(".") ? String(parsed.dropLast()) : parsed
        return host.isEmpty ? nil : host
    }

    /// True only when this Mac is enrolled AND the address in its enrollment
    /// is one co/core used before AND co/core's current address is known and
    /// different.
    ///
    /// Every other case is false, deliberately:
    ///   • not enrolled → nothing to remove;
    ///   • enrolled at the current address → all good;
    ///   • enrolled anywhere else (an employer's or school's management, say)
    ///     → not ours, and we must never suggest removing it;
    ///   • the console didn't send one of the fields → we don't know, so we
    ///     don't prompt.
    static func needsReenroll(enrollment: EnrollmentStatus?, policy: ManagementPolicy) -> Bool {
        guard let enrollment, enrollment.enrolled,
            let enrolledAt = host(of: enrollment.serverHost),
            let current = host(of: policy.host),
            enrolledAt != current
        else { return false }
        return policy.formerHosts.contains { host(of: $0) == enrolledAt }
    }

    /// What to do with a Mac that reads as needing re-enrollment.
    enum ReenrollAdvice: Equatable {
        /// Walk the owner through removing the old profile, then enroll.
        case removeOldProfile
        /// Don't ask for another removal — it wouldn't help. Say so and stop.
        case stop
    }

    /// Guard against going round in circles. Removing the old profile and
    /// enrolling again only helps if the new enrollment lands at the current
    /// address. If we have just enrolled this Mac and it STILL reads as being
    /// at a former address, another round would end the same way; and it will
    /// keep ending that way for as long as the policy says what it said then.
    static func reenrollAdvice(
        justEnrolledHere: Bool, alreadyFailedUnder: ManagementPolicy?, policy: ManagementPolicy
    ) -> ReenrollAdvice {
        if justEnrolledHere { return .stop }
        if let failed = alreadyFailedUnder, failed == policy { return .stop }
        return .removeOldProfile
    }

    /// Open System Settings at the pane that lists installed profiles. The app
    /// can only open it — removing a profile is the owner's click.
    static func openDeviceManagement() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preferences.configurationprofiles") {
            NSWorkspace.shared.open(url)
        }
    }

    /// Where to click once that pane is open. One wording, used everywhere.
    static let removalSteps =
        "System Settings ▸ General ▸ Device Management ▸ select the co/core profile ▸ remove (−). "
        + "macOS may ask for your password."
}
