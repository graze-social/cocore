// SecureModeWizard: a guided (but MANUAL) flow that walks the owner through
// hardware-attesting this Mac as a co/core provider via an MDM enrollment +
// step-ca attestation chain. macOS will NOT let the app install the profile
// or Touch-ID on the user's behalf — so every step the app can only OPEN the
// right pane, narrate what to click, and POLL for the result, then advance.
//
// Driven by an explicit `Step` state machine so each phase is self-contained
// and skippable: Secure Mode is best-effort hardening, never a gate. Network
// calls are wrapped so a failure shows a friendly error + a Skip, never a
// crash.

import AppKit
import SwiftUI

/// Counts how many times the wizard window has been shown. The window (and
/// the view's step state) is reused across opens, so the view watches this to
/// re-decide where it should start each time, rather than trusting whatever
/// step an earlier visit left behind.
@MainActor
final class WizardPresentation: ObservableObject {
    @Published var shows = 0
}

@MainActor
final class SecureModeWizardController {
    private var window: NSWindow?
    private let state: AppState
    private let updater: Updater
    private let onReauth: () -> Void
    private let presentation = WizardPresentation()

    init(
        state: AppState,
        updater: Updater,
        onReauth: @escaping () -> Void
    ) {
        self.state = state
        self.updater = updater
        self.onReauth = onReauth
    }

    func show() {
        if window == nil {
            let view = SecureModeWizardView(
                state: state,
                updater: updater,
                presentation: presentation,
                close: { [weak self] in self?.window?.close() },
                onReauth: { [weak self] in
                    self?.window?.close()
                    self?.onReauth()
                }
            )
            let w = NSWindow(contentViewController: NSHostingController(rootView: view))
            w.title = "co/core — Secure Mode"
            w.styleMask = [.titled, .closable]
            w.isReleasedWhenClosed = false
            w.center()
            window = w
        }
        if let w = window { WindowActivation.present(w) }
        presentation.shows += 1
    }
}

// MARK: - hardware identity probe

/// This Mac's hardware serial + UDID (provisioning UDID), needed to request
/// an MDM enrollment profile. Both are read via the standard macOS tools.
enum HardwareID {
    /// `IOPlatformSerialNumber` from the IO registry. Empty on failure.
    static func serial() -> String {
        // Prefer ioreg (stable across macOS versions); fall back to
        // system_profiler. Both are read-only probes.
        if let s = ioregValue("IOPlatformSerialNumber"), !s.isEmpty { return s }
        let (status, out) = run("/usr/sbin/system_profiler", ["SPHardwareDataType"])
        guard status == 0 else { return "" }
        for line in out.split(separator: "\n") where line.contains("Serial Number") {
            if let v = line.split(separator: ":").last {
                return v.trimmingCharacters(in: .whitespaces)
            }
        }
        return ""
    }

    /// `IOPlatformUUID` (the provisioning UDID). Empty on failure.
    static func udid() -> String {
        ioregValue("IOPlatformUUID") ?? ""
    }

    /// Pull a single quoted value for `key` out of `ioreg -rd1 -c
    /// IOPlatformExpertDevice` (lines look like `"key" = "value"`).
    private static func ioregValue(_ key: String) -> String? {
        let (status, out) = run("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"])
        guard status == 0 else { return nil }
        for line in out.split(separator: "\n") where line.contains("\"\(key)\"") {
            // `    "IOPlatformSerialNumber" = "XXXX"`
            let parts = line.components(separatedBy: "=")
            guard parts.count >= 2 else { continue }
            let raw = parts[1].trimmingCharacters(in: .whitespaces)
            return raw.trimmingCharacters(in: CharacterSet(charactersIn: "\""))
        }
        return nil
    }

    private static func run(_ tool: String, _ args: [String]) -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = Pipe()
        do {
            try p.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            return (p.terminationStatus, String(data: data, encoding: .utf8) ?? "")
        } catch {
            return (-1, "")
        }
    }
}

// MARK: - enrollment detection

/// What `profiles status -type enrollment` says about this Mac.
struct EnrollmentStatus: Equatable {
    /// The "MDM enrollment:" line says yes.
    var enrolled: Bool
    /// Lower-case host of the "MDM server:" line — the address this Mac's
    /// management profile was issued with. Nil when the line is absent (not
    /// enrolled) or doesn't parse.
    var serverHost: String?

    static let notEnrolled = EnrollmentStatus(enrolled: false, serverHost: nil)
}

/// One attempt to read this Mac's enrollment. Three outcomes, not two: the
/// command can also fail to answer, and "no answer" must never be mistaken
/// for "not enrolled" — that mistake is how an enrolled Mac gets offered a
/// second enrollment profile.
enum EnrollmentReading: Equatable {
    /// `profiles status` ran and said whether this Mac is enrolled.
    case known(EnrollmentStatus)
    /// It could not be started, exited with an error, did not answer in time,
    /// or printed nothing we recognise. Says NOTHING about enrollment.
    case unknown

    /// The answer, when there is one.
    var status: EnrollmentStatus? {
        if case .known(let status) = self { return status }
        return nil
    }

    /// The old yes/no question, for the callers that have always asked it that
    /// way: no answer reads as "no", exactly as a failed run always did.
    var saysEnrolled: Bool {
        status?.enrolled ?? false
    }

    /// What to remember after this reading, given what was remembered before:
    /// a reading with no answer leaves the last known answer in place.
    func remembered(after last: EnrollmentStatus?) -> EnrollmentStatus? {
        status ?? last
    }
}

/// How one bounded run of a command-line tool ended.
enum CommandResult: Equatable {
    case exited(status: Int32, output: String)
    /// It could not be started at all.
    case failedToStart
    /// It was still running at the deadline, and was terminated.
    case timedOut
}

/// Reads MDM enrollment state via `profiles status -type enrollment`. The
/// app can only detect; the user must Allow + Touch-ID the install.
enum EnrollmentProbe {
    /// How long one `profiles status` may take. It normally answers in well
    /// under a second; past this we stop waiting, end the child, and report
    /// "no answer" rather than hold up whoever asked.
    static let timeout: TimeInterval = 5

    /// True once this Mac reports an enrolled (MDM) configuration. We match
    /// the strings `profiles status` prints when an enrollment is present.
    /// A run with no answer reads as false here, as it always has; callers
    /// that must tell "not enrolled" from "couldn't tell" use `read()`.
    static func isEnrolled() -> Bool {
        read().saysEnrolled
    }

    /// One bounded run of `profiles status`, read for both facts: whether this
    /// Mac is enrolled, and at which address.
    static func read() -> EnrollmentReading {
        reading(from: run("/usr/bin/profiles", ["status", "-type", "enrollment"], timeout: timeout))
    }

    /// What a finished run tells us (no I/O, so it's testable). Only a clean
    /// exit whose output carries the "MDM enrollment:" line is an answer.
    static func reading(from result: CommandResult) -> EnrollmentReading {
        guard case .exited(let status, let output) = result, status == 0,
            parseEnrolledLine(output) != nil
        else { return .unknown }
        return .known(parse(output))
    }

    /// Pure parse of the command's output (no I/O, so it's testable).
    static func parse(_ output: String) -> EnrollmentStatus {
        EnrollmentStatus(enrolled: parseEnrolled(output), serverHost: parseServerHost(output))
    }

    static func parseEnrolled(_ output: String) -> Bool {
        parseEnrolledLine(output) ?? false
    }

    /// What the "MDM enrollment:" line says, or nil when there is no such
    /// line (so the output isn't an answer at all).
    static func parseEnrolledLine(_ output: String) -> Bool? {
        // Parse the "MDM enrollment:" line specifically (case-insensitive).
        // The previous looser fallback (`contains("enrolled") && !contains("not
        // enrolled")`) matched the "Enrolled via DEP: No" line that `profiles
        // status` prints on EVERY Mac — so this probe returned true even on
        // never-enrolled machines, and the Secure Mode UI told those users
        // "Re-attesting in the background…" instead of "Finish enrollment"
        // (ticket br_23e56917). Must stay in agreement with the agent's check
        // (provider/src/mda_loader.rs `mdm_enrolled`), which drives the actual
        // attestation flow.
        // Split on any newline: Swift reads "\r\n" as ONE character, so
        // splitting on "\n" alone would never separate CRLF-ended lines.
        for line in output.lowercased().split(whereSeparator: \.isNewline) {
            let l = line.trimmingCharacters(in: .whitespaces)
            if l.hasPrefix("mdm enrollment:") {
                return l.contains("yes")
            }
        }
        return nil
    }

    /// Host of the "MDM server:" line, e.g. `MDM server: https://<host>/mdm`.
    /// Case-insensitive like the enrollment line above, for the same reason:
    /// the phrasing has shifted across macOS releases.
    static func parseServerHost(_ output: String) -> String? {
        let prefix = "mdm server:"
        for line in output.lowercased().split(whereSeparator: \.isNewline) {
            let l = line.trimmingCharacters(in: .whitespaces)
            if l.hasPrefix(prefix) {
                return ManagementAddress.host(of: String(l.dropFirst(prefix.count)))
            }
        }
        return nil
    }

    /// Run `tool` and wait at most `timeout` seconds for it. Nothing here can
    /// wait forever: the output is collected as it arrives rather than by a
    /// read that blocks until the child exits, and a child still running at
    /// the deadline is ended (politely, then firmly) and reported as
    /// `.timedOut`. So a tool that hangs costs its caller `timeout` seconds
    /// once — never a stuck thread, an open descriptor or a child left behind
    /// per call.
    static func run(_ tool: String, _ args: [String], timeout: TimeInterval) -> CommandResult {
        // Our own pipe, so each end has exactly one owner to close it: the
        // write end here, once the child has its copy; the read end in the
        // read source's cancel handler, which runs once, after any read.
        var ends: [Int32] = [-1, -1]
        guard pipe(&ends) == 0 else { return .failedToStart }
        let readEnd = ends[0]
        // Keep both ends out of any OTHER process this app starts meanwhile
        // (the child still gets its copy as stdout/stderr): a stray holder of
        // the write end would hide end-of-output.
        _ = fcntl(readEnd, F_SETFD, FD_CLOEXEC)
        _ = fcntl(ends[1], F_SETFD, FD_CLOEXEC)
        let writeEnd = FileHandle(fileDescriptor: ends[1], closeOnDealloc: true)

        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = args
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = writeEnd
        p.standardError = writeEnd

        let exited = DispatchSemaphore(value: 0)
        p.terminationHandler = { _ in exited.signal() }

        let output = OutputCollector()
        // The caller is blocked on this (sometimes the main thread), so the
        // reader must not be starved by background work: not a utility queue.
        let source = DispatchSource.makeReadSource(
            fileDescriptor: readEnd, queue: DispatchQueue.global(qos: .userInitiated))
        source.setEventHandler { [weak source] in
            var buffer = [UInt8](repeating: 0, count: 16 * 1024)
            // (`Darwin.read`: plain `read` would mean this type's own `read()`.)
            let count = Darwin.read(readEnd, &buffer, buffer.count)
            if count > 0 {
                output.append(Data(buffer[0..<count]))
            } else if count == 0 || (errno != EINTR && errno != EAGAIN) {
                // End of output (every writer has closed its end), or the
                // read failed for good. Either way there is no more to come.
                source?.cancel()
            }
        }
        source.setCancelHandler {
            close(readEnd)
            output.finish()
        }
        source.resume()

        do {
            try p.run()
        } catch {
            try? writeEnd.close()
            source.cancel()
            return .failedToStart
        }
        // The child has its own copy of the write end now. Ours must go, or
        // the read side would never see the end of the output.
        try? writeEnd.close()

        if exited.wait(timeout: .now() + timeout) == .timedOut {
            p.terminate()
            if exited.wait(timeout: .now() + 1) == .timedOut, p.isRunning {
                // It ignored the polite request.
                kill(p.processIdentifier, SIGKILL)
                _ = exited.wait(timeout: .now() + 1)
            }
            source.cancel()
            return .timedOut
        }

        // It has exited, so its output is complete; give the reader a moment
        // to reach the end of it (bounded, like everything else here), then
        // let go of the pipe whether or not it got there.
        output.waitUntilFinished(timeout: 2)
        source.cancel()
        return .exited(status: p.terminationStatus, output: output.text)
    }

    /// Gathers a child's output from the read source's queue and hands it to
    /// the thread that is waiting for the run.
    private final class OutputCollector: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()
        private var finished = false
        private let done = DispatchSemaphore(value: 0)

        func append(_ chunk: Data) {
            lock.lock()
            data.append(chunk)
            lock.unlock()
        }

        func finish() {
            lock.lock()
            let first = !finished
            finished = true
            lock.unlock()
            if first { done.signal() }
        }

        func waitUntilFinished(timeout: TimeInterval) {
            _ = done.wait(timeout: .now() + timeout)
        }

        var text: String {
            lock.lock()
            defer { lock.unlock() }
            return String(data: data, encoding: .utf8) ?? ""
        }
    }
}

// MARK: - attestation failure diagnostic

/// A structured, copy-pasteable diagnostic for a stalled/failed attesting
/// step. Built only from signals we actually observed — the device's
/// enrollment state, the `push-attestation` response, and the last
/// `attestation-chain` poll — so a failure carries WHY, not just "not ready".
///
/// We `NSLog` `report` (so it lands in the log file: greppable, and feedable
/// to a model verbatim) and show `userMessage` inline so the owner can paste
/// it back to us. Pure value type, no I/O, so the classification is easy to
/// reason about (and test) in isolation.
struct AttestationDiagnostic {
    var serial: String
    var enrolled: Bool
    var elapsedSeconds: Int
    var polls: Int
    /// `request-attestation` (option-B) response: status (queued|
    /// queued-no-push|error), whether it was a stub (no real NanoMDM call),
    /// and any server-side detail.
    var requestStatus: String?
    var requestStubbed: Bool?
    var requestDetail: String?
    /// Last `attestation-chain` poll: store status (pending|error|captured),
    /// any detail, and the last non-200 HTTP code seen (nil when every GET was
    /// a clean 200 that simply carried no chain yet).
    var chainStatus: String?
    var chainDetail: String?
    var chainHTTP: Int?

    /// Stable, greppable code for the classified failure. Ordered most- to
    /// least-specific so the first matching cause wins.
    var code: String {
        if !enrolled { return "secure-mode/not-enrolled" }
        // The coordinator reports `pending` when NanoMDM has no enrollment row
        // for this device yet (its check-in hasn't landed) — a benign race right
        // after profile install, NOT a queue failure. Classify it ahead of
        // `push-failed` so it never surfaces as a red error.
        if requestStatus == "pending" { return "secure-mode/awaiting-mdm-checkin" }
        if requestStatus == "error" { return "secure-mode/push-failed" }
        if chainStatus == "error" || chainHTTP != nil { return "secure-mode/chain-store-error" }
        return "secure-mode/chain-not-captured"
    }

    /// Plain-language cause, safe to show the owner.
    var summary: String {
        switch code {
        case "secure-mode/not-enrolled":
            return "This Mac doesn't report MDM enrollment, so it can't be asked "
                + "to hardware-attest. Re-run the enroll step and Allow + Touch ID "
                + "the management profile."
        case "secure-mode/awaiting-mdm-checkin":
            return "This Mac is enrolled, but co/core's device-management server hasn't "
                + "registered its check-in yet, so the attestation can't be requested just "
                + "this moment. This clears on its own within a few minutes — Secure Mode "
                + "turns on automatically once it does, no action needed."
        case "secure-mode/push-failed":
            return "The coordinator couldn't queue the attestation request "
                + "(\(requestDetail ?? "no detail"))."
        case "secure-mode/chain-store-error":
            let detail = chainDetail ?? (chainHTTP.map { "HTTP \($0)" } ?? "unknown")
            return "The attestation-chain store returned an error (\(detail))."
        default:
            return "No hardware attestation landed within \(elapsedSeconds)s. "
                + "Hardware attestation runs in the background and is rate-limited "
                + "by Apple, so it can take a while — this Mac may still attest "
                + "later without any action from you."
        }
    }

    /// Internal next-step for whoever debugs this next (logged, not a user nag).
    var operatorNextStep: String {
        switch code {
        case "secure-mode/not-enrolled":
            return "agent: mdm_enrolled() is false; confirm `profiles status -type enrollment`."
        case "secure-mode/awaiting-mdm-checkin":
            return "NanoMDM has no enrollment row for this UDID yet (enqueue FK violation on "
                + "enrollment_queue). The device reports enrolled locally but its "
                + "Authenticate/TokenUpdate check-in hasn't landed; the agent's background "
                + "option-B flow re-requests until it does. Confirm the device reaches the "
                + "MDM ServerURL so its check-in registers."
        case "secure-mode/push-failed":
            return "check NanoMDM /v1/enqueue + /v1/push and that the device's UDID is a valid NanoMDM target."
        case "secure-mode/chain-store-error":
            return "check the console chain store + the step-ca / NanoMDM attestation webhook ingest."
        default:
            return "the option-B attestation request is in (MDM DeviceInformation "
                + "bound to the signing key); capture is async and Apple-rate-limits it "
                + "(~1/device/7d), so it commonly won't land inside the wizard's window. "
                + "The agent's background flow also re-requests/picks it up. Check the "
                + "agent log for \"MDA auto:\" lines (request/bind), and with "
                + "COCORE_MDM_WEBHOOK_DEBUG set GET attestation-chain?serial="
                + "zzwebhookdebuglast to see whether NanoMDM is posting results."
        }
    }

    /// The full key=value block we log + surface. One place to read every
    /// signal that fed the classification.
    var report: String {
        let stub = requestStubbed.map { $0 ? "true" : "false" } ?? "—"
        // nil chainHTTP means either a clean 200 last poll OR no poll ever ran
        // (request-failed path) — distinguish them via polls so the log never
        // shows a fabricated "200" for a leg that never executed.
        let http = chainHTTP.map { "\($0)" } ?? (polls == 0 ? "n/a" : "200")
        // `chain-not-captured` is the benign "requested, still landing" outcome
        // shown on the positive pending screen — say "pending" there, not
        // "failed", so the copyable detail doesn't read as an error. Genuine
        // faults keep the "failed" header.
        let verb =
            (code == "secure-mode/chain-not-captured" || code == "secure-mode/awaiting-mdm-checkin")
            ? "pending" : "failed"
        return [
            "co/core Secure Mode attestation \(verb) [\(code)]",
            "serial=\(serial) enrolled=\(enrolled) elapsed=\(elapsedSeconds)s polls=\(polls)",
            "request-attestation: status=\(requestStatus ?? "—") stubbed=\(stub) detail=\(requestDetail ?? "—")",
            "chain-store: status=\(chainStatus ?? "—") http=\(http) detail=\(chainDetail ?? "—")",
            "cause: \(summary)",
            "next: \(operatorNextStep)",
        ].joined(separator: "\n")
    }

    /// What the wizard shows inline: the plain cause, the Retry/Skip nudge,
    /// then the full report so the owner can copy it straight to us.
    var userMessage: String {
        summary + "\n\nClick Retry, or Skip this step and revisit Secure Mode "
            + "later. If you report this, copy the detail below:\n\n" + report
    }
}

// MARK: - wizard view

struct SecureModeWizardView: View {
    @ObservedObject var state: AppState
    @ObservedObject var updater: Updater
    @ObservedObject var presentation: WizardPresentation
    let close: () -> Void
    /// Route to the sign-in flow. Used when the agent's publish session is
    /// dead — attesting is pointless until it's restored.
    let onReauth: () -> Void

    /// The wizard's explicit state machine. Every step is reachable, and
    /// every step is skippable (→ Secure Mode stays best-effort).
    /// `pending` is a terminal-but-positive state: the attestation has been
    /// requested but capture is async + Apple-rate-limited, so we present
    /// "requested, will land in the background" rather than a red failure. It
    /// lives AFTER `done` so the linear `skipStep` sequence (intro→…→done) is
    /// unchanged — `pending` is only reached by an explicit `advance(to:)`.
    /// `removeProfile` is the same kind of off-sequence step: this Mac is
    /// enrolled at an address co/core no longer uses, so the old profile has to
    /// come off before it can enroll again. Reached only by an explicit
    /// `advance(to:)`, and left for `enroll` once the profile is gone.
    /// `reenrollStuck` is where that road ends if it doesn't work: this wizard
    /// enrolled the Mac and the new enrollment is STILL at a former address.
    /// Asking for another removal would only go round again, so we say so and
    /// stop.
    enum Step: Int {
        case intro, updating, enroll, attesting, done, pending, removeProfile, reenrollStuck
    }

    @State private var step: Step = .intro
    /// The last presentation (`WizardPresentation.shows`) this view has routed
    /// for, so each time the window is shown is routed exactly once however
    /// the two signals for it (appear, counter) happen to be ordered.
    @State private var routedForShow = 0
    /// The policy in force when this wizard last enrolled this Mac and the
    /// fresh enrollment still read as being at a former address. While the
    /// policy says the same thing, removing and enrolling again would repeat
    /// that, so the wizard won't ask for it (see `handleNeedsReenroll`).
    @State private var reenrollFailedUnder: ManagementPolicy?
    /// A friendly, non-fatal error from the current step's network call, if
    /// any. Shown inline with a Retry + Skip; never blocks the wizard.
    @State private var stepError: String?
    /// True while the current step's async work (a poll / a fetch) is live.
    @State private var working = false
    /// A short progress/status line under the current step.
    @State private var progress: String?

    // Enrollment artifacts carried between steps.
    @State private var enrollmentId: String?
    @State private var serial: String = HardwareID.serial()
    @State private var udid: String = HardwareID.udid()

    /// Active poll task, cancelled when the user skips/closes a step.
    @State private var pollTask: Task<Void, Never>?

    /// Diagnostic signals captured during the attesting step, so a stall
    /// surfaces WHY (see `AttestationDiagnostic`) instead of just "not ready".
    @State private var requestStatus: String?
    @State private var requestStubbed: Bool?
    @State private var requestDetail: String?
    @State private var chainStatus: String?
    @State private var chainDetail: String?
    @State private var chainHTTP: Int?
    @State private var pollAttempts = 0
    /// The copy-pasteable diagnostic report shown (collapsed) on the `pending`
    /// step, so the benign "still attesting" state still carries the full
    /// signal an operator can paste back without it reading as a failure.
    @State private var pendingDetail: String?

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    content
                    if let stepError {
                        Text(stepError)
                            .font(.callout).foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let progress {
                        HStack(spacing: 8) {
                            if working { ProgressView().controlSize(.small) }
                            Text(progress).font(.callout).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .padding(24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            footer
        }
        .frame(width: 540, height: 600)
        .brandStyled()
        // The window (and this view's state) is reused, so route on every
        // open. Two signals can announce the same open — the view appearing,
        // and the controller's counter — in either order; `routeIfNewlyShown`
        // acts on the first and ignores the second, so `profiles` runs once.
        .onAppear { routeIfNewlyShown(presentation.shows) }
        // The value is passed in: @Published fires before the property is set.
        .onReceive(presentation.$shows) { shows in routeIfNewlyShown(shows) }
        .onDisappear { pollTask?.cancel() }
    }

    private func routeIfNewlyShown(_ shows: Int) {
        guard shows > routedForShow else { return }
        routedForShow = shows
        routeOnPresent()
    }

    /// Decide where the wizard should start, each time its window is shown.
    private func routeOnPresent() {
        guard let enrollment = probeEnrollment().status else {
            // No answer. Move the owner nowhere on that: whatever is on screen
            // stays, and if that is "remove the old profile", keep watching.
            NSLog("cocore: Secure Mode wizard opened but this Mac's enrollment couldn't be read — leaving the current step")
            if step == .removeProfile { watchForProfileRemoval() }
            return
        }
        if needsReenroll(enrollment) {
            // Whatever step an earlier visit left on screen (even "done"), the
            // honest place to be is "remove the old profile first". Restarting
            // is harmless: it just restarts the poll for the profile's removal.
            NSLog("cocore: Secure Mode wizard opened on a Mac enrolled at a former management address — remove-first")
            handleNeedsReenroll()
            return
        }
        if step == .removeProfile {
            // The old profile went away while the window was closed.
            continueAfterProfileRemoved(enrollment)
            return
        }
        if step == .reenrollStuck {
            // No longer enrolled at a former address, so that message is out
            // of date. Start from the top (and take the fast path if it fits).
            advance(to: .intro)
        } else if !enrollment.enrolled, [.attesting, .done, .pending].contains(step) {
            // A step left over from an earlier visit that only makes sense on
            // an enrolled Mac, and this one no longer is (the profile has been
            // removed since). Start over rather than strand the owner on a
            // stale "attesting" or "done" with no way to enroll.
            NSLog("cocore: Secure Mode wizard reopened on a Mac that is no longer enrolled — starting over")
            advance(to: .intro)
            return
        }
        fastPathIfAlreadyEnrolled(enrollment)
    }

    /// Read this Mac's enrollment right now — the wizard acts on the live
    /// answer, not the cached one — and keep the shared copy in step so the
    /// Status pane and menu agree with what the wizard just saw. A read with
    /// no answer comes back as `.unknown` and leaves the shared copy alone.
    private func probeEnrollment() -> EnrollmentReading {
        let reading = EnrollmentProbe.read()
        state.noteEnrollment(reading)
        return reading
    }

    /// The same read, off the main thread, for the wizard's polls.
    private func probeEnrollmentInBackground() async -> EnrollmentReading {
        let reading = await Task.detached { EnrollmentProbe.read() }.value
        if !Task.isCancelled { state.noteEnrollment(reading) }
        return reading
    }

    /// The owner has committed to Secure Mode: record the durable intent so
    /// the app keeps surfacing it until it's actually done.
    private func recordSecureModeIntent() {
        MenuBarController.setSecureModeDesired(true)
        state.secureModeDesired = true
    }

    /// Enrolled, but at an address co/core no longer uses (never true for a
    /// Mac enrolled anywhere else, or when the console hasn't said).
    private func needsReenroll(_ enrollment: EnrollmentStatus) -> Bool {
        ManagementAddress.needsReenroll(enrollment: enrollment, policy: state.managementPolicy)
    }

    /// When the wizard opens on a Mac that's ALREADY MDM-enrolled (the owner
    /// re-running Secure Mode), jump past intro/update/enroll straight to
    /// re-attesting — never re-issue an enrollment profile. This is the primary
    /// guard against re-adding a pending enrollment; `startEnrollStep` is the
    /// backstop if the user navigates there another way.
    private func fastPathIfAlreadyEnrolled(_ enrollment: EnrollmentStatus) {
        guard step == .intro, enrollment.enrolled else { return }
        // Already hardware-attested (the advisor's VERIFIED standing, not a local
        // guess) → this Mac genuinely is in Secure Mode; show the real success
        // screen instead of re-running attestation and re-deriving a positive
        // state. Without this gate, an enrolled-but-not-yet-attested Mac would
        // fast-path straight into a success-looking screen on every reopen.
        if state.trustLevel == .hardwareAttested {
            NSLog("cocore: Secure Mode wizard opened on an attested Mac — already on")
            advance(to: .done)
            return
        }
        NSLog("cocore: Secure Mode wizard opened on an already-enrolled Mac — re-attesting only")
        MenuBarController.setSecureModeDesired(true)
        state.secureModeDesired = true
        advance(to: .attesting)
        startAttestingStep()
    }

    // MARK: header / footer

    private var header: some View {
        HStack(spacing: 14) {
            Image(systemName: "lock.shield")
                .font(.system(size: 34))
                .foregroundStyle(Brand.mark)
            VStack(alignment: .leading, spacing: 3) {
                Text("Secure Mode")
                    .font(.largeTitle).bold()
                    .foregroundStyle(Brand.accentText)
                Text("Hardware-attest this Mac so requesters can verify it.")
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(24)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Brand.surface)
    }

    /// Terminal states show a single "Done" and drop the "Skip"/"Not now"
    /// affordances. `pending` is terminal so the wizard isn't a stuck step, but
    /// it is NOT a success: it states plainly that Secure Mode isn't active yet
    /// and offers "Check again now". Only `.done` means actually attested.
    /// `reenrollStuck` is terminal too: there is nothing further to do here.
    private var isTerminal: Bool { step == .done || step == .pending || step == .reenrollStuck }

    private var footer: some View {
        HStack(spacing: 12) {
            // Skip is available on the in-progress steps — Secure Mode is
            // best-effort.
            // …except "remove the old profile": there is nothing to skip to —
            // every later step needs it gone. "Not now" is the way out.
            if !isTerminal, step != .removeProfile {
                Button("Skip this step") { skipStep() }
                    .buttonStyle(.link)
            }
            Spacer()
            if isTerminal {
                Button("Done") { close() }
                    .keyboardShortcut(.defaultAction)
            } else {
                Button("Not now") { close() }
            }
        }
        .padding(20)
    }

    // MARK: per-step content

    @ViewBuilder private var content: some View {
        switch step {
        case .intro: introStep
        case .updating: updatingStep
        case .enroll: enrollStep
        case .attesting: attestingStep
        case .done: doneStep
        case .pending: pendingStep
        case .removeProfile: removeProfileStep
        case .reenrollStuck: reenrollStuckStep
        }
    }

    private var introStep: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Let's harden your agent")
                .font(.title2).bold().foregroundStyle(Brand.accentText)
            Text(
                "We're hardening your co/core agent so requesters can verify your Mac in "
                    + "hardware. We'll ask for a couple of small permissions — all the profile "
                    + "can do is install configuration profiles."
            )
            .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                Button("Continue") { advance(to: .updating); startUpdatingStep() }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                Button("Not now") { close() }
            }
        }
    }

    private var updatingStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Make sure you're on the latest secure build")
                .font(.title3).bold().foregroundStyle(Brand.accentText)
            Text(
                "Secure Mode needs the latest co/core build. We'll check for an update and "
                    + "install it if there's a newer one; otherwise we move on."
            )
            .fixedSize(horizontal: false, vertical: true)
            switch updater.status {
            case .available(let v), .required(let v):
                Text("Update \(v) available — installing…").font(.callout).foregroundStyle(.secondary)
            case .updating(let v):
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Updating to \(v)…").font(.callout).foregroundStyle(.secondary)
                }
            case .failed(let m):
                Text(m).font(.callout).foregroundStyle(.red).lineLimit(3)
            case .upToDate:
                Label("You're on the latest build.", systemImage: "checkmark.seal")
                    .foregroundStyle(Brand.success)
            }
            Button("Continue") { advance(to: .enroll) }
                .buttonStyle(.borderedProminent).controlSize(.large)
        }
    }

    private var enrollStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Install the management profile")
                .font(.title3).bold().foregroundStyle(Brand.accentText)
            Text(
                "We'll hand macOS a configuration profile, then open System Settings ▸ "
                    + "Device Management. There you must click Allow and confirm with Touch ID — "
                    + "macOS won't let us do that for you. The profile only installs "
                    + "configuration profiles; it can't read your data."
            )
            .fixedSize(horizontal: false, vertical: true)
            if serial.isEmpty || udid.isEmpty {
                Text("Couldn't read this Mac's serial/UDID — you can still continue, but enrollment may not complete.")
                    .font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 10) {
                Button("Fetch & open the profile") { startEnrollStep() }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                    .disabled(working)
                Button("Open System Settings again") { openDeviceManagement() }
            }
            if working {
                Text("Waiting for you to Allow + Touch ID the profile…")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    private var attestingStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Attesting your hardware")
                .font(.title3).bold().foregroundStyle(Brand.accentText)
            if state.needsReauth {
                // Attesting writes a provider record. If the agent's publish
                // session is dead, that write 401s and the attestation never
                // lands — the silent dead-end this guard exists to prevent. So
                // we refuse to attest and route to sign-in first.
                Label(
                    "Your co/core session expired, so this Mac can't publish its attestation "
                        + "yet. Sign in again, then come back to Secure Mode.",
                    systemImage: "exclamationmark.triangle.fill"
                )
                .foregroundStyle(.orange)
                .fixedSize(horizontal: false, vertical: true)
                Button("Sign in again") { onReauth() }
                    .buttonStyle(.borderedProminent).controlSize(.large)
            } else {
                Text(
                    "Your Mac is enrolled. We're now asking it to attest its hardware identity and "
                        + "building the attestation chain. This can take a moment."
                )
                .fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 10) {
                    Button("Attest now") { startAttestingStep() }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                        .disabled(working)
                    Button("Retry") { startAttestingStep() }
                        .disabled(working)
                }
            }
        }
    }

    private var doneStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("🎉 This Mac is now a hardware-attested co/core provider.")
                .font(.title2).bold().foregroundStyle(Brand.accentText)
                .fixedSize(horizontal: false, vertical: true)
            Text("Requesters can now check your Mac's attestation before sending it work. Attestation is experimental — a best-effort signal, not a guarantee.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// Terminal-but-positive: the attestation has been requested (option-B) but
    /// the Apple hardware attestation lands asynchronously and is rate-limited,
    /// so we DON'T present the timeout as a failure. The owner can close the
    /// window; the agent's background flow finishes the bind and Secure Mode
    /// lights up on its own.
    private var pendingStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Honest, NOT a success screen: the attestation has only been
            // REQUESTED. A checkmark / accent title here reads as "Secure Mode
            // enabled!" when it isn't yet — so use a neutral pending treatment
            // and state plainly that it's not active.
            Label("Attestation pending", systemImage: "clock")
                .font(.title2).bold().foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Text("Secure Mode is not active yet.")
                .font(.headline).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(
                "We've asked this Mac to hardware-attest its identity, bound to your "
                    + "agent's signing key. Apple runs this in the background and rate-limits "
                    + "it, so the attestation can take a while to land — sometimes hours. It "
                    + "turns on automatically once the attestation is captured; you can close "
                    + "this window and the agent keeps trying."
            )
            .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                Button("Check again now") { advance(to: .attesting); startAttestingStep() }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                    .disabled(working)
            }
            if let detail = pendingDetail {
                DisclosureGroup("Technical detail") {
                    Text(detail)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    /// Shown instead of enrolling/attesting when this Mac is enrolled at an
    /// address co/core no longer uses. macOS won't let the app remove or
    /// re-point a management profile, so all we can do is explain, open the
    /// right pane, and watch for the profile to go — then carry on to enroll.
    private var removeProfileStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Remove the old management profile")
                .font(.title3).bold().foregroundStyle(Brand.accentText)
            Text(
                "co/core's device-management address has changed, and this Mac is still "
                    + "enrolled at the old one. macOS doesn't let an installed profile be pointed "
                    + "somewhere new, so the old profile has to come off before this Mac can "
                    + "enroll again."
            )
            .fixedSize(horizontal: false, vertical: true)
            Text(
                state.trustLevel == .hardwareAttested
                    ? "Until then, this Mac's current attestation keeps working but can't be "
                        + "renewed, so Secure Mode would turn off when it expires."
                    : "Until then, this Mac can't be hardware-attested."
            )
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 6) {
                Text("1. Click “Open Device Management”.")
                Text(
                    "2. Select the co/core profile (“co/core Secure Mode Enrollment”) and remove "
                        + "it — the − button, or Remove. macOS may ask for your password."
                )
                Text("3. Come back here. We'll notice it's gone and take you on to enrolling again.")
            }
            .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 10) {
                Button("Open Device Management") {
                    // This is the owner going ahead with re-enrolling — the
                    // moment to record the intent, as "Fetch & open the
                    // profile" does on the enroll step. Merely being shown
                    // this step records nothing, so "Not now" leaves no trace.
                    recordSecureModeIntent()
                    ManagementAddress.openDeviceManagement()
                }
                .buttonStyle(.borderedProminent).controlSize(.large)
                Button("Check again") { recheckProfileRemoved() }
            }
            Text("Remove only the co/core profile. Leave any other profiles on this Mac as they are.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// Shown when this wizard enrolled the Mac and the new enrollment is still
    /// at an address co/core no longer uses. Plain words and a stop: sending
    /// the owner back to "remove the old profile" would just go round again.
    private var reenrollStuckStep: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Re-enrolling didn't take", systemImage: "exclamationmark.triangle")
                .font(.title3).bold().foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
            Text(
                "This Mac was just enrolled, but the new management profile still points at "
                    + "an address co/core no longer uses. Removing it and enrolling again would "
                    + "give the same result right now, so we've stopped here."
            )
            .fixedSize(horizontal: false, vertical: true)
            Text(
                "Nothing else on your Mac has changed, and there's nothing more for you to do "
                    + "in this window. Please try again later. If it keeps happening, tell us "
                    + "with “Send bug report…” so we can look into it."
            )
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: step transitions

    private func advance(to next: Step) {
        pollTask?.cancel()
        working = false
        stepError = nil
        progress = nil
        step = next
    }

    /// Skip the current step → move to the next, staying best-effort.
    private func skipStep() {
        // Only the linear intro→…→done run is skippable; the off-sequence steps
        // (`pending`, `removeProfile`) have no "next".
        guard step.rawValue < Step.done.rawValue else { return }
        let next = Step(rawValue: step.rawValue + 1) ?? .done
        advance(to: next)
        if next == .updating { startUpdatingStep() }
    }

    // MARK: step 2 — updating

    private func startUpdatingStep() {
        Task {
            await updater.check(autoApplyRequired: false)
            // If an update is available, apply it (the app relaunches, so the
            // wizard won't proceed here on a real update). If up to date, the
            // step view shows the green check and the user clicks Continue.
            if case .available = updater.status { await updater.apply() }
        }
    }

    // MARK: step 3 — enroll

    private func startEnrollStep() {
        stepError = nil
        // The owner has committed to Secure Mode — record the durable intent
        // now so a restart, a lapsed attestation, or a transient failure keeps
        // re-driving it instead of silently dropping back to self-attested.
        MenuBarController.setSecureModeDesired(true)
        state.secureModeDesired = true
        // Already enrolled (re-running the wizard on a Mac that's been secured
        // before): do NOT fetch a fresh enrollment profile — that mints a brand
        // -new pending enrollment macOS prompts to install AGAIN, which is the
        // "keeps re-adding the pending enrollment" bug. Skip straight to
        // (re)attesting against the existing enrollment.
        //
        // One exception: enrolled at an address co/core no longer uses. That
        // enrollment can't attest any more, and macOS won't install a second
        // management profile over it — so the old one has to be removed first.
        guard let enrollment = probeEnrollment().status else {
            // No answer, so we can't rule out an existing enrollment — and
            // minting a profile over one is exactly the bug above. Nothing is
            // lost by waiting: without a working `profiles status` neither
            // this wizard nor the agent could see the new enrollment anyway.
            NSLog("cocore: Secure Mode wizard — couldn't read this Mac's enrollment; not fetching a profile")
            working = false
            progress = nil
            stepError =
                "We couldn't check whether this Mac is already enrolled, so we haven't fetched a "
                + "profile. Please try again in a moment."
            return
        }
        if needsReenroll(enrollment) {
            NSLog("cocore: Secure Mode wizard — enrolled at a former management address; old profile must be removed before re-enrolling")
            handleNeedsReenroll()
            return
        }
        if enrollment.enrolled {
            NSLog("cocore: Secure Mode wizard — already MDM-enrolled, skipping re-enrollment")
            working = false
            progress = nil
            advance(to: .attesting)
            startAttestingStep()
            return
        }
        working = true
        progress = "Requesting your enrollment profile…"
        Task {
            do {
                let (mobileconfig, enrollId) = try await fetchEnrollProfile()
                enrollmentId = enrollId
                // Write the .mobileconfig to a temp file and open it.
                let tmp = FileManager.default.temporaryDirectory
                    .appendingPathComponent("cocore-enroll-\(UUID().uuidString).mobileconfig")
                try mobileconfig.write(to: tmp)
                NSWorkspace.shared.open(tmp)
                openDeviceManagement()
                progress = "Click Allow in Device Management, then confirm with Touch ID. We'll detect it automatically."
                pollForEnrollment()
            } catch {
                working = false
                stepError = friendly(error, "We couldn't fetch your enrollment profile.")
            }
        }
    }

    /// The paired service's base URL + bearer key. Every /api/agent/* call —
    /// including the MDM coordinator endpoints — must target the service that
    /// paired us (`session.apiBase`) and carry our key, or it 401s. Using the
    /// baked console URL or omitting the header is the classic failure mode;
    /// see AppState.refreshStatus / AgentSupervisor for the same posture.
    private func agentAuth() throws -> (base: String, apiKey: String) {
        guard let s = state.session, let key = s.apiKey, let base = s.apiBase else {
            throw WizardError.notPaired
        }
        return (base, key)
    }

    /// POST {apiBase}/api/agent/mdm/enroll-profile {serial,udid} → returns the
    /// .mobileconfig bytes + an enrollmentId.
    private func fetchEnrollProfile() async throws -> (Data, String?) {
        let (base, apiKey) = try agentAuth()
        guard let url = URL(string: "\(base)/api/agent/mdm/enroll-profile") else {
            throw WizardError.badURL
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
        req.timeoutInterval = 20
        let body = ["serial": serial, "udid": udid]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
            throw WizardError.http((resp as? HTTPURLResponse)?.statusCode ?? 0)
        }
        // The endpoint may return the raw .mobileconfig, or a JSON envelope
        // { profile: <base64>, enrollmentId }. Handle both.
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let enrollId = obj["enrollmentId"] as? String
            if let b64 = obj["profile"] as? String, let decoded = Data(base64Encoded: b64) {
                return (decoded, enrollId)
            }
            // JSON but no profile field — treat the whole body as the config.
            return (data, enrollId)
        }
        return (data, nil)
    }

    /// Poll `profiles status -type enrollment` until enrolled (or timeout).
    private func pollForEnrollment() {
        pollTask?.cancel()
        pollTask = Task {
            let deadline = Date().addingTimeInterval(300) // 5 min
            while !Task.isCancelled, Date() < deadline {
                let reading = await probeEnrollmentInBackground()
                if Task.isCancelled { return }
                if reading.status?.enrolled == true {
                    working = false
                    progress = nil
                    advance(to: .attesting)
                    // This wizard just enrolled the Mac: if the new enrollment
                    // still reads as being at a former address, say so and
                    // stop instead of asking for another removal.
                    startAttestingStep(justEnrolledHere: true)
                    return
                }
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
            if !Task.isCancelled {
                working = false
                stepError =
                    "We didn't detect the enrollment. Click \"Open System Settings again\", "
                    + "Allow the profile + Touch ID, or Skip this step."
            }
        }
    }

    // MARK: off-sequence — remove the old profile, then enroll again

    /// This Mac reads as enrolled at a former address. Normally that means
    /// "remove the old profile, then enroll again" — unless enrolling here has
    /// already been shown not to fix it, in which case say so and stop.
    ///
    /// Showing the remove step records NO Secure Mode intent: an owner who
    /// only opens the wizard and clicks "Not now" must be left as they were.
    /// The intent is recorded when they go ahead ("Open Device Management"
    /// here, "Fetch & open the profile" on the enroll step).
    private func handleNeedsReenroll(justEnrolledHere: Bool = false) {
        let advice = ManagementAddress.reenrollAdvice(
            justEnrolledHere: justEnrolledHere,
            alreadyFailedUnder: reenrollFailedUnder,
            policy: state.managementPolicy)
        switch advice {
        case .stop:
            if justEnrolledHere {
                reenrollFailedUnder = state.managementPolicy
                // Both hosts are co/core's own here by definition, so they're
                // safe to name.
                NSLog(
                    "cocore: Secure Mode wizard — just enrolled, but the new enrollment is still at a former management address (%@; current is %@) — stopping rather than asking for another removal",
                    state.enrollment?.serverHost ?? "?", state.managementPolicy.host ?? "?")
            }
            advance(to: .reenrollStuck)
        case .removeOldProfile:
            advance(to: .removeProfile)
            watchForProfileRemoval()
        }
    }

    /// Start (or restart) watching for the old profile to go.
    private func watchForProfileRemoval() {
        working = true
        progress = "Waiting for the old profile to be removed…"
        pollForProfileRemoval()
    }

    /// "Check again": look right now; if it's still there, keep watching.
    private func recheckProfileRemoved() {
        guard let enrollment = probeEnrollment().status else {
            // No answer is not "it's gone": keep watching and say why nothing
            // moved.
            watchForProfileRemoval()
            progress = "We couldn't check just now. Still watching for the old profile to be removed…"
            return
        }
        if needsReenroll(enrollment) {
            watchForProfileRemoval()
        } else {
            continueAfterProfileRemoved(enrollment)
        }
    }

    /// Poll `profiles status` until this Mac is no longer enrolled at a former
    /// address. Bounded, so a wizard left open doesn't probe forever; "Check
    /// again" restarts it.
    private func pollForProfileRemoval() {
        pollTask?.cancel()
        pollTask = Task {
            let deadline = Date().addingTimeInterval(600)  // 10 min
            while !Task.isCancelled, Date() < deadline {
                let reading = await probeEnrollmentInBackground()
                if Task.isCancelled { return }
                // Only a real answer can say the profile is gone. A read with
                // no answer says nothing, so keep watching.
                if let enrollment = reading.status, !needsReenroll(enrollment) {
                    continueAfterProfileRemoved(enrollment)
                    return
                }
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
            if !Task.isCancelled {
                working = false
                progress =
                    "The old profile is still installed. Click “Check again” once you've removed it."
            }
        }
    }

    /// The Mac is no longer enrolled at a former address. Normally that means
    /// the profile is gone, so hand over to the ordinary enroll step (the owner
    /// clicks "Fetch & open the profile" as on a first run). If it reads as
    /// enrolled at an address that's fine, there's nothing to install — attest.
    private func continueAfterProfileRemoved(_ enrollment: EnrollmentStatus) {
        NSLog(
            "cocore: Secure Mode wizard — no longer enrolled at a former management address (enrolled=%@)",
            enrollment.enrolled ? "yes" : "no")
        if enrollment.enrolled {
            advance(to: .attesting)
            startAttestingStep()
        } else {
            advance(to: .enroll)
            progress = "The old profile is gone. Now install the new one."
        }
    }

    // MARK: step 4 — attesting

    /// `justEnrolledHere` is true only for the call that follows this wizard
    /// seeing the profile it fetched get installed.
    private func startAttestingStep(justEnrolledHere: Bool = false) {
        // A Mac enrolled at an address co/core no longer uses can't attest:
        // the request would be queued for a Mac that never checks in there, and
        // we'd report "pending" indefinitely. Whichever way the owner got here
        // (fast path, Skip, "Check again now"), send them to remove the old
        // profile instead — except straight after enrolling here, where that
        // would only go round again (see `handleNeedsReenroll`). A read with
        // no answer changes nothing: attesting goes ahead as it always did.
        if let enrollment = probeEnrollment().status, needsReenroll(enrollment) {
            handleNeedsReenroll(justEnrolledHere: justEnrolledHere)
            return
        }
        stepError = nil
        resetAttestDiagnostics()
        working = true
        progress = "Requesting a hardware attestation…"
        Task {
            // Confirm the agent can actually publish before we attest — a fresh
            // status probe sets state.needsReauth. Attesting with a dead session
            // produces a chain the agent can never publish (the silent dead-end).
            await state.refreshStatus()
            if state.needsReauth {
                working = false
                progress = nil
                return  // attestingStep now renders the "Sign in again" panel
            }
            let requestStart = Date()
            do {
                try await requestAttestation()
                // The coordinator can report `pending` — this Mac isn't on file with
                // the device-management server yet (enrolled locally, but its MDM
                // check-in, which registers it, hasn't landed). The attestation can't
                // be queued until then, so polling for a chain this session is doomed:
                // present the benign "pending" state now and let the agent's background
                // flow finish the bind once the check-in registers.
                if requestStatus == "pending" {
                    working = false
                    let diag = AttestationDiagnostic(
                        serial: serial,
                        enrolled: EnrollmentProbe.isEnrolled(),
                        elapsedSeconds: Int(Date().timeIntervalSince(requestStart)),
                        polls: 0,
                        requestStatus: requestStatus,
                        requestStubbed: requestStubbed,
                        requestDetail: requestDetail,
                        chainStatus: nil,
                        chainDetail: nil,
                        chainHTTP: nil
                    )
                    NSLog("cocore: %@", diag.report)
                    MenuBarController.setSecureModeDesired(true)
                    state.secureModeDesired = true
                    pendingDetail = diag.report
                    advance(to: .pending)
                    return
                }
                progress = "Building the attestation chain…"
                pollForAttestationChain()
            } catch {
                working = false
                // The request leg failing is the same silent-failure pattern we
                // fix for the poll leg — classify + log it instead of dropping
                // to a bare string. The request definitively failed (it threw),
                // so force the error status UNCONDITIONALLY: recordRequestResponse
                // may have already captured a non-"error" body status, and a plain
                // `?? "error"` would leave that stale value and misclassify the
                // failure onto a chain code. Keep the server's message as the
                // detail when it gave one, else the thrown error's text.
                requestStatus = "error"
                requestDetail = requestDetail ?? error.localizedDescription
                let diag = AttestationDiagnostic(
                    serial: serial,
                    enrolled: EnrollmentProbe.isEnrolled(),
                    elapsedSeconds: Int(Date().timeIntervalSince(requestStart)),
                    polls: 0,
                    requestStatus: requestStatus,
                    requestStubbed: requestStubbed,
                    requestDetail: requestDetail,
                    chainStatus: nil,
                    chainDetail: nil,
                    chainHTTP: nil
                )
                NSLog("cocore: %@", diag.report)
                stepError = diag.userMessage
            }
        }
    }

    /// POST {apiBase}/api/agent/mdm/request-attestation {serial,udid,publicKey}.
    ///
    /// This is the call that ACTUALLY drives hardware attestation (option-B): the
    /// coordinator sends this Mac an MDM `DeviceInformation` attestation bound to
    /// the agent's signing key (`DeviceAttestationNonce = sha256(publicKey)`), so
    /// the captured chain earns `hardware-attested`. The old wizard only hit
    /// `push-attestation`, which is a no-op stub for the bundled-ACME backend —
    /// it polled a store nothing was filling, so first runs always timed out.
    ///
    /// Best-effort on inputs: if we can't read this Mac's UDID or the agent's
    /// signing key we DON'T fail — we skip the explicit request (the agent's own
    /// background option-B flow still drives it) and fall through to polling for
    /// an already-captured chain. Throws only on a definitive server error
    /// (non-200), which the caller classifies as `secure-mode/push-failed`.
    private func requestAttestation() async throws {
        // The agent's receipt-signing pubkey (base64 raw 64-byte P-256) — read
        // off the main thread since it shells out to the bundled CLI.
        let publicKey = await Task.detached { AgentSupervisor.agentPubkey() }.value
        guard !udid.isEmpty, let publicKey else {
            requestStatus = nil
            requestStubbed = nil
            requestDetail =
                "couldn't read this Mac's UDID or the agent signing key; relying on "
                + "the agent's background attestation"
            NSLog(
                "cocore: Secure Mode — skipping explicit request-attestation (udidEmpty=%@ pubkey=%@); polling for an existing chain",
                udid.isEmpty ? "true" : "false",
                publicKey == nil ? "nil" : "ok"
            )
            return
        }
        let (base, apiKey) = try agentAuth()
        guard let url = URL(string: "\(base)/api/agent/mdm/request-attestation") else {
            throw WizardError.badURL
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
        req.timeoutInterval = 20
        let body: [String: String] = ["serial": serial, "udid": udid, "publicKey": publicKey]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, resp) = try await URLSession.shared.data(for: req)
        recordRequestResponse(data)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
            throw WizardError.http((resp as? HTTPURLResponse)?.statusCode ?? 0)
        }
    }

    /// Reset the captured diagnostic signals at the start of an attest run so a
    /// Retry never reports stale state from a previous attempt.
    private func resetAttestDiagnostics() {
        requestStatus = nil
        requestStubbed = nil
        requestDetail = nil
        chainStatus = nil
        chainDetail = nil
        chainHTTP = nil
        pollAttempts = 0
        pendingDetail = nil
    }

    /// Capture the `request-attestation` response signals (status/stubbed/detail)
    /// for the diagnostic. Best-effort: a non-JSON body just leaves the fields
    /// nil.
    private func recordRequestResponse(_ data: Data) {
        guard
            let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { return }
        requestStatus = obj["status"] as? String
        requestStubbed = obj["stubbed"] as? Bool
        requestDetail = obj["detail"] as? String
    }

    /// Poll GET {apiBase}/api/agent/mdm/attestation-chain?serial=... until a
    /// chain returns (or timeout).
    private func pollForAttestationChain() {
        pollTask?.cancel()
        pollTask = Task {
            let deadline = Date().addingTimeInterval(180)
            guard
                let auth = try? agentAuth(),
                let serialEnc = serial.addingPercentEncoding(
                    withAllowedCharacters: .urlQueryAllowed),
                let url = URL(string: "\(auth.base)/api/agent/mdm/attestation-chain?serial=\(serialEnc)")
            else {
                working = false
                stepError = "We couldn't build the attestation-chain request."
                return
            }
            let start = Date()
            while !Task.isCancelled, Date() < deadline {
                // Count every attempt, including ones whose request throws
                // (network error / timeout), so `polls` in the report reflects
                // the real effort, not just the responses that came back.
                pollAttempts += 1
                var req = URLRequest(url: url)
                req.setValue("Bearer \(auth.apiKey)", forHTTPHeaderField: "Authorization")
                req.timeoutInterval = 15
                if let (data, resp) = try? await URLSession.shared.data(for: req) {
                    let http = (resp as? HTTPURLResponse)?.statusCode ?? 0
                    recordChainResponse(data, http: http)
                    if http == 200, hasChain(data) {
                        working = false
                        progress = nil
                        // Attestation landed — make sure the durable intent is set
                        // so the posture survives restarts (intro fast-path may have
                        // skipped startEnrollStep where it's normally written).
                        MenuBarController.setSecureModeDesired(true)
                        state.secureModeDesired = true
                        advance(to: .done)
                        return
                    }
                }
                try? await Task.sleep(nanoseconds: 4_000_000_000)
            }
            if !Task.isCancelled {
                working = false
                // Don't fail silently with a bare "not ready" — classify what we
                // observed into a structured diagnostic, log the full report (so
                // it's greppable / feedable to a model), and surface the cause.
                let diag = AttestationDiagnostic(
                    serial: serial,
                    enrolled: EnrollmentProbe.isEnrolled(),
                    elapsedSeconds: Int(Date().timeIntervalSince(start)),
                    polls: pollAttempts,
                    requestStatus: requestStatus,
                    requestStubbed: requestStubbed,
                    requestDetail: requestDetail,
                    chainStatus: chainStatus,
                    chainDetail: chainDetail,
                    chainHTTP: chainHTTP
                )
                NSLog("cocore: %@", diag.report)
                // `chain-not-captured` is the EXPECTED first-run outcome: the
                // option-B request is in, but Apple captures the attestation
                // asynchronously and rate-limits it, so it rarely lands inside
                // this 180s window. Present it as "requested, pending" — not a
                // red failure — and keep the durable Secure Mode intent so the
                // agent keeps re-driving it until the chain lands. Genuine
                // faults (not-enrolled / request-failed / store-error) still
                // surface as an error the owner must act on.
                if diag.code == "secure-mode/chain-not-captured"
                    || diag.code == "secure-mode/awaiting-mdm-checkin" {
                    MenuBarController.setSecureModeDesired(true)
                    state.secureModeDesired = true
                    pendingDetail = diag.report
                    advance(to: .pending)
                } else {
                    stepError = diag.userMessage
                }
            }
        }
    }

    /// Capture the latest `attestation-chain` poll signals for the diagnostic.
    /// A non-200 records the HTTP code (so the diagnostic classifies it as a
    /// store error); a 200 leaves `chainHTTP` nil (clean poll, just no chain
    /// yet) and pulls status/detail from the JSON body when present.
    private func recordChainResponse(_ data: Data, http: Int) {
        // Reflect ONLY the last poll's signals so a transient blip never
        // sticks: a mid-window non-200 (or its JSON `status:"error"` body)
        // must not survive into a later clean-but-pending poll and misclassify
        // the timeout as a store error. We therefore overwrite all three
        // fields every call — including to nil when a 200 body is empty or
        // unparseable (no status this poll), rather than early-returning and
        // leaving a stale status behind.
        chainHTTP = http == 200 ? nil : http
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        chainStatus = obj?["status"] as? String
        chainDetail = obj?["detail"] as? String
    }

    /// A response carries a usable chain when it's a non-empty array, or an
    /// object with a non-empty `chain`. Lenient so a shape tweak doesn't stall.
    private func hasChain(_ data: Data) -> Bool {
        guard let json = try? JSONSerialization.jsonObject(with: data) else { return false }
        if let arr = json as? [Any] { return !arr.isEmpty }
        if let obj = json as? [String: Any] {
            if let chain = obj["chain"] as? [Any] { return !chain.isEmpty }
            if let chain = obj["chain"] as? String { return !chain.isEmpty }
        }
        return false
    }

    // MARK: helpers

    private func openDeviceManagement() {
        // The Device Management pane (where the user Allows the profile).
        if let url = URL(string: "x-apple.systempreferences:com.apple.Profiles-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    private enum WizardError: LocalizedError {
        case badURL
        case http(Int)
        case notPaired
        var errorDescription: String? {
            switch self {
            case .badURL: return "bad URL"
            case .http(let c): return "HTTP \(c)"
            case .notPaired: return "this Mac isn't paired with co/core yet — finish pairing first"
            }
        }
    }

    /// Turn any thrown error into a friendly, non-fatal sentence + the raw
    /// detail, so a failure shows a clear message and a Skip — never a crash.
    private func friendly(_ error: Error, _ lead: String) -> String {
        "\(lead) \(error.localizedDescription). You can Retry, or Skip this step — Secure Mode is optional."
    }
}
