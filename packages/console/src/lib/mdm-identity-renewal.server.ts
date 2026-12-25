// Keeping an enrolled Mac's device management alive past the life of its
// identity certificate.
//
// THE PROBLEM
// -----------
// At enrollment the Mac obtains an identity certificate over SCEP and signs
// every NanoMDM check-in with it. NanoMDM checks that certificate's validity
// dates on every request. Once it expires every check-in is refused, so no
// command can reach the Mac again, including the one that would have replaced
// the certificate, and the Apple attestation can never be refreshed. The Mac
// still reports itself enrolled. The only way back is for the owner to remove
// the profile and enroll again.
//
// THE FIX
// -------
// Replace the certificate while the old one still works. Apple's MDM protocol
// provides for this: an InstallProfile command carrying a profile with the
// same top-level PayloadIdentifier as the installed enrollment profile replaces
// it; with a SCEP payload inside, the Mac creates a new identity and starts
// check-in again with Authenticate, which is where NanoMDM records the new
// certificate. No owner action is involved.
//
// What macOS will not accept in a replacement is a different push topic,
// ServerURL or CheckInURL, an added access right, or a changed per-user
// capability. The profile comes from the same renderer as the original
// (mdm-coordinator.server.ts) so those cannot drift.
//
// THE ADDRESS A DEVICE ENROLLED AT
// --------------------------------
// The configured address may change while devices stay enrolled at the one
// they were given, and a replacement can never move a device: it has to name
// the address the device already uses. So each row keeps the topic and URLs
// the device enrolled against. They are written once and never refreshed from
// configuration:
//
//   - at Authenticate, the configuration in force, because the device has just
//     installed a profile this console rendered;
//   - for a device first heard from mid-life, the configuration in force at
//     that first check-in, marked as an assumption. If the settings say the
//     address was ever different (COCORE_MDM_FORMER_HOSTS), no assumption is
//     made and the address stays unknown.
//
// A device is sent a replacement only when the address on its row equals the
// configured one. An unknown address is skipped, and so is an assumed one once
// the settings name a former address. Skipping costs that device its renewal:
// it has to enroll again. What this rules out is the other mistake, a profile
// naming an address the device never enrolled at.
//
// HOW IT RUNS
// -----------
// There is no scheduler. Each time we hear about a device we look at its row
// (mdm-device-store.server.ts) and decide: nothing, ask the device for its
// serial, queue a renewal, or nudge one already queued. We hear about a device
// when NanoMDM posts one of its check-ins to the webhook, when its agent reads
// its attestation chain (about daily), and when its agent asks for an
// attestation.
//
// OFF BY DEFAULT. Recording check-ins is always on; commands are sent only
// when COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS is a positive number.
// COCORE_MDM_IDENTITY_RENEW_ONLY (comma-separated serials) limits profile
// replacement to those devices, for trying it on one Mac first.

import { expireExpectedAttestationRequest } from "@/lib/mdm-chain-store.server.ts";
import {
  buildIdentityRenewalProfile,
  buildInstallProfileCommand,
  enrollmentBinding,
  extractSerialFromPlist,
  isValidSerial,
  isValidUdid,
} from "@/lib/mdm-coordinator.server.ts";
import {
  claimIdentityRenewal,
  claimSerialQuery,
  completeIdentityRenewal,
  failIdentityRenewal,
  findMdmDevicesBySerial,
  forgetMdmDevice,
  getMdmDevice,
  noteDeviceAuthenticated,
  noteDeviceCheckin,
  noteRenewalPushed,
  type MdmDevice,
} from "@/lib/mdm-device-store.server.ts";
import { formerMdmAddressDeclared } from "@/lib/mdm-policy-hosts.ts";

const HOUR_MS = 60 * 60_000;
const DAY_MS = 24 * HOUR_MS;

/** A device whose serial we don't have is asked for it at most this often… */
const SERIAL_QUERY_INTERVAL_MS = DAY_MS;
/** …and this many times between two Authenticates. */
const SERIAL_QUERY_MAX_ATTEMPTS = 3;
/** A queued renewal the device hasn't collected is pushed again this often. */
const RENEWAL_REPUSH_MS = 6 * HOUR_MS;
/** A renewal still unanswered after this long is queued afresh. */
const RENEWAL_STALE_MS = 7 * DAY_MS;
/** A renewal the device refused is tried again after this long. */
const RENEWAL_RETRY_MS = DAY_MS;
/** Renewal commands queued for one device between two successes. A refusal is
 *  usually systematic (the device enrolled against other values), so we stop
 *  instead of re-sending a profile it will keep rejecting. */
const RENEWAL_MAX_ATTEMPTS = 3;
/** An Authenticate this soon after the start of the device's current identity
 *  belongs to the same enrollment. It is how the Authenticate that follows an
 *  acknowledged replacement is recognised: the two arrive in either order. */
const RENEWAL_LANDING_MS = 15 * 60_000;

function env(name: string): string | undefined {
  const v = process.env[name];
  return v && v.length > 0 ? v : undefined;
}

// ---------------------------------------------------------------------------
// NanoMDM webhook events → what a device did.
// ---------------------------------------------------------------------------

type MdmDeviceEventKind = "authenticate" | "token-update" | "connect" | "checkout";

export interface MdmDeviceEvent {
  kind: MdmDeviceEventKind;
  /** NanoMDM's device enrollment id. */
  udid: string;
  /** The serial this message carried, if it carried a well-formed one. */
  serial: string | null;
  /** `connect` only: the command being answered and the device's status
   *  (Acknowledged, Error, CommandFormatError, NotNow, Idle). */
  commandUuid: string | null;
  status: string | null;
  /** `connect` with an error status: the device's own description, shortened. */
  errorDetail: string | null;
}

const TOPIC_KINDS = new Map<string, MdmDeviceEventKind>([
  ["mdm.Authenticate", "authenticate"],
  ["mdm.TokenUpdate", "token-update"],
  ["mdm.Connect", "connect"],
  ["mdm.CheckOut", "checkout"],
]);

function decodeRawPayload(v: unknown): string {
  if (typeof v !== "string" || v.length === 0) return "";
  if (/<plist/i.test(v)) return v;
  try {
    return Buffer.from(v, "base64").toString("utf8");
  } catch {
    return "";
  }
}

function plistString(xml: string, key: string): string | null {
  const m = xml.match(new RegExp(`<key>\\s*${key}\\s*</key>\\s*<string>([^<]*)</string>`, "i"));
  return m ? m[1]!.trim() : null;
}

/** The outermost entry of an MDM `ErrorChain`, as "domain code: text". */
function extractErrorDetail(xml: string): string | null {
  const code = xml.match(/<key>\s*ErrorCode\s*<\/key>\s*<integer>\s*(-?\d+)\s*<\/integer>/i)?.[1];
  const domain = plistString(xml, "ErrorDomain");
  const text = plistString(xml, "USEnglishDescription") ?? plistString(xml, "LocalizedDescription");
  const head = [domain, code].filter(Boolean).join(" ");
  const detail = [head, text].filter(Boolean).join(": ");
  return detail.length > 0 ? detail.slice(0, 300) : null;
}

/** Read one NanoMDM webhook event as something a device did on its DEVICE
 *  channel, or null for anything else (a user-channel message, a topic we
 *  don't follow, a malformed body). Pure.
 *
 *  NanoMDM posts `{topic, checkin_event | acknowledge_event}`; the event names
 *  the enrollment (`ids.id` + `ids.type`, or just `udid` on older builds) and
 *  carries the device's raw message as base64 in `raw_payload`. */
export function parseNanomdmDeviceEvent(payload: unknown): MdmDeviceEvent | null {
  if (!payload || typeof payload !== "object") return null;
  const obj = payload as Record<string, unknown>;
  const kind = typeof obj["topic"] === "string" ? TOPIC_KINDS.get(obj["topic"]) : undefined;
  if (!kind) return null;
  const body = obj[kind === "connect" ? "acknowledge_event" : "checkin_event"];
  if (!body || typeof body !== "object") return null;
  const ev = body as Record<string, unknown>;

  let udid: unknown;
  const ids = ev["ids"];
  if (ids && typeof ids === "object") {
    const i = ids as Record<string, unknown>;
    if (i["type"] !== "Device") return null;
    udid = i["id"];
  } else {
    if (ev["enrollment_id"] != null) return null;
    udid = ev["udid"];
  }
  if (!isValidUdid(udid)) return null;

  const xml = decodeRawPayload(ev["raw_payload"]);
  // A message on the per-user channel names its user. Those share the device's
  // UDID but are a separate enrollment with nothing to renew.
  if (/<key>\s*UserID\s*<\/key>/i.test(xml)) return null;

  const reportedSerial = extractSerialFromPlist(xml);
  const serial = isValidSerial(reportedSerial) ? reportedSerial : null;

  if (kind !== "connect") {
    return { kind, udid, serial, commandUuid: null, status: null, errorDetail: null };
  }
  const commandUuid =
    typeof ev["command_uuid"] === "string" && ev["command_uuid"].length > 0
      ? ev["command_uuid"]
      : plistString(xml, "CommandUUID");
  const status =
    typeof ev["status"] === "string" && ev["status"].length > 0
      ? ev["status"]
      : plistString(xml, "Status");
  const failed = status === "Error" || status === "CommandFormatError";
  return {
    kind,
    udid,
    serial,
    commandUuid: commandUuid && commandUuid.length > 0 ? commandUuid : null,
    status,
    errorDetail: failed ? extractErrorDetail(xml) : null,
  };
}

/** The address to record for a device that has just sent Authenticate.
 *
 *  A device authenticates after installing a profile this console rendered.
 *  For a new enrollment that profile named the configured address. For a
 *  replacement it named the address already on the device's row, whatever the
 *  configuration says by the time the device collects it, so that one is kept.
 *  The row tells the two apart: a replacement is in flight, or the device's
 *  identity began moments ago (it has just acknowledged one). */
function bindingAtAuthenticate(before: MdmDevice | null, now: Date): string | null {
  const replacementLanding =
    before !== null &&
    (before.renewalStatus === "queued" ||
      msSince(before.identityIssuedAt, now) < RENEWAL_LANDING_MS);
  return (replacementLanding ? before.enrolledBinding : null) ?? enrollmentBinding();
}

/** The address to take a device as enrolled at when it is first heard from
 *  mid-life: the configured one, unless the settings say the address was ever
 *  different, in which case there is no telling which of them it uses. */
function bindingAtFirstSight(): string | null {
  return formerMdmAddressDeclared() ? null : enrollmentBinding();
}

/** Write down what the device did. Synchronous and local: no network. */
export function recordMdmDeviceEvent(event: MdmDeviceEvent, now: Date = new Date()): void {
  const nowIso = now.toISOString();
  switch (event.kind) {
    case "authenticate": {
      const before = getMdmDevice(event.udid);
      noteDeviceAuthenticated(event.udid, event.serial, bindingAtAuthenticate(before, now), nowIso);
      const serial = event.serial ?? before?.serial ?? null;
      // NanoMDM empties a device's command queue when it authenticates, so an
      // attestation command we queued earlier is gone. Let the next request
      // queue a new one instead of only pushing.
      if (serial) expireExpectedAttestationRequest(serial);
      console.log(
        `[mdm] device authenticated: serial=${serial ?? "unknown"}` +
          (before?.renewalStatus === "queued" ? " (identity renewal confirmed)" : ""),
      );
      return;
    }
    case "token-update":
      noteDeviceCheckin(event.udid, null, bindingAtFirstSight(), nowIso);
      return;
    case "connect": {
      noteDeviceCheckin(event.udid, event.serial, bindingAtFirstSight(), nowIso);
      if (!event.commandUuid) return;
      if (event.status === "Acknowledged") {
        if (completeIdentityRenewal(event.udid, event.commandUuid, nowIso)) {
          console.log(
            `[mdm] identity renewal acknowledged: serial=${event.serial ?? "unknown"} ` +
              `command=${event.commandUuid}`,
          );
        }
      } else if (event.status === "Error" || event.status === "CommandFormatError") {
        const detail = event.errorDetail ?? `device answered ${event.status}`;
        if (failIdentityRenewal(event.udid, event.commandUuid, detail)) {
          console.warn(
            `[mdm] identity renewal refused by the device: command=${event.commandUuid} ${detail}`,
          );
        }
      }
      return;
    }
    case "checkout":
      forgetMdmDevice(event.udid);
      console.log(`[mdm] device checked out: serial=${event.serial ?? "unknown"}`);
      return;
  }
}

// ---------------------------------------------------------------------------
// Policy + decision.
// ---------------------------------------------------------------------------

export interface IdentityRenewalPolicy {
  /** Renew once the identity certificate is at least this old. */
  renewAfterMs: number;
  /** When set, the only serials (upper-cased) whose profile is replaced. */
  onlySerials: ReadonlySet<string> | null;
  /** The topic + URLs a replacement would carry (`enrollmentBinding()`). */
  binding: string;
  /** The settings say the address was ever a different one, so an enrollment
   *  address that was only assumed is no longer good enough. */
  formerAddressDeclared: boolean;
}

/** The renewal policy from the environment, or null when renewal is off (the
 *  default) or Secure Mode isn't configured. */
export function identityRenewalPolicy(): IdentityRenewalPolicy | null {
  const days = Number(env("COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"));
  if (!Number.isFinite(days) || days <= 0) return null;
  const binding = enrollmentBinding();
  if (!binding) return null;
  const only = env("COCORE_MDM_IDENTITY_RENEW_ONLY");
  // A list that is set but holds no well-formed serial means "nobody", not
  // "everybody": a typo must not widen a one-Mac trial to every device.
  const onlySerials = only
    ? new Set(
        only
          .split(/[\s,]+/)
          .filter(isValidSerial)
          .map((s) => s.toUpperCase()),
      )
    : null;
  return {
    renewAfterMs: days * DAY_MS,
    onlySerials,
    binding,
    formerAddressDeclared: formerMdmAddressDeclared(),
  };
}

export type RenewalDecision =
  | { action: "none"; reason: string }
  | { action: "query-serial" }
  | { action: "renew"; serial: string }
  | { action: "push" };

/** Milliseconds since `iso`; Infinity when there is no usable timestamp, so an
 *  unknown age always reads as "old enough". */
function msSince(iso: string | null, now: Date): number {
  if (!iso) return Infinity;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? now.getTime() - t : Infinity;
}

/** What, if anything, to send this device now. Pure. */
export function decideIdentityRenewal(
  device: MdmDevice,
  policy: IdentityRenewalPolicy,
  now: Date,
): RenewalDecision {
  // A replacement has to name the address the device enrolled at, and only
  // the configured one can be rendered. Nothing at all is sent to a device
  // whose address is unknown, is a different one, or was only assumed while
  // the settings now say the address has changed.
  if (!device.enrolledBinding) {
    return { action: "none", reason: "enrollment address not known" };
  }
  if (device.enrolledBinding !== policy.binding) {
    return { action: "none", reason: "enrolled against a different address or topic" };
  }
  if (!device.bindingConfirmed && policy.formerAddressDeclared) {
    return { action: "none", reason: "enrollment address not known" };
  }

  // The profile is keyed by serial and only the device's own word for it is
  // used, so ask first. This query is read-only and runs before the serial
  // list is consulted, because the list cannot be applied without it.
  if (!device.serial) {
    const mayAsk =
      device.serialQueryAttempts < SERIAL_QUERY_MAX_ATTEMPTS &&
      msSince(device.serialQueriedAt, now) >= SERIAL_QUERY_INTERVAL_MS;
    return mayAsk ? { action: "query-serial" } : { action: "none", reason: "serial not known" };
  }
  if (policy.onlySerials && !policy.onlySerials.has(device.serial.toUpperCase())) {
    return { action: "none", reason: "not in COCORE_MDM_IDENTITY_RENEW_ONLY" };
  }

  const mayQueue = device.renewalAttempts < RENEWAL_MAX_ATTEMPTS;
  if (device.renewalStatus === "queued") {
    const stale = msSince(device.renewalRequestedAt, now) >= RENEWAL_STALE_MS;
    if (!(stale && mayQueue)) {
      const lastPush = device.renewalPushedAt ?? device.renewalRequestedAt;
      return msSince(lastPush, now) >= RENEWAL_REPUSH_MS
        ? { action: "push" }
        : { action: "none", reason: "renewal already queued" };
    }
    return { action: "renew", serial: device.serial };
  }
  if (device.renewalStatus === "error") {
    if (!mayQueue)
      return { action: "none", reason: "renewal refused; waiting for a re-enrollment" };
    if (msSince(device.renewalRequestedAt, now) < RENEWAL_RETRY_MS) {
      return { action: "none", reason: "renewal refused; retrying later" };
    }
    return { action: "renew", serial: device.serial };
  }

  // A device first heard from mid-life has no known certificate age. Its
  // certificate may be about to expire, so treat it as due.
  return msSince(device.identityIssuedAt, now) >= policy.renewAfterMs
    ? { action: "renew", serial: device.serial }
    : { action: "none", reason: "not due" };
}

// ---------------------------------------------------------------------------
// Acting on the decision.
// ---------------------------------------------------------------------------

/** A read-only DeviceInformation query for the device's serial. */
export function buildSerialQueryCommand(commandUuid: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CommandUUID</key>
  <string>${commandUuid}</string>
  <key>Command</key>
  <dict>
    <key>RequestType</key>
    <string>DeviceInformation</string>
    <key>Queries</key>
    <array>
      <string>SerialNumber</string>
    </array>
  </dict>
</dict>
</plist>
`;
}

interface NanomdmApi {
  root: string;
  authHeader: string;
}

function nanomdmApi(): NanomdmApi | null {
  const base = env("COCORE_NANOMDM_URL");
  const apiKey = env("COCORE_NANOMDM_API_KEY");
  if (!base || !apiKey) return null;
  return {
    root: base.replace(/\/$/, ""),
    authHeader: `Basic ${Buffer.from(`nanomdm:${apiKey}`).toString("base64")}`,
  };
}

/** Queue a command for a device. Returns null on success, else why not. */
async function enqueue(api: NanomdmApi, udid: string, body: string): Promise<string | null> {
  try {
    const resp = await fetch(`${api.root}/v1/enqueue/${encodeURIComponent(udid)}`, {
      method: "POST",
      headers: { authorization: api.authHeader, "content-type": "application/xml" },
      body,
    });
    if (resp.ok) return null;
    const text = await resp.text().catch(() => "");
    return `NanoMDM enqueue failed (${resp.status}): ${text.slice(0, 200)}`;
  } catch (e) {
    return `NanoMDM request error: ${(e as Error).message}`;
  }
}

/** Ask the device to check in. Best-effort: a queued command waits for its
 *  next check-in either way. */
async function push(api: NanomdmApi, udid: string): Promise<boolean> {
  try {
    const resp = await fetch(`${api.root}/v1/push/${encodeURIComponent(udid)}`, {
      method: "GET",
      headers: { authorization: api.authHeader },
    });
    return resp.ok;
  } catch {
    return false;
  }
}

export type RenewalOutcome =
  | { action: "none"; reason: string }
  | { action: "serial-queried" }
  | { action: "renewal-queued"; commandUuid: string }
  | { action: "renewal-failed"; detail: string }
  | { action: "pushed" };

/** Look at one device and send whatever it is due. Each decision is written
 *  to its row before the first network call, so two triggers arriving together
 *  cannot both queue a renewal. */
export async function renewDeviceIdentityIfDue(
  udid: string,
  now: Date = new Date(),
): Promise<RenewalOutcome> {
  const policy = identityRenewalPolicy();
  if (!policy) return { action: "none", reason: "identity renewal is off" };
  const api = nanomdmApi();
  if (!api) return { action: "none", reason: "NanoMDM API not configured" };
  const device = getMdmDevice(udid);
  if (!device) return { action: "none", reason: "device has not checked in" };

  const decision = decideIdentityRenewal(device, policy, now);
  const nowIso = now.toISOString();
  switch (decision.action) {
    case "none":
      return decision;

    case "push":
      noteRenewalPushed(device.udid, nowIso);
      await push(api, device.udid);
      return { action: "pushed" };

    case "query-serial": {
      claimSerialQuery(device.udid, nowIso);
      const failure = await enqueue(
        api,
        device.udid,
        buildSerialQueryCommand(crypto.randomUUID().toUpperCase()),
      );
      if (failure) {
        console.warn(`[mdm] could not ask a device for its serial: ${failure}`);
        return { action: "none", reason: failure };
      }
      await push(api, device.udid);
      return { action: "serial-queried" };
    }

    case "renew": {
      const profile = buildIdentityRenewalProfile(decision.serial);
      if (!profile) return { action: "none", reason: "Secure Mode is not configured" };
      const commandUuid = crypto.randomUUID().toUpperCase();
      claimIdentityRenewal(device.udid, commandUuid, nowIso);
      const failure = await enqueue(
        api,
        device.udid,
        buildInstallProfileCommand(commandUuid, profile),
      );
      if (failure) {
        failIdentityRenewal(device.udid, commandUuid, failure);
        console.warn(
          `[mdm] identity renewal could not be queued: serial=${decision.serial} ${failure}`,
        );
        return { action: "renewal-failed", detail: failure };
      }
      await push(api, device.udid);
      console.log(
        `[mdm] identity renewal queued: serial=${decision.serial} command=${commandUuid}`,
      );
      return { action: "renewal-queued", commandUuid };
    }
  }
}

export type RenewalTarget = { udid: string } | { serial: string };

/** `renewDeviceIdentityIfDue` for a device named by UDID, or for every device
 *  that reported a serial (an agent knows its Mac by serial). */
export async function checkIdentityRenewal(
  target: RenewalTarget,
  now: Date = new Date(),
): Promise<RenewalOutcome[]> {
  if (!identityRenewalPolicy()) return [];
  const udids =
    "udid" in target ? [target.udid] : findMdmDevicesBySerial(target.serial).map((d) => d.udid);
  const outcomes: RenewalOutcome[] = [];
  for (const udid of udids) outcomes.push(await renewDeviceIdentityIfDue(udid, now));
  return outcomes;
}

/** Fire-and-forget `checkIdentityRenewal`, for request handlers: the caller's
 *  response never waits on NanoMDM and never fails because of it. */
export function renewIdentityInBackground(target: RenewalTarget): void {
  checkIdentityRenewal(target).catch((e: unknown) => {
    console.warn(`[mdm] identity renewal check failed: ${(e as Error).message}`);
  });
}
