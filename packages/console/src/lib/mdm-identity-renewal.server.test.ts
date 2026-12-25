// Identity-certificate renewal for enrolled devices.
//
// What these pin, and why it matters: an expired identity certificate makes
// NanoMDM refuse every check-in, after which nothing can reach the Mac again.
// So the replacement has to (a) be a profile macOS will accept as a
// replacement, (b) go out while the old certificate still works, (c) go out
// once, not in a loop, (d) stay off until an operator turns it on, and (e)
// never name an address other than the one the Mac enrolled at.
//
// The store is the real SQLite schema (a temp file per test); NanoMDM's API is
// a stubbed fetch, so every command we would send is visible. Nothing here
// talks to a device: what macOS does with the profile is not covered.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { _resetConsoleDbCache } from "./console-db.server.ts";
import { getExpectedAttestation, putExpectedAttestationKey } from "./mdm-chain-store.server.ts";
import {
  buildEnrollmentProfile,
  buildIdentityRenewalProfile,
  requestDeviceInformationAttestation,
} from "./mdm-coordinator.server.ts";
import { getMdmDevice, type MdmDevice } from "./mdm-device-store.server.ts";
import {
  buildSerialQueryCommand,
  checkIdentityRenewal,
  decideIdentityRenewal,
  identityRenewalPolicy,
  parseNanomdmDeviceEvent,
  recordMdmDeviceEvent,
  renewDeviceIdentityIfDue,
  type IdentityRenewalPolicy,
  type MdmDeviceEvent,
} from "./mdm-identity-renewal.server.ts";

const SERIAL = "H2WHW38LQ6NV";
const OTHER_SERIAL = "C02ZZ0AAAAAA";
const UDID = "A1B2C3D4-1111-2222-3333-444455556666";
const DAY = 24 * 60 * 60_000;
const HOUR = 60 * 60_000;
const T0 = new Date("2026-06-01T00:00:00.000Z");
const at = (ms: number) => new Date(T0.getTime() + ms);

// ---- NanoMDM webhook fixtures (the JSON it posts; raw_payload is the device's
// own plist, base64) -------------------------------------------------------

const plist = (inner: string) =>
  `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
${inner}
</dict>
</plist>
`;
const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const deviceIds = (udid: string) => ({ id: udid, type: "Device" });

function authenticateEvent(udid = UDID, serial: string | null = SERIAL): unknown {
  return {
    topic: "mdm.Authenticate",
    created_at: "2026-06-01T00:00:00Z",
    checkin_event: {
      ids: deviceIds(udid),
      udid,
      raw_payload: b64(
        plist(
          `	<key>MessageType</key>
	<string>Authenticate</string>
${serial ? `	<key>SerialNumber</key>\n	<string>${serial}</string>\n` : ""}	<key>Topic</key>
	<string>com.apple.mgmt.External.abc</string>
	<key>UDID</key>
	<string>${udid}</string>`,
        ),
      ),
    },
  };
}

function tokenUpdateEvent(udid = UDID): unknown {
  return {
    topic: "mdm.TokenUpdate",
    checkin_event: {
      ids: deviceIds(udid),
      udid,
      raw_payload: b64(
        plist(
          `	<key>MessageType</key>
	<string>TokenUpdate</string>
	<key>PushMagic</key>
	<string>not-recorded</string>
	<key>UDID</key>
	<string>${udid}</string>`,
        ),
      ),
    },
  };
}

function connectEvent(
  opts: {
    udid?: string;
    status?: string;
    commandUuid?: string;
    serial?: string;
    error?: string;
  } = {},
): unknown {
  const udid = opts.udid ?? UDID;
  const status = opts.status ?? "Idle";
  const inner = [
    opts.commandUuid ? `	<key>CommandUUID</key>\n	<string>${opts.commandUuid}</string>` : "",
    opts.serial
      ? `	<key>QueryResponses</key>\n	<dict>\n		<key>SerialNumber</key>\n		<string>${opts.serial}</string>\n	</dict>`
      : "",
    opts.error
      ? `	<key>ErrorChain</key>
	<array>
		<dict>
			<key>ErrorCode</key>
			<integer>4001</integer>
			<key>ErrorDomain</key>
			<string>MCInstallationErrorDomain</string>
			<key>LocalizedDescription</key>
			<string>localized ${opts.error}</string>
			<key>USEnglishDescription</key>
			<string>${opts.error}</string>
		</dict>
	</array>`
      : "",
    `	<key>Status</key>\n	<string>${status}</string>`,
    `	<key>UDID</key>\n	<string>${udid}</string>`,
  ]
    .filter(Boolean)
    .join("\n");
  return {
    topic: "mdm.Connect",
    acknowledge_event: {
      ids: deviceIds(udid),
      udid,
      status,
      ...(opts.commandUuid ? { command_uuid: opts.commandUuid } : {}),
      raw_payload: b64(plist(inner)),
    },
  };
}

function checkOutEvent(udid = UDID): unknown {
  return {
    topic: "mdm.CheckOut",
    checkin_event: {
      ids: deviceIds(udid),
      udid,
      raw_payload: b64(
        plist(
          `	<key>MessageType</key>\n	<string>CheckOut</string>\n	<key>UDID</key>\n	<string>${udid}</string>`,
        ),
      ),
    },
  };
}

function parsed(payload: unknown): MdmDeviceEvent {
  const event = parseNanomdmDeviceEvent(payload);
  if (!event) throw new Error("fixture did not parse as a device event");
  return event;
}

// ---- environment ----------------------------------------------------------

const ENV_KEYS = [
  "COCORE_CONSOLE_DB",
  "COCORE_MDM_SCEP_URL",
  "COCORE_MDM_SCEP_NAME",
  "COCORE_MDM_SCEP_CHALLENGE",
  "COCORE_MDM_SERVER_URL",
  "COCORE_MDM_CHECKIN_URL",
  "COCORE_MDM_FORMER_HOSTS",
  "COCORE_MDM_TOPIC",
  "COCORE_MDM_ROOT_CA_PEM",
  "COCORE_MDM_INTERMEDIATE_CA_PEM",
  "COCORE_MDM_ACME_URL",
  "COCORE_NANOMDM_URL",
  "COCORE_NANOMDM_API_KEY",
  "COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS",
  "COCORE_MDM_IDENTITY_RENEW_ONLY",
] as const;

interface Call {
  url: string;
  method: string;
  body: string;
}

const saved: Record<string, string | undefined> = {};
let tmpDir: string;
let calls: Call[];
/** What the stubbed NanoMDM answers to /v1/enqueue. */
let enqueueAnswer: { ok: boolean; status: number; text: string };

function configureSecureMode(): void {
  process.env["COCORE_MDM_SCEP_URL"] = "https://ca.example.test/scep/cocore-scep";
  process.env["COCORE_MDM_SCEP_CHALLENGE"] = "test-challenge";
  process.env["COCORE_MDM_SERVER_URL"] = "https://mdm.example.test/mdm";
  process.env["COCORE_MDM_TOPIC"] = "com.apple.mgmt.External.abc";
  process.env["COCORE_MDM_ROOT_CA_PEM"] =
    "-----BEGIN CERTIFICATE-----\nQUJDREVG\n-----END CERTIFICATE-----";
  process.env["COCORE_MDM_INTERMEDIATE_CA_PEM"] =
    "-----BEGIN CERTIFICATE-----\nR0hJSktM\n-----END CERTIFICATE-----";
  process.env["COCORE_MDM_ACME_URL"] = "https://ca.example.test/acme/cocore-attest/directory";
  process.env["COCORE_NANOMDM_URL"] = "https://nano.example";
  process.env["COCORE_NANOMDM_API_KEY"] = "k";
}

beforeEach(() => {
  for (const k of ENV_KEYS) {
    saved[k] = process.env[k];
    delete process.env[k];
  }
  tmpDir = mkdtempSync(join(tmpdir(), "cocore-mdm-renewal-test-"));
  process.env["COCORE_CONSOLE_DB"] = join(tmpDir, "console.sqlite");
  _resetConsoleDbCache();
  configureSecureMode();

  calls = [];
  enqueueAnswer = { ok: true, status: 200, text: "" };
  vi.stubGlobal("fetch", async (url: string, init?: { method?: string; body?: string }) => {
    const call = { url: String(url), method: init?.method ?? "GET", body: init?.body ?? "" };
    calls.push(call);
    if (call.url.includes("/v1/enqueue/")) {
      return {
        ok: enqueueAnswer.ok,
        status: enqueueAnswer.status,
        text: async () => enqueueAnswer.text,
      } as Response;
    }
    return { ok: true, status: 200, text: async () => "" } as Response;
  });
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  _resetConsoleDbCache();
  rmSync(tmpDir, { recursive: true, force: true });
  for (const k of ENV_KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

const enqueues = () => calls.filter((c) => c.url.includes("/v1/enqueue/"));
const pushes = () => calls.filter((c) => c.url.includes("/v1/push/"));

/** The profile inside an InstallProfile command body. */
function profileIn(commandBody: string): string {
  const data = commandBody.match(/<key>Payload<\/key>\s*<data>([^<]+)<\/data>/)?.[1];
  if (!data) throw new Error("command carries no profile");
  return Buffer.from(data, "base64").toString("utf8");
}

function turnOn(days = "45"): void {
  process.env["COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"] = days;
}

/** A device that enrolled at T0 with the serial on record. */
function enroll(udid = UDID, serial: string | null = SERIAL): void {
  recordMdmDeviceEvent(parsed(authenticateEvent(udid, serial)), T0);
}

// ---- the management address, which may change while devices stay enrolled --

const ADDRESS = "https://mdm.example.test/mdm";
const EARLIER_ADDRESS = "https://old.example.test/mdm";
const EARLIER_HOST = "old.example.test";
/** What a device row records for an enrollment at `address`. */
const bindingAt = (address: string) => `com.apple.mgmt.External.abc ${address} ${address}`;

function setAddress(address: string): void {
  process.env["COCORE_MDM_SERVER_URL"] = address;
}

/** The settings as they are after the address has changed, with the earlier
 *  one declared. */
function changeAddress(): void {
  setAddress(ADDRESS);
  process.env["COCORE_MDM_FORMER_HOSTS"] = EARLIER_HOST;
}

/** A device heard from for the first time through an ordinary check-in: it
 *  enrolled before the console kept a row for it. */
function firstHeardFromMidLife(when: Date = T0): void {
  recordMdmDeviceEvent(parsed(connectEvent({ serial: SERIAL })), when);
}

// ---------------------------------------------------------------------------

describe("parseNanomdmDeviceEvent", () => {
  it("reads Authenticate: the device's id and the serial it reports", () => {
    expect(parseNanomdmDeviceEvent(authenticateEvent())).toEqual({
      kind: "authenticate",
      udid: UDID,
      serial: SERIAL,
      commandUuid: null,
      status: null,
      errorDetail: null,
    });
  });

  it("reads TokenUpdate and CheckOut, which carry no serial", () => {
    expect(parseNanomdmDeviceEvent(tokenUpdateEvent())).toMatchObject({
      kind: "token-update",
      udid: UDID,
      serial: null,
    });
    expect(parseNanomdmDeviceEvent(checkOutEvent())).toMatchObject({
      kind: "checkout",
      udid: UDID,
    });
  });

  it("reads a command result: command, status, and the serial in a query answer", () => {
    expect(
      parseNanomdmDeviceEvent(
        connectEvent({ status: "Acknowledged", commandUuid: "CMD-1", serial: SERIAL }),
      ),
    ).toEqual({
      kind: "connect",
      udid: UDID,
      serial: SERIAL,
      commandUuid: "CMD-1",
      status: "Acknowledged",
      errorDetail: null,
    });
    expect(parseNanomdmDeviceEvent(connectEvent())).toMatchObject({
      kind: "connect",
      status: "Idle",
      commandUuid: null,
    });
  });

  it("keeps the device's own description of an error", () => {
    const event = parseNanomdmDeviceEvent(
      connectEvent({ status: "Error", commandUuid: "CMD-1", error: "The profile was rejected" }),
    );
    expect(event?.status).toBe("Error");
    expect(event?.errorDetail).toBe("MCInstallationErrorDomain 4001: The profile was rejected");
  });

  it("keeps that description on one line, with no control characters", () => {
    // It is the device's text and it ends up in our log: a line break in it
    // must not be able to start a line of its own there.
    const event = parseNanomdmDeviceEvent(
      connectEvent({
        status: "Error",
        commandUuid: "CMD-1",
        error: "rejected\r\n[mdm] device authenticated: serial=X\u0007\u2028 (confirmed)",
      }),
    );
    expect(event?.errorDetail).toBe(
      "MCInstallationErrorDomain 4001: rejected [mdm] device authenticated: serial=X (confirmed)",
    );
  });

  it("falls back to the plist when the event omits command_uuid and status", () => {
    const event = connectEvent({ status: "Acknowledged", commandUuid: "CMD-2" }) as {
      acknowledge_event: Record<string, unknown>;
    };
    delete event.acknowledge_event["command_uuid"];
    delete event.acknowledge_event["status"];
    expect(parseNanomdmDeviceEvent(event)).toMatchObject({
      commandUuid: "CMD-2",
      status: "Acknowledged",
    });
  });

  it("ignores the per-user channel, whichever way it is marked", () => {
    const byType = tokenUpdateEvent() as { checkin_event: { ids: { id: string; type: string } } };
    byType.checkin_event.ids = { id: `${UDID}:501`, type: "User" };
    expect(parseNanomdmDeviceEvent(byType)).toBeNull();

    // An older NanoMDM has no `ids`; the user's message still names its user.
    const byUserId = {
      topic: "mdm.TokenUpdate",
      checkin_event: {
        udid: UDID,
        raw_payload: b64(
          plist(
            `	<key>MessageType</key>\n	<string>TokenUpdate</string>\n	<key>UserID</key>\n	<string>501</string>`,
          ),
        ),
      },
    };
    expect(parseNanomdmDeviceEvent(byUserId)).toBeNull();

    const byEnrollmentId = {
      topic: "mdm.TokenUpdate",
      checkin_event: { udid: UDID, enrollment_id: "E-1", raw_payload: "" },
    };
    expect(parseNanomdmDeviceEvent(byEnrollmentId)).toBeNull();
  });

  it("accepts an older event that names the device only by udid", () => {
    const legacy = authenticateEvent() as { checkin_event: Record<string, unknown> };
    delete legacy.checkin_event["ids"];
    expect(parseNanomdmDeviceEvent(legacy)).toMatchObject({ kind: "authenticate", udid: UDID });
  });

  it("returns null for other topics, malformed bodies and malformed ids", () => {
    expect(parseNanomdmDeviceEvent(null)).toBeNull();
    expect(parseNanomdmDeviceEvent("mdm.Connect")).toBeNull();
    expect(parseNanomdmDeviceEvent({ topic: "mdm.GetToken", checkin_event: {} })).toBeNull();
    expect(parseNanomdmDeviceEvent({ topic: "mdm.Connect" })).toBeNull();
    expect(parseNanomdmDeviceEvent(authenticateEvent("not a udid"))).toBeNull();
  });

  it("drops a serial that isn't one, instead of trusting it", () => {
    expect(parseNanomdmDeviceEvent(authenticateEvent(UDID, "../../etc"))?.serial).toBeNull();
  });
});

describe("buildIdentityRenewalProfile — a profile macOS will take as a replacement", () => {
  const mdmPayloadOf = (profile: string) => {
    const start = profile.indexOf("<key>PayloadType</key><string>com.apple.mdm</string>");
    expect(start).toBeGreaterThan(0);
    return profile.slice(start, profile.indexOf("</dict>", start));
  };
  const value = (xml: string, key: string) =>
    xml.match(new RegExp(`<key>${key}</key>\\s*<(?:string|integer)>([^<]*)<`))?.[1];
  const topLevelIdentifier = (profile: string) =>
    profile.match(
      /<key>PayloadIdentifier<\/key>\s*<string>(dev\.cocore\.mdm\.enroll\.[^<]+)</,
    )?.[1];

  it("keeps the top-level identifier of the enrollment profile", () => {
    const enrollment = buildEnrollmentProfile(SERIAL, UDID)!.profile;
    const renewal = buildIdentityRenewalProfile(SERIAL)!;
    expect(topLevelIdentifier(renewal)).toBe(`dev.cocore.mdm.enroll.${SERIAL}`);
    expect(topLevelIdentifier(renewal)).toBe(topLevelIdentifier(enrollment));
  });

  it("carries the same topic, URLs, access rights and capabilities", () => {
    process.env["COCORE_MDM_CHECKIN_URL"] = "https://mdm.example.test/checkin";
    const enrollment = mdmPayloadOf(buildEnrollmentProfile(SERIAL, UDID)!.profile);
    const renewal = mdmPayloadOf(buildIdentityRenewalProfile(SERIAL)!);
    for (const key of ["Topic", "ServerURL", "CheckInURL", "AccessRights", "PayloadIdentifier"]) {
      expect(value(renewal, key), key).toBe(value(enrollment, key));
      expect(value(renewal, key), key).toBeTruthy();
    }
    expect(value(renewal, "AccessRights")).toBe("19");
    expect(renewal).toContain("<key>SignMessage</key><true/>");
    expect(renewal).toContain("com.apple.mdm.per-user-connections");
    // Apart from the per-install UUIDs, the two MDM payloads are identical.
    const sansUuids = (s: string) =>
      s.replace(/[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}/g, "UUID");
    expect(sansUuids(renewal)).toBe(sansUuids(enrollment));
  });

  it("asks for a new identity, and points the MDM payload at it", () => {
    const renewal = buildIdentityRenewalProfile(SERIAL)!;
    expect(renewal).toContain("<string>com.apple.security.scep</string>");
    const scepUuid = renewal.match(
      /com\.apple\.security\.scep<\/string>[\s\S]*?<key>PayloadUUID<\/key><string>([^<]+)</,
    )?.[1];
    expect(scepUuid).toBeTruthy();
    expect(value(mdmPayloadOf(renewal), "IdentityCertificateUUID")).toBe(scepUuid);
    expect(renewal).toContain(`<string>CN</string><string>${SERIAL}</string>`);
    // Trust anchors come along, as at enrollment.
    expect(renewal).toContain("<string>com.apple.security.root</string>");
    expect(renewal).toContain("<string>com.apple.security.pkcs1</string>");
  });

  it("leaves the ACME attestation payload out, though enrollment includes it", () => {
    expect(buildEnrollmentProfile(SERIAL, UDID)!.profile).toContain("com.apple.security.acme");
    expect(buildIdentityRenewalProfile(SERIAL)!).not.toContain("com.apple.security.acme");
  });

  it("is null when Secure Mode isn't configured", () => {
    delete process.env["COCORE_MDM_TOPIC"];
    expect(buildIdentityRenewalProfile(SERIAL)).toBeNull();
  });
});

describe("identityRenewalPolicy — off unless an operator turns it on", () => {
  it("is off by default and for anything that isn't a positive number", () => {
    expect(identityRenewalPolicy()).toBeNull();
    for (const v of ["0", "-3", "soon", " "]) {
      process.env["COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"] = v;
      expect(identityRenewalPolicy(), JSON.stringify(v)).toBeNull();
    }
  });

  it("is off when Secure Mode isn't configured, whatever the setting", () => {
    turnOn();
    delete process.env["COCORE_MDM_SERVER_URL"];
    expect(identityRenewalPolicy()).toBeNull();
  });

  it("reads the age, and binds to the configured topic and URLs", () => {
    turnOn("45");
    expect(identityRenewalPolicy()).toEqual({
      renewAfterMs: 45 * DAY,
      onlySerials: null,
      binding:
        "com.apple.mgmt.External.abc https://mdm.example.test/mdm https://mdm.example.test/mdm",
      formerAddressDeclared: false,
    });
  });

  it("notes when the settings name a former address", () => {
    turnOn();
    process.env["COCORE_MDM_FORMER_HOSTS"] = EARLIER_HOST;
    expect(identityRenewalPolicy()!.formerAddressDeclared).toBe(true);
    // The current host is not a former one, whatever the list says.
    process.env["COCORE_MDM_FORMER_HOSTS"] = "mdm.example.test";
    expect(identityRenewalPolicy()!.formerAddressDeclared).toBe(false);
  });

  it("reads the serial list, case-insensitively", () => {
    turnOn();
    process.env["COCORE_MDM_IDENTITY_RENEW_ONLY"] = ` ${SERIAL.toLowerCase()}, ${OTHER_SERIAL} `;
    expect([...identityRenewalPolicy()!.onlySerials!]).toEqual([SERIAL, OTHER_SERIAL]);
  });

  it("treats a list with no usable serial as nobody, not everybody", () => {
    turnOn();
    process.env["COCORE_MDM_IDENTITY_RENEW_ONLY"] = "!!, ??";
    expect(identityRenewalPolicy()!.onlySerials!.size).toBe(0);
  });
});

describe("decideIdentityRenewal", () => {
  const policy: IdentityRenewalPolicy = {
    renewAfterMs: 45 * DAY,
    onlySerials: null,
    binding: "topic https://mdm.example.test/mdm https://mdm.example.test/mdm",
    formerAddressDeclared: false,
  };
  const device = (over: Partial<MdmDevice> = {}): MdmDevice => ({
    udid: UDID,
    serial: SERIAL,
    identityIssuedAt: T0.toISOString(),
    enrolledBinding: policy.binding,
    bindingConfirmed: true,
    lastCheckinAt: T0.toISOString(),
    serialQueryAttempts: 0,
    serialQueriedAt: null,
    renewalStatus: null,
    renewalStatusAt: null,
    renewalCommandUuid: null,
    renewalRequestedAt: null,
    renewalPushedAt: null,
    renewalAttempts: 0,
    renewalDetail: null,
    ...over,
  });
  const decide = (d: MdmDevice, ms: number, p = policy) => decideIdentityRenewal(d, p, at(ms));

  it("waits until the certificate is old enough, then renews", () => {
    expect(decide(device(), 44 * DAY).action).toBe("none");
    expect(decide(device(), 45 * DAY)).toEqual({ action: "renew", serial: SERIAL });
  });

  it("renews a device whose certificate age is unknown", () => {
    expect(decide(device({ identityIssuedAt: null }), 0)).toEqual({
      action: "renew",
      serial: SERIAL,
    });
  });

  it("leaves alone a device that enrolled against a different address or topic", () => {
    const d = device({
      enrolledBinding: "topic https://mdm.example.test/old https://mdm.example.test/old",
    });
    expect(decide(d, 90 * DAY)).toEqual({
      action: "none",
      reason: "enrolled against a different address or topic",
    });
  });

  it("leaves alone a device whose enrollment address is not on record", () => {
    const unknown = device({ enrolledBinding: null, bindingConfirmed: false });
    expect(decide(unknown, 90 * DAY)).toEqual({
      action: "none",
      reason: "enrollment address not known",
    });
    // Not even the read-only serial query goes to it.
    expect(decide({ ...unknown, serial: null }, 90 * DAY).action).toBe("none");
  });

  it("trusts an assumed address only until the settings name a former one", () => {
    const assumed = device({ bindingConfirmed: false });
    expect(decide(assumed, 90 * DAY).action).toBe("renew");

    const afterChange = { ...policy, formerAddressDeclared: true };
    expect(decide(assumed, 90 * DAY, afterChange)).toEqual({
      action: "none",
      reason: "enrollment address not known",
    });
    // An address recorded as the device enrolled still stands.
    expect(decide(device(), 90 * DAY, afterChange).action).toBe("renew");
  });

  it("asks for the serial first, a bounded number of times a day apart", () => {
    const d = device({ serial: null });
    expect(decide(d, 0)).toEqual({ action: "query-serial" });
    const asked = device({
      serial: null,
      serialQueryAttempts: 1,
      serialQueriedAt: T0.toISOString(),
    });
    expect(decide(asked, 23 * HOUR).action).toBe("none");
    expect(decide(asked, 24 * HOUR).action).toBe("query-serial");
    const exhausted = device({
      serial: null,
      serialQueryAttempts: 3,
      serialQueriedAt: T0.toISOString(),
    });
    expect(decide(exhausted, 30 * DAY).action).toBe("none");
  });

  it("honours the serial list", () => {
    const only = (s: string): IdentityRenewalPolicy => ({ ...policy, onlySerials: new Set([s]) });
    expect(decide(device(), 60 * DAY, only(OTHER_SERIAL)).action).toBe("none");
    expect(decide(device(), 60 * DAY, only(SERIAL)).action).toBe("renew");
    // The serial query is read-only and is what makes the list usable at all.
    expect(decide(device({ serial: null }), 0, only(OTHER_SERIAL)).action).toBe("query-serial");
  });

  it("does not queue a second renewal while one is in flight; it nudges", () => {
    const queued = device({
      renewalStatus: "queued",
      renewalCommandUuid: "CMD",
      renewalRequestedAt: at(50 * DAY).toISOString(),
      renewalPushedAt: at(50 * DAY).toISOString(),
      renewalAttempts: 1,
    });
    expect(decide(queued, 50 * DAY + HOUR).action).toBe("none");
    expect(decide(queued, 50 * DAY + 6 * HOUR).action).toBe("push");
    const nudged = { ...queued, renewalPushedAt: at(50 * DAY + 6 * HOUR).toISOString() };
    expect(decide(nudged, 50 * DAY + 7 * HOUR).action).toBe("none");
  });

  it("queues afresh when a renewal has gone unanswered for a week", () => {
    const queued = device({
      renewalStatus: "queued",
      renewalRequestedAt: at(50 * DAY).toISOString(),
      renewalPushedAt: at(56 * DAY + 23 * HOUR).toISOString(),
      renewalAttempts: 1,
    });
    expect(decide(queued, 57 * DAY).action).toBe("renew");
    // Out of attempts: keep nudging the one already queued, queue no more.
    expect(decide({ ...queued, renewalAttempts: 3 }, 58 * DAY).action).toBe("push");
  });

  it("retries a refused renewal a day after the refusal, not after the request", () => {
    const refused = device({
      renewalStatus: "error",
      renewalRequestedAt: at(50 * DAY).toISOString(),
      // The device answered two days after the command was queued.
      renewalStatusAt: at(52 * DAY).toISOString(),
      renewalAttempts: 1,
    });
    expect(decide(refused, 52 * DAY + 23 * HOUR).action).toBe("none");
    expect(decide(refused, 53 * DAY).action).toBe("renew");
  });

  it("slows to weekly after three failures, for a device still checking in", () => {
    const failedAt = at(52 * DAY).toISOString();
    const spent = device({
      renewalStatus: "error",
      renewalRequestedAt: failedAt,
      renewalStatusAt: failedAt,
      renewalAttempts: 3,
      lastCheckinAt: at(58 * DAY).toISOString(),
    });
    expect(decide(spent, 53 * DAY).action).toBe("none");
    expect(decide(spent, 59 * DAY - HOUR).action).toBe("none");
    expect(decide(spent, 59 * DAY)).toEqual({ action: "renew", serial: SERIAL });
    // Not heard from since the failure: nothing more is queued for it.
    expect(decide({ ...spent, lastCheckinAt: failedAt }, 90 * DAY).action).toBe("none");
  });

  it("waits for the Authenticate after an acknowledgement, then counts it as a failure", () => {
    const acked = device({
      renewalStatus: "acknowledged",
      renewalRequestedAt: at(50 * DAY).toISOString(),
      renewalStatusAt: at(50 * DAY + HOUR).toISOString(),
      renewalAttempts: 1,
    });
    expect(decide(acked, 50 * DAY + HOUR + 60_000)).toEqual({
      action: "none",
      reason: "acknowledged; waiting for the device to authenticate",
    });
    expect(decide(acked, 50 * DAY + 2 * HOUR)).toEqual({
      action: "none",
      reason: "renewal acknowledged without a new certificate; retrying later",
    });
    expect(decide(acked, 51 * DAY + HOUR)).toEqual({ action: "renew", serial: SERIAL });
  });
});

describe("recording check-ins (always on)", () => {
  it("records a new enrollment without sending anything while renewal is off", async () => {
    enroll();
    recordMdmDeviceEvent(parsed(tokenUpdateEvent()), at(1000));
    expect(getMdmDevice(UDID)).toMatchObject({
      udid: UDID,
      serial: SERIAL,
      identityIssuedAt: T0.toISOString(),
      enrolledBinding:
        "com.apple.mgmt.External.abc https://mdm.example.test/mdm https://mdm.example.test/mdm",
      bindingConfirmed: true,
      lastCheckinAt: at(1000).toISOString(),
      renewalStatus: null,
    });
    // A year on, with the feature off: still nothing goes out.
    expect(await renewDeviceIdentityIfDue(UDID, at(365 * DAY))).toMatchObject({ action: "none" });
    expect(await checkIdentityRenewal({ serial: SERIAL }, at(365 * DAY))).toEqual([]);
    expect(calls).toEqual([]);
  });

  it("creates a row for a device first seen mid-life, with no certificate age", () => {
    recordMdmDeviceEvent(parsed(connectEvent()), T0);
    expect(getMdmDevice(UDID)).toMatchObject({
      serial: null,
      identityIssuedAt: null,
      lastCheckinAt: T0.toISOString(),
    });
  });

  it("looks a device up whatever the case of its id", () => {
    enroll();
    expect(getMdmDevice(UDID.toLowerCase())?.serial).toBe(SERIAL);
  });

  it("forgets a device that checks out", () => {
    enroll();
    recordMdmDeviceEvent(parsed(checkOutEvent()), at(DAY));
    expect(getMdmDevice(UDID)).toBeNull();
  });

  it("keeps the serial on record when a later message carries none", () => {
    enroll();
    recordMdmDeviceEvent(parsed(connectEvent()), at(DAY));
    recordMdmDeviceEvent(parsed(authenticateEvent(UDID, null)), at(2 * DAY));
    expect(getMdmDevice(UDID)?.serial).toBe(SERIAL);
  });
});

describe("renewing a device's identity certificate", () => {
  beforeEach(() => turnOn("45"));

  it("sends nothing before the certificate is due", async () => {
    enroll();
    expect(await renewDeviceIdentityIfDue(UDID, at(44 * DAY))).toMatchObject({ action: "none" });
    expect(calls).toEqual([]);
  });

  it("queues one replacement profile for that device, then pushes", async () => {
    enroll();
    const outcome = await renewDeviceIdentityIfDue(UDID, at(46 * DAY));
    expect(outcome.action).toBe("renewal-queued");

    expect(enqueues()).toHaveLength(1);
    const sent = enqueues()[0]!;
    expect(sent.url).toBe(`https://nano.example/v1/enqueue/${UDID}`);
    expect(sent.method).toBe("POST");
    expect(sent.body).toContain("<string>InstallProfile</string>");
    const profile = profileIn(sent.body);
    expect(profile).toContain(`<string>dev.cocore.mdm.enroll.${SERIAL}</string>`);
    expect(profile).toContain("<string>com.apple.security.scep</string>");
    expect(profile).toContain("<string>com.apple.mdm</string>");
    expect(pushes().map((c) => c.url)).toEqual([`https://nano.example/v1/push/${UDID}`]);

    const row = getMdmDevice(UDID)!;
    expect(row.renewalStatus).toBe("queued");
    expect(row.renewalAttempts).toBe(1);
    expect(sent.body).toContain(`<string>${row.renewalCommandUuid}</string>`);
  });

  it("does not queue a second one when triggers arrive together or repeat", async () => {
    enroll();
    await Promise.all([
      renewDeviceIdentityIfDue(UDID, at(46 * DAY)),
      renewDeviceIdentityIfDue(UDID, at(46 * DAY)),
      checkIdentityRenewal({ serial: SERIAL }, at(46 * DAY)),
    ]);
    await renewDeviceIdentityIfDue(UDID, at(46 * DAY + HOUR));
    expect(enqueues()).toHaveLength(1);

    // Six hours on it only nudges the device to collect the queued command.
    const before = pushes().length;
    expect(await renewDeviceIdentityIfDue(UDID, at(46 * DAY + 6 * HOUR))).toEqual({
      action: "pushed",
    });
    expect(enqueues()).toHaveLength(1);
    expect(pushes()).toHaveLength(before + 1);
  });

  it("is done when the device authenticates again: new start date, nothing in flight", async () => {
    enroll();
    await renewDeviceIdentityIfDue(UDID, at(46 * DAY));
    const renewedAt = at(46 * DAY + 60_000);
    recordMdmDeviceEvent(parsed(authenticateEvent()), renewedAt);
    recordMdmDeviceEvent(parsed(tokenUpdateEvent()), renewedAt);

    expect(getMdmDevice(UDID)).toMatchObject({
      identityIssuedAt: renewedAt.toISOString(),
      renewalStatus: null,
      renewalCommandUuid: null,
      renewalAttempts: 0,
    });
    // The clock starts again from the new certificate.
    expect(await renewDeviceIdentityIfDue(UDID, at(46 * DAY + 44 * DAY))).toMatchObject({
      action: "none",
    });
    expect(enqueues()).toHaveLength(1);
    expect((await renewDeviceIdentityIfDue(UDID, at(46 * DAY + 46 * DAY))).action).toBe(
      "renewal-queued",
    );
  });

  it("is not done on the acknowledgement alone: it waits for the Authenticate", async () => {
    enroll();
    await renewDeviceIdentityIfDue(UDID, at(46 * DAY));
    const commandUuid = getMdmDevice(UDID)!.renewalCommandUuid!;
    const ackedAt = at(46 * DAY + 60_000);
    // Devices echo the id back; don't depend on its case.
    recordMdmDeviceEvent(
      parsed(connectEvent({ status: "Acknowledged", commandUuid: commandUuid.toLowerCase() })),
      ackedAt,
    );
    expect(getMdmDevice(UDID)).toMatchObject({
      // Still the old certificate's start, as far as anything has shown.
      identityIssuedAt: T0.toISOString(),
      renewalStatus: "acknowledged",
      renewalStatusAt: ackedAt.toISOString(),
      renewalAttempts: 1,
    });
    // Nothing more is sent while the Authenticate may still be on its way.
    expect(await renewDeviceIdentityIfDue(UDID, at(46 * DAY + 5 * 60_000))).toMatchObject({
      action: "none",
    });
    expect(enqueues()).toHaveLength(1);

    const renewedAt = at(46 * DAY + 6 * 60_000);
    recordMdmDeviceEvent(parsed(authenticateEvent()), renewedAt);
    expect(getMdmDevice(UDID)).toMatchObject({
      identityIssuedAt: renewedAt.toISOString(),
      renewalStatus: null,
      renewalAttempts: 0,
    });
  });

  it("sends the replacement again when no Authenticate follows the acknowledgement", async () => {
    enroll();
    await renewDeviceIdentityIfDue(UDID, at(46 * DAY));
    const commandUuid = getMdmDevice(UDID)!.renewalCommandUuid!;
    recordMdmDeviceEvent(
      parsed(connectEvent({ status: "Acknowledged", commandUuid })),
      at(46 * DAY + 60_000),
    );
    // The device goes on checking in with the certificate it had.
    recordMdmDeviceEvent(parsed(connectEvent()), at(46 * DAY + 12 * HOUR));
    expect((await renewDeviceIdentityIfDue(UDID, at(46 * DAY + 12 * HOUR))).action).toBe("none");

    expect((await renewDeviceIdentityIfDue(UDID, at(47 * DAY + 2 * 60_000))).action).toBe(
      "renewal-queued",
    );
    expect(enqueues()).toHaveLength(2);
    expect(getMdmDevice(UDID)).toMatchObject({
      identityIssuedAt: T0.toISOString(),
      renewalStatus: "queued",
      renewalAttempts: 2,
    });
  });

  it("ignores an acknowledgement of some other command", async () => {
    enroll();
    await renewDeviceIdentityIfDue(UDID, at(46 * DAY));
    recordMdmDeviceEvent(
      parsed(connectEvent({ status: "Acknowledged", commandUuid: "SOME-OTHER-COMMAND" })),
      at(46 * DAY + 60_000),
    );
    expect(getMdmDevice(UDID)).toMatchObject({
      identityIssuedAt: T0.toISOString(),
      renewalStatus: "queued",
    });
  });

  it("backs off when the device refuses, and slows to weekly after three refusals", async () => {
    enroll();
    let now = 46 * DAY;
    for (let attempt = 1; attempt <= 3; attempt++) {
      expect((await renewDeviceIdentityIfDue(UDID, at(now))).action).toBe("renewal-queued");
      recordMdmDeviceEvent(
        parsed(
          connectEvent({
            status: "Error",
            commandUuid: getMdmDevice(UDID)!.renewalCommandUuid!,
            error: "The new profile does not match the installed one",
          }),
        ),
        at(now + 60_000),
      );
      expect(getMdmDevice(UDID)).toMatchObject({
        renewalStatus: "error",
        renewalAttempts: attempt,
        renewalDetail:
          "MCInstallationErrorDomain 4001: The new profile does not match the installed one",
      });
      // Not again within a day of the refusal.
      expect((await renewDeviceIdentityIfDue(UDID, at(now + 12 * HOUR))).action).toBe("none");
      now += DAY + HOUR;
    }
    // Out of daily tries, and not heard from since: nothing more is queued.
    expect((await renewDeviceIdentityIfDue(UDID, at(now + 30 * DAY))).action).toBe("none");
    expect(enqueues()).toHaveLength(3);
    // It checks in again, so it is still there to be renewed: one more try.
    recordMdmDeviceEvent(parsed(connectEvent()), at(now + 30 * DAY));
    expect((await renewDeviceIdentityIfDue(UDID, at(now + 30 * DAY))).action).toBe(
      "renewal-queued",
    );
    expect(enqueues()).toHaveLength(4);

    // A fresh enrollment clears the slate.
    recordMdmDeviceEvent(parsed(authenticateEvent()), at(now + 31 * DAY));
    expect(getMdmDevice(UDID)).toMatchObject({ renewalStatus: null, renewalAttempts: 0 });
  });

  it("records a renewal NanoMDM would not queue, without pushing", async () => {
    enroll();
    enqueueAnswer = { ok: false, status: 500, text: "boom" };
    const outcome = await renewDeviceIdentityIfDue(UDID, at(46 * DAY));
    expect(outcome).toEqual({
      action: "renewal-failed",
      detail: "NanoMDM enqueue failed (500): boom",
    });
    expect(pushes()).toEqual([]);
    expect(getMdmDevice(UDID)).toMatchObject({
      renewalStatus: "error",
      renewalDetail: "NanoMDM enqueue failed (500): boom",
    });
  });

  it("does not spend a device's tries on commands that never reached its queue", async () => {
    enroll();
    enqueueAnswer = { ok: false, status: 500, text: "boom" };
    let now = 46 * DAY;
    for (let outageDay = 0; outageDay < 5; outageDay++) {
      expect((await renewDeviceIdentityIfDue(UDID, at(now))).action).toBe("renewal-failed");
      // One try a day while it lasts.
      expect((await renewDeviceIdentityIfDue(UDID, at(now + 23 * HOUR))).action).toBe("none");
      now += DAY;
    }
    expect(getMdmDevice(UDID)?.renewalAttempts).toBe(0);

    // NanoMDM is back: the device is renewed as if nothing had happened.
    enqueueAnswer = { ok: true, status: 200, text: "" };
    expect((await renewDeviceIdentityIfDue(UDID, at(now))).action).toBe("renewal-queued");
    expect(getMdmDevice(UDID)).toMatchObject({ renewalStatus: "queued", renewalAttempts: 1 });
  });

  it("does not spend the serial-query tries on a query that could not be queued", async () => {
    recordMdmDeviceEvent(parsed(connectEvent()), T0);
    enqueueAnswer = { ok: false, status: 500, text: "boom" };
    for (let outageDay = 0; outageDay < 4; outageDay++) {
      expect((await renewDeviceIdentityIfDue(UDID, at(outageDay * DAY))).action).toBe("none");
    }
    expect(getMdmDevice(UDID)?.serialQueryAttempts).toBe(0);

    enqueueAnswer = { ok: true, status: 200, text: "" };
    expect(await renewDeviceIdentityIfDue(UDID, at(4 * DAY))).toEqual({ action: "serial-queried" });
  });

  it("asks a device it doesn't know the serial of, then renews it on the answer", async () => {
    // Enrolled before this table existed: first seen on an ordinary check-in.
    recordMdmDeviceEvent(parsed(connectEvent()), T0);
    expect(await renewDeviceIdentityIfDue(UDID, T0)).toEqual({ action: "serial-queried" });
    expect(enqueues()).toHaveLength(1);
    const query = enqueues()[0]!.body;
    expect(query).toContain("<string>DeviceInformation</string>");
    expect(query).toContain("<string>SerialNumber</string>");
    expect(query).not.toContain("DeviceAttestationNonce");
    expect(query).not.toContain("InstallProfile");
    // Asked once; not again on the device's next check-in a moment later.
    expect((await renewDeviceIdentityIfDue(UDID, at(1000))).action).toBe("none");
    expect(enqueues()).toHaveLength(1);

    recordMdmDeviceEvent(
      parsed(connectEvent({ status: "Acknowledged", commandUuid: "Q-1", serial: SERIAL })),
      at(2000),
    );
    // Certificate age unknown → due now.
    expect((await renewDeviceIdentityIfDue(UDID, at(3000))).action).toBe("renewal-queued");
    expect(profileIn(enqueues()[1]!.body)).toContain(`dev.cocore.mdm.enroll.${SERIAL}`);
  });

  it("only replaces the profile of listed serials when a list is set", async () => {
    process.env["COCORE_MDM_IDENTITY_RENEW_ONLY"] = OTHER_SERIAL;
    enroll();
    expect(await renewDeviceIdentityIfDue(UDID, at(60 * DAY))).toMatchObject({ action: "none" });
    expect(calls).toEqual([]);

    process.env["COCORE_MDM_IDENTITY_RENEW_ONLY"] = `${OTHER_SERIAL},${SERIAL}`;
    expect((await renewDeviceIdentityIfDue(UDID, at(60 * DAY))).action).toBe("renewal-queued");
  });

  it("leaves a device alone once the configured address differs from its enrollment", async () => {
    enroll();
    process.env["COCORE_MDM_SERVER_URL"] = "https://mdm.example.test/mdm-v2";
    expect(await renewDeviceIdentityIfDue(UDID, at(60 * DAY))).toMatchObject({
      action: "none",
      reason: "enrolled against a different address or topic",
    });
    expect(calls).toEqual([]);
  });

  it("finds the device by the serial its agent knows it by", async () => {
    enroll();
    expect(await checkIdentityRenewal({ serial: SERIAL.toLowerCase() }, at(46 * DAY))).toEqual([
      { action: "renewal-queued", commandUuid: getMdmDevice(UDID)!.renewalCommandUuid },
    ]);
    expect(await checkIdentityRenewal({ serial: OTHER_SERIAL }, at(46 * DAY))).toEqual([]);
  });

  it("does nothing for a device that has never checked in, or without NanoMDM's API", async () => {
    expect(await renewDeviceIdentityIfDue(UDID, at(60 * DAY))).toMatchObject({ action: "none" });
    enroll();
    delete process.env["COCORE_NANOMDM_API_KEY"];
    expect(await renewDeviceIdentityIfDue(UDID, at(60 * DAY))).toMatchObject({ action: "none" });
    expect(calls).toEqual([]);
    expect(getMdmDevice(UDID)?.renewalStatus).toBeNull();
  });
});

// A replacement profile has to name the address the device enrolled at. The
// configured address may change while devices stay enrolled at the earlier one,
// so what matters is the address on the device's row, and that it is never
// refreshed from the settings.
describe("the address a device enrolled at", () => {
  beforeEach(() => turnOn("45"));

  it("is the one in force when the device is first heard from mid-life, as an assumption", async () => {
    firstHeardFromMidLife();
    expect(getMdmDevice(UDID)).toMatchObject({
      enrolledBinding: bindingAt(ADDRESS),
      bindingConfirmed: false,
    });
    // With no sign of any other address, that is enough to renew on.
    expect((await renewDeviceIdentityIfDue(UDID, at(HOUR))).action).toBe("renewal-queued");
    expect(profileIn(enqueues()[0]!.body)).toContain(`<string>${ADDRESS}</string>`);
  });

  it("is recorded by a TokenUpdate too, when that is the first thing heard", () => {
    recordMdmDeviceEvent(parsed(tokenUpdateEvent()), T0);
    expect(getMdmDevice(UDID)).toMatchObject({
      enrolledBinding: bindingAt(ADDRESS),
      bindingConfirmed: false,
    });
  });

  it("stays what it was when the configured address changes between two checks", async () => {
    // Heard from, and checked, while the earlier address is the configured
    // one. The trial list keeps this first check from sending anything.
    setAddress(EARLIER_ADDRESS);
    firstHeardFromMidLife();
    process.env["COCORE_MDM_IDENTITY_RENEW_ONLY"] = OTHER_SERIAL;
    expect(await renewDeviceIdentityIfDue(UDID, at(HOUR))).toMatchObject({
      action: "none",
      reason: "not in COCORE_MDM_IDENTITY_RENEW_ONLY",
    });
    delete process.env["COCORE_MDM_IDENTITY_RENEW_ONLY"];

    // The address changes. Nothing else about the device does: its
    // certificate is still due and it keeps checking in.
    setAddress(ADDRESS);
    const skipped = { action: "none", reason: "enrolled against a different address or topic" };
    expect(await renewDeviceIdentityIfDue(UDID, at(DAY))).toEqual(skipped);
    recordMdmDeviceEvent(parsed(connectEvent()), at(2 * DAY));
    recordMdmDeviceEvent(parsed(tokenUpdateEvent()), at(2 * DAY));
    expect(await renewDeviceIdentityIfDue(UDID, at(3 * DAY))).toEqual(skipped);
    expect(await checkIdentityRenewal({ serial: SERIAL }, at(200 * DAY))).toEqual([skipped]);

    expect(getMdmDevice(UDID)!.enrolledBinding).toBe(bindingAt(EARLIER_ADDRESS));
    expect(calls).toEqual([]);
  });

  it("stays what it was for an enrolled device too, and nothing is sent after the change", async () => {
    setAddress(EARLIER_ADDRESS);
    enroll();
    changeAddress();
    recordMdmDeviceEvent(parsed(connectEvent()), at(DAY));
    expect(await renewDeviceIdentityIfDue(UDID, at(60 * DAY))).toMatchObject({
      action: "none",
      reason: "enrolled against a different address or topic",
    });
    expect(getMdmDevice(UDID)).toMatchObject({
      enrolledBinding: bindingAt(EARLIER_ADDRESS),
      bindingConfirmed: true,
    });
    expect(calls).toEqual([]);
  });

  it("is left unknown for a device first heard from once a former address is declared", async () => {
    changeAddress();
    recordMdmDeviceEvent(parsed(connectEvent()), T0);
    expect(getMdmDevice(UDID)).toMatchObject({ enrolledBinding: null, bindingConfirmed: false });

    const skipped = { action: "none", reason: "enrollment address not known" };
    expect(await renewDeviceIdentityIfDue(UDID, at(HOUR))).toEqual(skipped);
    // Later check-ins do not turn the unknown into a guess…
    recordMdmDeviceEvent(parsed(connectEvent({ serial: SERIAL })), at(DAY));
    expect(await renewDeviceIdentityIfDue(UDID, at(200 * DAY))).toEqual(skipped);
    expect(getMdmDevice(UDID)!.enrolledBinding).toBeNull();
    // …and nothing was sent, not even the serial query.
    expect(calls).toEqual([]);
  });

  it("is not taken on trust if it was assumed before the former address was declared", async () => {
    // The address has already changed but the settings do not say so yet, so
    // a device still enrolled at the earlier one is taken to be at this one.
    firstHeardFromMidLife();
    expect(getMdmDevice(UDID)!.enrolledBinding).toBe(bindingAt(ADDRESS));

    // Once they do say so, that guess no longer counts.
    process.env["COCORE_MDM_FORMER_HOSTS"] = EARLIER_HOST;
    expect(await renewDeviceIdentityIfDue(UDID, at(HOUR))).toEqual({
      action: "none",
      reason: "enrollment address not known",
    });
    expect(calls).toEqual([]);

    // Enrolling again settles it: that profile named the configured address.
    recordMdmDeviceEvent(parsed(authenticateEvent()), at(DAY));
    expect(getMdmDevice(UDID)).toMatchObject({
      enrolledBinding: bindingAt(ADDRESS),
      bindingConfirmed: true,
    });
    expect((await renewDeviceIdentityIfDue(UDID, at(DAY + 46 * DAY))).action).toBe(
      "renewal-queued",
    );
  });

  it("is kept when a replacement queued before the change lands after it", async () => {
    setAddress(EARLIER_ADDRESS);
    enroll();
    await renewDeviceIdentityIfDue(UDID, at(46 * DAY));
    expect(profileIn(enqueues()[0]!.body)).toContain(`<string>${EARLIER_ADDRESS}</string>`);

    changeAddress();
    // No nudge and no fresh command while it waits to be collected.
    expect(await renewDeviceIdentityIfDue(UDID, at(46 * DAY + 8 * DAY))).toMatchObject({
      action: "none",
      reason: "enrolled against a different address or topic",
    });
    // The device collects the replacement, which named the earlier address,
    // and authenticates.
    recordMdmDeviceEvent(parsed(authenticateEvent()), at(60 * DAY));
    expect(getMdmDevice(UDID)).toMatchObject({
      enrolledBinding: bindingAt(EARLIER_ADDRESS),
      bindingConfirmed: true,
      identityIssuedAt: at(60 * DAY).toISOString(),
      renewalStatus: null,
    });

    expect(await renewDeviceIdentityIfDue(UDID, at(60 * DAY + 46 * DAY))).toMatchObject({
      action: "none",
      reason: "enrolled against a different address or topic",
    });
    expect(enqueues()).toHaveLength(1);
    expect(pushes()).toHaveLength(1);
  });

  it("is kept when the acknowledgement arrives before the Authenticate", async () => {
    setAddress(EARLIER_ADDRESS);
    enroll();
    await renewDeviceIdentityIfDue(UDID, at(46 * DAY));
    const commandUuid = getMdmDevice(UDID)!.renewalCommandUuid!;

    changeAddress();
    const landed = at(60 * DAY);
    recordMdmDeviceEvent(parsed(connectEvent({ status: "Acknowledged", commandUuid })), landed);
    // However long the Authenticate takes to follow.
    recordMdmDeviceEvent(parsed(authenticateEvent()), new Date(landed.getTime() + 2 * HOUR));

    expect(getMdmDevice(UDID)).toMatchObject({
      enrolledBinding: bindingAt(EARLIER_ADDRESS),
      bindingConfirmed: true,
      renewalStatus: null,
    });
  });

  it("confirms an assumed address when a replacement naming it lands", async () => {
    firstHeardFromMidLife();
    await renewDeviceIdentityIfDue(UDID, at(HOUR));
    recordMdmDeviceEvent(parsed(authenticateEvent()), at(2 * HOUR));
    expect(getMdmDevice(UDID)).toMatchObject({
      enrolledBinding: bindingAt(ADDRESS),
      bindingConfirmed: true,
    });
  });

  it("becomes the configured one when the Mac enrolls again after the change", async () => {
    setAddress(EARLIER_ADDRESS);
    enroll();
    changeAddress();

    // The owner removes the profile and enrolls again. Whether or not the
    // check-out reaches us, the new enrollment's profile named this address.
    recordMdmDeviceEvent(parsed(authenticateEvent()), at(30 * DAY));
    expect(getMdmDevice(UDID)).toMatchObject({
      enrolledBinding: bindingAt(ADDRESS),
      bindingConfirmed: true,
    });

    expect((await renewDeviceIdentityIfDue(UDID, at(30 * DAY + 46 * DAY))).action).toBe(
      "renewal-queued",
    );
    expect(profileIn(enqueues()[0]!.body)).toContain(`<string>${ADDRESS}</string>`);
    expect(profileIn(enqueues()[0]!.body)).not.toContain(EARLIER_HOST);
  });
});

describe("after a device authenticates, its next attestation request queues a new command", () => {
  const KEY = Buffer.alloc(64, 7).toString("base64");

  it("ends the same-key window, because NanoMDM emptied the device's queue", async () => {
    // The agent asked a moment ago; a repeat for the same key only re-pushes.
    putExpectedAttestationKey(SERIAL, KEY, new Date().toISOString());
    await requestDeviceInformationAttestation(SERIAL, UDID, KEY);
    expect(enqueues()).toHaveLength(0);
    expect(pushes()).toHaveLength(1);

    // The Mac re-enrolls (or takes a renewal): its queued command is gone.
    recordMdmDeviceEvent(parsed(authenticateEvent()), new Date());
    // The key we expect is kept, so a stale capture is still discarded.
    expect(getExpectedAttestation(SERIAL)?.pubkey).toBe(KEY);

    await requestDeviceInformationAttestation(SERIAL, UDID, KEY);
    expect(enqueues()).toHaveLength(1);
    expect(enqueues()[0]!.body).toContain("DeviceAttestationNonce");
  });
});

describe("buildSerialQueryCommand", () => {
  it("is a DeviceInformation query for the serial and nothing else", () => {
    const xml = buildSerialQueryCommand("CMD-9");
    expect(xml).toContain("<string>CMD-9</string>");
    expect(xml.match(/<string>[^<]*<\/string>/g)).toEqual([
      "<string>CMD-9</string>",
      "<string>DeviceInformation</string>",
      "<string>SerialNumber</string>",
    ]);
  });
});
