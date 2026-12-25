// Handler-level tests for the three device-management routes that feed
// identity-certificate renewal (see mdm-identity-renewal.server.test.ts for
// the logic itself). These pin the wiring:
//
//   - the NanoMDM webhook records every device check-in AND still captures
//     attestations exactly as before;
//   - the agent's daily chain read and its attestation request are the moments
//     a due renewal goes out, without changing what those routes answer;
//   - with renewal off (the default) none of them sends a device anything new.
//
// Real SQLite (a temp file), stubbed fetch standing in for NanoMDM's API.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api-keys.server.ts", () => ({
  resolveBearerKey: (presented: string) =>
    presented === "cocore_test_key" ? { id: "k1", did: "did:plc:test", name: "test" } : null,
}));

import { _resetConsoleDbCache } from "@/lib/console-db.server.ts";
import { getAttestationChain } from "@/lib/mdm-chain-store.server.ts";
import { getMdmDevice } from "@/lib/mdm-device-store.server.ts";
import {
  parseNanomdmDeviceEvent,
  recordMdmDeviceEvent,
} from "@/lib/mdm-identity-renewal.server.ts";
import { Route as ChainRoute } from "@/routes/api/agent.mdm.attestation-chain.ts";
import { Route as WebhookRoute } from "@/routes/api/agent.mdm.nanomdm-webhook.ts";
import { Route as RequestRoute } from "@/routes/api/agent.mdm.request-attestation.ts";

const SERIAL = "H2WHW38LQ6NV";
const UDID = "A1B2C3D4-1111-2222-3333-444455556666";
const DAY = 24 * 60 * 60_000;
const KEY = Buffer.alloc(64, 9).toString("base64");
const BASE = "http://localhost/api/agent/mdm";

type Handler = (ctx: { request: Request }) => Promise<Response>;

function handler(route: unknown, method: "GET" | "POST"): Handler {
  const found = (route as { options: { server?: { handlers?: Record<string, unknown> } } }).options
    .server?.handlers?.[method];
  if (typeof found !== "function") throw new Error(`${method} handler not found on the route`);
  return found as Handler;
}

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const plist = (inner: string) => `<plist version="1.0"><dict>${inner}</dict></plist>`;
const ids = { id: UDID, type: "Device" };

const authenticate = {
  topic: "mdm.Authenticate",
  checkin_event: {
    ids,
    udid: UDID,
    raw_payload: b64(
      plist(
        `<key>MessageType</key><string>Authenticate</string>` +
          `<key>SerialNumber</key><string>${SERIAL}</string><key>UDID</key><string>${UDID}</string>`,
      ),
    ),
  },
};
const idle = {
  topic: "mdm.Connect",
  acknowledge_event: {
    ids,
    udid: UDID,
    status: "Idle",
    raw_payload: b64(plist(`<key>Status</key><string>Idle</string>`)),
  },
};
const attestationResult = {
  topic: "mdm.Connect",
  acknowledge_event: {
    ids,
    udid: UDID,
    status: "Acknowledged",
    command_uuid: "ATTEST-1",
    raw_payload: b64(
      plist(
        `<key>CommandUUID</key><string>ATTEST-1</string>` +
          `<key>QueryResponses</key><dict>` +
          `<key>DevicePropertiesAttestation</key><array><data>QUFB</data><data>QkJC</data></array>` +
          `<key>SerialNumber</key><string>${SERIAL}</string></dict>` +
          `<key>Status</key><string>Acknowledged</string>`,
      ),
    ),
  },
};

function postWebhook(body: unknown, key = "whk"): Promise<Response> {
  return handler(
    WebhookRoute,
    "POST",
  )({
    request: new Request(`${BASE}/nanomdm-webhook?key=${key}`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  });
}

const agentHeaders = { authorization: "Bearer cocore_test_key" };

const ENV_KEYS = [
  "COCORE_CONSOLE_DB",
  "COCORE_MDM_SCEP_URL",
  "COCORE_MDM_SCEP_CHALLENGE",
  "COCORE_MDM_SERVER_URL",
  "COCORE_MDM_CHECKIN_URL",
  "COCORE_MDM_TOPIC",
  "COCORE_MDM_ROOT_CA_PEM",
  "COCORE_MDM_INTERMEDIATE_CA_PEM",
  "COCORE_MDM_ACME_URL",
  "COCORE_MDM_CHAIN_STORE_URL",
  "COCORE_MDM_WEBHOOK_DEBUG",
  "COCORE_NANOMDM_URL",
  "COCORE_NANOMDM_API_KEY",
  "COCORE_NANOMDM_WEBHOOK_KEY",
  "COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS",
  "COCORE_MDM_IDENTITY_RENEW_ONLY",
  "COCORE_MDM_FORMER_HOSTS",
] as const;

const saved: Record<string, string | undefined> = {};
let tmpDir: string;
let bodies: string[];

const enqueued = () => bodies.filter((b) => b.length > 0);
const settle = () => new Promise((resolve) => setTimeout(resolve, 30));

/** Put the device on record as enrolled `daysAgo` days ago. */
function enrolled(daysAgo: number): void {
  const event = parseNanomdmDeviceEvent(authenticate);
  if (!event) throw new Error("fixture did not parse");
  recordMdmDeviceEvent(event, new Date(Date.now() - daysAgo * DAY));
}

beforeEach(() => {
  for (const k of ENV_KEYS) {
    saved[k] = process.env[k];
    delete process.env[k];
  }
  tmpDir = mkdtempSync(join(tmpdir(), "cocore-mdm-routes-test-"));
  process.env["COCORE_CONSOLE_DB"] = join(tmpDir, "console.sqlite");
  _resetConsoleDbCache();
  process.env["COCORE_MDM_SCEP_URL"] = "https://ca.example.test/scep/cocore-scep";
  process.env["COCORE_MDM_SCEP_CHALLENGE"] = "test-challenge";
  process.env["COCORE_MDM_SERVER_URL"] = "https://mdm.example.test/mdm";
  process.env["COCORE_MDM_TOPIC"] = "com.apple.mgmt.External.abc";
  process.env["COCORE_MDM_ROOT_CA_PEM"] =
    "-----BEGIN CERTIFICATE-----\nQUJDREVG\n-----END CERTIFICATE-----";
  process.env["COCORE_NANOMDM_URL"] = "https://nano.example";
  process.env["COCORE_NANOMDM_API_KEY"] = "k";
  process.env["COCORE_NANOMDM_WEBHOOK_KEY"] = "whk";

  bodies = [];
  vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => {
    if (String(url).includes("/v1/enqueue/")) bodies.push(init?.body ?? "");
    return { ok: true, status: 200, text: async () => "" } as Response;
  });
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(async () => {
  await settle(); // let any background check finish before the database goes
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  _resetConsoleDbCache();
  rmSync(tmpDir, { recursive: true, force: true });
  for (const k of ENV_KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

describe("POST /api/agent/mdm/nanomdm-webhook", () => {
  it("refuses an unauthenticated post and records nothing", async () => {
    const res = await postWebhook(authenticate, "wrong");
    expect(res.status).toBe(401);
    expect(getMdmDevice(UDID)).toBeNull();
  });

  it("records a device's Authenticate and answers as it always has", async () => {
    const res = await postWebhook(authenticate);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, captured: false });
    const row = getMdmDevice(UDID);
    expect(row?.serial).toBe(SERIAL);
    expect(row?.identityIssuedAt).toBeTruthy();
  });

  it("still captures an attestation result, and notes the check-in too", async () => {
    const res = await postWebhook(attestationResult);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, captured: true, serial: SERIAL, certs: 2 });
    expect(getAttestationChain(SERIAL)?.chain).toEqual(["QUFB", "QkJC"]);
    expect(getMdmDevice(UDID)).toMatchObject({ serial: SERIAL, identityIssuedAt: null });
  });

  it("sends a device nothing while renewal is off, however old its certificate", async () => {
    enrolled(400);
    expect((await postWebhook(idle)).status).toBe(200);
    await settle();
    expect(enqueued()).toEqual([]);
  });

  it("queues a due renewal after a check-in, once", async () => {
    process.env["COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"] = "45";
    enrolled(46);
    const res = await postWebhook(idle);
    expect(await res.json()).toEqual({ ok: true, captured: false });
    await vi.waitFor(() => expect(enqueued()).toHaveLength(1));
    expect(enqueued()[0]).toContain("<string>InstallProfile</string>");

    await postWebhook(idle);
    await settle();
    expect(enqueued()).toHaveLength(1);
  });

  it("does not act on the Authenticate that a renewal itself produces", async () => {
    process.env["COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"] = "45";
    enrolled(46);
    await postWebhook(authenticate);
    await settle();
    expect(enqueued()).toEqual([]);
    // …and the certificate's clock has started again.
    await postWebhook(idle);
    await settle();
    expect(enqueued()).toEqual([]);
  });
});

describe("GET /api/agent/mdm/attestation-chain", () => {
  const get = (serial: string) =>
    handler(
      ChainRoute,
      "GET",
    )({
      request: new Request(`${BASE}/attestation-chain?serial=${serial}`, { headers: agentHeaders }),
    });

  it("answers the same, and is the daily moment a due renewal goes out", async () => {
    process.env["COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"] = "45";
    enrolled(46);
    const res = await get(SERIAL);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      chain: null,
      status: "pending",
      stubbed: true,
      detail: "no chain captured yet",
    });
    await vi.waitFor(() => expect(enqueued()).toHaveLength(1));
    expect(enqueued()[0]).toContain("<string>InstallProfile</string>");
  });

  it("sends nothing while renewal is off, or for a serial with no device on record", async () => {
    enrolled(400);
    await get(SERIAL);
    process.env["COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"] = "45";
    await get("C02ZZ0AAAAAA");
    await settle();
    expect(enqueued()).toEqual([]);
  });

  it("still requires the agent's key", async () => {
    const res = await handler(
      ChainRoute,
      "GET",
    )({ request: new Request(`${BASE}/attestation-chain?serial=${SERIAL}`) });
    expect(res.status).toBe(401);
  });
});

describe("POST /api/agent/mdm/request-attestation", () => {
  const post = () =>
    handler(
      RequestRoute,
      "POST",
    )({
      request: new Request(`${BASE}/request-attestation`, {
        method: "POST",
        headers: agentHeaders,
        body: JSON.stringify({ serial: SERIAL, udid: UDID, publicKey: KEY }),
      }),
    });

  it("queues the attestation first and a due renewal behind it", async () => {
    process.env["COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"] = "45";
    enrolled(46);
    const res = await post();
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ queued: true, status: "queued", stubbed: false });
    await vi.waitFor(() => expect(enqueued()).toHaveLength(2));
    expect(enqueued()[0]).toContain("DeviceAttestationNonce");
    expect(enqueued()[1]).toContain("<string>InstallProfile</string>");
  });

  it("does not create a device record from an agent's say-so", async () => {
    process.env["COCORE_MDM_IDENTITY_RENEW_AFTER_DAYS"] = "45";
    await post();
    await settle();
    expect(getMdmDevice(UDID)).toBeNull();
    expect(enqueued()).toHaveLength(1); // the attestation command only
  });
});
