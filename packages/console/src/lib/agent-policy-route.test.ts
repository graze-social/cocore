// Handler-level contract test for `GET /agent/policy`. The host parsing is
// covered in mdm-policy-hosts.test.ts; here we drive the route's own handler
// so the wire shape the Mac app decodes is pinned: the original three fields
// keep their meaning, and the two device-management fields are present,
// additive, and carry hostnames only.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const releases = vi.hoisted(() => ({ latest: "v1.2.3", fail: false }));

vi.mock("@/lib/github-releases.server.ts", () => ({
  latestTag: async () => {
    if (releases.fail) throw new Error("release lookup down");
    return releases.latest;
  },
}));

import { Route } from "@/routes/agent.policy.ts";

const ENV_KEYS = [
  "COCORE_MIN_AGENT_VERSION",
  "COCORE_AGENT_NOTICE",
  "COCORE_MDM_SERVER_URL",
  "COCORE_MDM_FORMER_HOSTS",
] as const;

async function getPolicy(): Promise<{ response: Response; body: Record<string, unknown> }> {
  const handlers = (Route.options as { server?: { handlers?: Record<string, unknown> } }).server
    ?.handlers;
  const get = handlers?.["GET"] as (() => Promise<Response>) | undefined;
  if (!get) throw new Error("GET /agent/policy handler not found on the route");
  const response = await get();
  return { response, body: (await response.json()) as Record<string, unknown> };
}

describe("GET /agent/policy", () => {
  const saved: Record<string, string | undefined> = {};

  beforeEach(() => {
    for (const key of ENV_KEYS) {
      saved[key] = process.env[key];
      delete process.env[key];
    }
    releases.latest = "v1.2.3";
    releases.fail = false;
  });

  afterEach(() => {
    for (const key of ENV_KEYS) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  });

  it("keeps the original fields and adds empty device-management fields when unset", async () => {
    const { response, body } = await getPolicy();
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("application/json");
    expect(body).toEqual({
      latest: "v1.2.3",
      minSupported: "0.0.0",
      notice: null,
      mdmHost: null,
      mdmFormerHosts: [],
    });
  });

  it("publishes the current and former management hosts as bare hostnames", async () => {
    process.env["COCORE_MIN_AGENT_VERSION"] = "0.9.0";
    process.env["COCORE_AGENT_NOTICE"] = "heads up";
    process.env["COCORE_MDM_SERVER_URL"] = "https://user:s3cret@MDM.example.test:8443/mdm?k=v";
    process.env["COCORE_MDM_FORMER_HOSTS"] =
      "old-one.example.test, https://old-two.example.test/mdm";
    const { body } = await getPolicy();
    expect(body).toEqual({
      latest: "v1.2.3",
      minSupported: "0.9.0",
      notice: "heads up",
      mdmHost: "mdm.example.test",
      mdmFormerHosts: ["old-one.example.test", "old-two.example.test"],
    });
    // Nothing but hostnames leaves the server: no scheme, credentials, port,
    // path or query from the settings.
    const wire = JSON.stringify(body);
    for (const leak of ["s3cret", "user:", "8443", "/mdm", "k=v", "https"]) {
      expect(wire).not.toContain(leak);
    }
  });

  it("still answers, with the device-management fields, when the release lookup fails", async () => {
    releases.fail = true;
    process.env["COCORE_MDM_SERVER_URL"] = "https://mdm.example.test/mdm";
    const { response, body } = await getPolicy();
    expect(response.status).toBe(200);
    expect(body).toMatchObject({ latest: "", mdmHost: "mdm.example.test", mdmFormerHosts: [] });
  });
});
