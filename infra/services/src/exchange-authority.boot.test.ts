// Boots the real services process (src/main.ts) against a stand-in PDS and
// console, once per kind of environment, with the SAME exchange credentials
// in every one. That is what a cloned environment looks like: identical
// variables, different environment name.
//
// The stand-in records every request it receives. The publish environment
// must reach it (it logs in and publishes its policy and attestation); every
// other environment must not send it a single request, and must refuse to
// sign.

import { spawn, type ChildProcess } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "vitest";

const SERVICES_DIR = fileURLToPath(new URL("..", import.meta.url));

const EXCHANGE_DID = "did:plc:exchangeundertest";
const APP_PASSWORD = "test-app-password-0000";
const API_KEY = "test-exchange-api-key-0000";
const INTERNAL_KEY = "test-internal-key-0000";
const PRIVATE_JWK = JSON.stringify(
  generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" }),
);
const PRIVATE_SCALAR = (JSON.parse(PRIVATE_JWK) as { d: string }).d;

interface Capture {
  url: string;
  requests: string[];
  close: () => Promise<void>;
}

/** A stand-in for both the exchange's PDS and the console proxy. Accepts the
 *  login and every record write, and remembers what it was asked. */
async function startCapture(): Promise<Capture> {
  const requests: string[] = [];
  let n = 0;
  const server: Server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const path = (req.url ?? "").split("?")[0] ?? "";
      let collection = "";
      try {
        collection = (JSON.parse(body) as { collection?: string }).collection ?? "";
      } catch {
        // not JSON: nothing to add
      }
      requests.push(`${req.method} ${path}${collection ? ` ${collection}` : ""}`);
      res.setHeader("content-type", "application/json");
      if (path.endsWith("com.atproto.server.createSession")) {
        res.end(JSON.stringify({ accessJwt: "access", refreshJwt: "refresh", did: EXCHANGE_DID }));
        return;
      }
      n += 1;
      res.end(
        JSON.stringify({
          uri: `at://${EXCHANGE_DID}/${collection || "x"}/rec${n}`,
          cid: `cid${n}`,
        }),
      );
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

interface Booted {
  bridge: string;
  log: () => string;
}

const running: ChildProcess[] = [];
const captures: Capture[] = [];

/** Start src/main.ts with the exchange credentials set and the given
 *  environment-name variables, and wait until the bridge is listening. The
 *  child gets a clean environment so nothing from the machine running the
 *  tests (a developer's shell, a CI runner on a hosting platform) leaks in. */
async function boot(capture: Capture, environment: Record<string, string>): Promise<Booted> {
  const bridgePort = await freePort();
  const appviewPort = await freePort();
  const child = spawn(process.execPath, ["--experimental-strip-types", "src/main.ts"], {
    cwd: SERVICES_DIR,
    env: {
      PATH: process.env["PATH"] ?? "",
      HOME: process.env["HOME"] ?? "",
      COCORE_BRIDGE_PORT: String(bridgePort),
      COCORE_APPVIEW_PORT: String(appviewPort),
      COCORE_RELAY_URL: "off",
      COCORE_AUTORESPOND: "0",
      COCORE_PATRONAGE_AUTO: "0",
      COCORE_RECONCILE_INTERVAL_SECONDS: "0",
      COCORE_INTERNAL_API_KEY: INTERNAL_KEY,
      COCORE_EXCHANGE_DID: EXCHANGE_DID,
      COCORE_EXCHANGE_APP_PASSWORD: APP_PASSWORD,
      COCORE_EXCHANGE_API_KEY: API_KEY,
      COCORE_EXCHANGE_PRIVATE_KEY_JWK: PRIVATE_JWK,
      COCORE_EXCHANGE_PDS_URL: capture.url,
      COCORE_EXCHANGE_API_BASE: capture.url,
      ...environment,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  running.push(child);
  let log = "";
  const ready = `bridge: listening on :${bridgePort}`;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`services did not start within 45s. Log:\n${log}`)),
      45_000,
    );
    const onData = (chunk: Buffer) => {
      log += chunk.toString("utf8");
      if (log.includes(ready)) {
        clearTimeout(timer);
        resolve();
      }
    };
    child.stdout?.on("data", onData);
    child.stderr?.on("data", onData);
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`services exited with code ${code} before listening. Log:\n${log}`));
    });
  });
  return { bridge: `http://127.0.0.1:${bridgePort}`, log: () => log };
}

function signTerms(bridge: string): Promise<Response> {
  return fetch(`${bridge}/xrpc/dev.cocore.exchange.signTermsAcceptance`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${INTERNAL_KEY}` },
    body: JSON.stringify({
      policyUri: `at://${EXCHANGE_DID}/dev.cocore.compute.exchangePolicy/p1`,
      policyCid: "cid-p1",
      termsVersion: "v-test",
      termsUri: "https://example.test/terms",
    }),
  });
}

/** First balance read for a DID mints its grant, and a process holding the
 *  console API key publishes a tokenGrant record for it. */
async function firstBalanceRead(bridge: string): Promise<void> {
  const r = await fetch(`${bridge}/xrpc/dev.cocore.exchange.getBalance?did=did:plc:newmember`);
  expect(r.status).toBe(200);
  // The grant record is published without being awaited; give it time to land.
  await new Promise((resolve) => setTimeout(resolve, 500));
}

afterEach(async () => {
  for (const child of running.splice(0)) child.kill("SIGKILL");
  for (const capture of captures.splice(0)) await capture.close();
});

describe("services boot: who may act as the exchange", () => {
  it("the publish environment logs in, publishes its records and signs", async () => {
    const capture = await startCapture();
    captures.push(capture);
    const svc = await boot(capture, { RAILWAY_ENVIRONMENT_NAME: "production" });

    expect(svc.log()).toContain('environment "production" is the publish environment');
    expect(capture.requests).toContain("POST /xrpc/com.atproto.server.createSession");
    expect(capture.requests).toContain(
      "POST /xrpc/com.atproto.repo.createRecord dev.cocore.compute.exchangePolicy",
    );
    expect(capture.requests).toContain(
      "POST /xrpc/com.atproto.repo.createRecord dev.cocore.compute.exchangeAttestation",
    );

    const signed = await signTerms(svc.bridge);
    expect(signed.status).toBe(200);
    expect(typeof ((await signed.json()) as { record: { sig?: string } }).record.sig).toBe(
      "string",
    );

    await firstBalanceRead(svc.bridge);
    expect(capture.requests).toContain("POST /api/pds/createRecord dev.cocore.account.tokenGrant");
  }, 60_000);

  for (const [label, environment] of [
    ["a pull-request clone of production", { RAILWAY_ENVIRONMENT_NAME: "cocore-pr-123" }],
    [
      "a clone that also copied production's opt-in variables",
      {
        RAILWAY_ENVIRONMENT_NAME: "cocore-pr-123",
        COCORE_ENVIRONMENT: "production",
        COCORE_EXCHANGE_PUBLISH_ENVIRONMENT: "production",
      },
    ],
    ["a second long-lived environment", { RAILWAY_ENVIRONMENT_NAME: "dev" }],
    ["an environment with no name", {}],
  ] as Array<[string, Record<string, string>]>) {
    it(`${label} sends nothing to the exchange's PDS or console and will not sign`, async () => {
      const capture = await startCapture();
      captures.push(capture);
      const svc = await boot(capture, environment);

      expect(svc.log()).toContain("exchange: PUBLISHING DISABLED");
      expect(svc.log()).toContain("COCORE_EXCHANGE_APP_PASSWORD");
      expect(svc.log()).not.toContain("app-password session enabled");
      expect(svc.log()).not.toContain("exchange: bootstrapped");

      const signed = await signTerms(svc.bridge);
      expect(signed.status).toBe(503);

      await firstBalanceRead(svc.bridge);
      expect(capture.requests).toEqual([]);

      // The log names the withheld credentials. It never carries a value.
      expect(svc.log()).not.toContain(APP_PASSWORD);
      expect(svc.log()).not.toContain(API_KEY);
      expect(svc.log()).not.toContain(PRIVATE_SCALAR);
    }, 60_000);
  }
});
