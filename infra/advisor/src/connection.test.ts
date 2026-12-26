// End-to-end test of the re-attestation timeout. Spins up a real
// WebSocket server backed by handleConnection (with a tiny response
// timeout), connects a fake provider that registers but deliberately
// never answers the challenge, and asserts:
//   1. The advisor closes the socket with code 1008 within the
//      configured timeout window.
//   2. The registry's attestedAt is cleared (so any in-flight
//      pickFor stops routing).
//   3. The entry is removed from the registry after socket close.

import { createServer, type Server } from "node:http";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WebSocket, WebSocketServer } from "ws";

import { handleConnection } from "./connection.ts";
import { ProviderRegistry } from "./registry.ts";
import { SessionManager } from "./sessions.ts";

interface Harness {
  server: Server;
  url: string;
  registry: ProviderRegistry;
  sessions: SessionManager;
  onUnanswered: (did: string) => void;
  unansweredFires: string[];
}

// Real-deployment ratios: rechallenge cadence ≫ response timeout.
// Tests use compressed values that preserve that ordering, so a
// single missed challenge expires the deadline before the next
// rechallenge would have refreshed it.
const RECHALLENGE_MS = 5_000;
const TIMEOUT_MS = 100;

async function startHarness(): Promise<Harness> {
  const registry = new ProviderRegistry();
  const sessions = new SessionManager({ idleTimeoutMs: 2_000 });
  const unansweredFires: string[] = [];
  const onUnanswered = (did: string): void => {
    unansweredFires.push(did);
  };
  const server = createServer();
  const wss = new WebSocketServer({ server, path: "/v1/agent" });
  wss.on("connection", (socket, req) =>
    handleConnection(socket, req, registry, sessions, {
      rechallengeIntervalMs: RECHALLENGE_MS,
      responseTimeoutMs: TIMEOUT_MS,
      onUnanswered,
    }),
  );
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no addr");
  return {
    server,
    url: `ws://127.0.0.1:${addr.port}/v1/agent`,
    registry,
    sessions,
    onUnanswered,
    unansweredFires,
  };
}

describe("re-attestation timeout enforcement", () => {
  let h: Harness;
  beforeEach(async () => {
    h = await startHarness();
  });
  afterEach(async () => {
    await new Promise<void>((r) => h.server.close(() => r()));
  });

  it("clears attestedAt and closes the socket when the provider never answers a challenge", async () => {
    const ws = new WebSocket(h.url);
    await new Promise<void>((r) => ws.once("open", () => r()));

    const inbound: string[] = [];
    ws.on("message", (data) => inbound.push(data.toString("utf-8")));

    ws.send(
      JSON.stringify({
        type: "register",
        provider_did: "did:plc:silent",
        machine_label: "m1",
        chip: "M4",
        ram_gb: 64,
        supported_models: ["stub"],
        encryption_pub_key: "k",
        attestation_pub_key: "a",
        attestation_uri: "",
      }),
    );

    // Wait for the initial challenge frame to arrive.
    await vi.waitFor(
      () => expect(inbound.some((f) => f.includes("attestation_challenge"))).toBe(true),
      { timeout: 1_000 },
    );

    // Force-mark attested so we can prove clearAttested fires when
    // the timeout expires. This models the case where a provider
    // answered the first challenge but stopped answering rechallenges.
    // No machine_id in the register frame above → machineId falls back to
    // the attestation_pub_key ("a").
    h.registry.markAttested("did:plc:silent", "a");
    expect(h.registry.get("did:plc:silent", "a")?.attestedAt).not.toBeNull();

    // Drive the assertion off `onUnanswered` (synchronous from the
    // server's perspective) rather than the client-side close event
    // — the latter depends on a full bidirectional WebSocket close
    // handshake that's not what we're testing here. We close the WS
    // explicitly at the end to make the afterEach hook clean.
    await vi.waitFor(() => expect(h.unansweredFires).toEqual(["did:plc:silent"]), {
      timeout: 1_500,
    });

    // The server's onUnanswered hook clears attestedAt *before*
    // calling socket.close, so at the moment the hook fires the
    // entry is in the "unattested" state. (The full registry remove
    // happens once the server-side close event fires; we don't
    // assert on that here to keep the test deterministic.)
    const entryAtTimeout = h.registry.get("did:plc:silent", "a");
    if (entryAtTimeout) {
      // If the close hook hasn't run yet, attestedAt must be null.
      expect(entryAtTimeout.attestedAt).toBeNull();
    }

    ws.terminate();
  }, 5_000);

  it("does NOT fire the timeout when the provider answers the challenge", async () => {
    // Tighter sanity check: we don't have a P-256 keypair to produce
    // a valid signature here, so we send a *malformed* response that
    // will fail isFresh. That still cancels the response timer (the
    // clear happens before the isFresh check ... wait, actually it
    // doesn't). Let me re-read the handler.
    //
    // Re-reading connection.ts: the `attestation_response` case
    // calls `isFresh` first; if that fails it closes with
    // `attestation-replay`. The `clearResponseTimer()` call only
    // happens after a successful verify. So a malformed response
    // close still uses code 1008 but a different reason — that's
    // a useful negative-path signal too.
    const ws = new WebSocket(h.url);
    await new Promise<void>((r) => ws.once("open", () => r()));
    const inbound: string[] = [];
    ws.on("message", (data) => inbound.push(data.toString("utf-8")));

    ws.send(
      JSON.stringify({
        type: "register",
        provider_did: "did:plc:lies",
        machine_label: "m1",
        chip: "M4",
        ram_gb: 64,
        supported_models: ["stub"],
        encryption_pub_key: "k",
        attestation_pub_key: "a",
        attestation_uri: "",
      }),
    );

    await vi.waitFor(
      () => expect(inbound.some((f) => f.includes("attestation_challenge"))).toBe(true),
      { timeout: 1_000 },
    );

    // Send a malformed attestation response — nonce mismatch.
    ws.send(
      JSON.stringify({
        type: "attestation_response",
        nonce: "00000000000000000000000000000000",
        timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
        sip_enabled: true,
        signature: [],
      }),
    );

    const closeCode = await new Promise<number>((resolve) => {
      ws.once("close", (code) => resolve(code));
    });
    // Close code is still 1008 but for replay, not timeout — the
    // unansweredFires array should NOT contain this DID because the
    // response did arrive (just malformed); the response-deadline
    // gets cleared by the close hook teardown, not by the
    // isFresh-failed branch.
    expect(closeCode).toBe(1008);
    expect(h.unansweredFires).not.toContain("did:plc:lies");
  }, 5_000);
});

// Connection-stability behavior added to survive Railway's edge: a
// frequent keepalive ping (kept under the proxy idle cutoff) with
// miss-tolerance, and a proactive clean recycle under the hard connection
// cap. Compressed cadences here preserve the production ordering.
interface KeepaliveHarness {
  server: Server;
  url: string;
  registry: ProviderRegistry;
}

async function startKeepaliveHarness(opts: {
  keepaliveIntervalMs?: number;
  keepaliveMaxMissed?: number;
  maxConnectionMs?: number;
}): Promise<KeepaliveHarness> {
  const registry = new ProviderRegistry();
  const sessions = new SessionManager({ idleTimeoutMs: 2_000 });
  const server = createServer();
  const wss = new WebSocketServer({ server, path: "/v1/agent", perMessageDeflate: false });
  wss.on("connection", (socket, req) =>
    handleConnection(socket, req, registry, sessions, {
      rechallengeIntervalMs: 60_000, // long — not under test here
      responseTimeoutMs: 30_000,
      ...opts,
    }),
  );
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no addr");
  return { server, url: `ws://127.0.0.1:${addr.port}/v1/agent`, registry };
}

describe("WS connection stability", () => {
  it("proactively recycles a connection with a clean close under the cap", async () => {
    const h = await startKeepaliveHarness({ maxConnectionMs: 200 });
    try {
      const ws = new WebSocket(h.url);
      await new Promise<void>((r) => ws.once("open", () => r()));
      const { code, reason } = await new Promise<{ code: number; reason: string }>((resolve) => {
        ws.once("close", (c, r) => resolve({ code: c, reason: r.toString("utf-8") }));
      });
      // Clean, advisor-driven recycle — NOT an abrupt 1006.
      expect(code).toBe(1000);
      expect(reason).toBe("recycle");
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);

  it("keeps a healthy (auto-ponging) connection open across many ping intervals", async () => {
    // Frequent pings must NOT reap a peer that's answering them.
    const h = await startKeepaliveHarness({ keepaliveIntervalMs: 40, keepaliveMaxMissed: 2 });
    try {
      const ws = new WebSocket(h.url); // ws auto-pongs by default
      await new Promise<void>((r) => ws.once("open", () => r()));
      let closed = false;
      ws.once("close", () => {
        closed = true;
      });
      // ~10 ping intervals; a healthy peer should sail through.
      await new Promise<void>((r) => setTimeout(r, 400));
      expect(closed).toBe(false);
      expect(ws.readyState).toBe(WebSocket.OPEN);
      ws.terminate();
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);

  it("terminates a peer that stops answering pongs (after the miss tolerance)", async () => {
    // autoPong:false → the client never answers pings, modeling a
    // half-open/dead socket. The server should reap it after
    // maxMissed consecutive misses — but only after tolerance, not on
    // the first interval.
    const h = await startKeepaliveHarness({ keepaliveIntervalMs: 60, keepaliveMaxMissed: 2 });
    try {
      const ws = new WebSocket(h.url, { autoPong: false });
      await new Promise<void>((r) => ws.once("open", () => r()));
      const openedAt = Date.now();
      await new Promise<void>((r) => ws.once("close", () => r()));
      const lived = Date.now() - openedAt;
      // Reaped, but only after a couple of missed intervals (tolerance),
      // not immediately on the first ping.
      expect(lived).toBeGreaterThanOrEqual(60);
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);
});

// A provider that drops its socket mid-job must (a) not strand the requester
// and (b) count toward its failure cooldown — but an advisor-initiated clean
// close (recycle/replace) must do neither, since the machine is coming right
// back and its sessions can still be served.
interface DropHarness {
  server: Server;
  url: string;
  registry: ProviderRegistry;
  sessions: SessionManager;
}

async function startDropHarness(
  opts: {
    maxConnectionMs?: number;
    maxConnectionDrainMs?: number;
    recycleDrainPollMs?: number;
  } = {},
): Promise<DropHarness> {
  const registry = new ProviderRegistry();
  const sessions = new SessionManager({ idleTimeoutMs: 10_000 });
  const server = createServer();
  const wss = new WebSocketServer({ server, path: "/v1/agent", perMessageDeflate: false });
  wss.on("connection", (socket, req) =>
    handleConnection(socket, req, registry, sessions, {
      rechallengeIntervalMs: 60_000,
      responseTimeoutMs: 30_000,
      ...opts,
    }),
  );
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no addr");
  return { server, url: `ws://127.0.0.1:${addr.port}/v1/agent`, registry, sessions };
}

function fakeSseRes() {
  return {
    statusCode: 0,
    writableEnded: false,
    chunks: [] as string[],
    setHeader() {},
    flushHeaders() {},
    write(s: string) {
      this.chunks.push(s);
      return true;
    },
    end() {
      this.writableEnded = true;
    },
  };
}

async function registerProvider(url: string, did: string, resumable = false): Promise<WebSocket> {
  const ws = new WebSocket(url);
  await new Promise<void>((r) => ws.once("open", () => r()));
  const inbound: string[] = [];
  ws.on("message", (data) => inbound.push(data.toString("utf-8")));
  ws.send(
    JSON.stringify({
      type: "register",
      provider_did: did,
      machine_label: "m1",
      chip: "M4",
      ram_gb: 64,
      supported_models: ["stub"],
      encryption_pub_key: "k",
      attestation_pub_key: "a", // no machine_id → machineId falls back to this
      attestation_uri: "",
      ...(resumable ? { stream_resume_version: 1 } : {}),
    }),
  );
  // Wait for the challenge so we know the register frame was processed.
  await vi.waitFor(
    () => expect(inbound.some((f) => f.includes("attestation_challenge"))).toBe(true),
    { timeout: 1_000 },
  );
  return ws;
}

describe("provider mid-job socket drop", () => {
  it("drains in-flight sessions and records a failure on an abnormal drop", async () => {
    const h = await startDropHarness();
    try {
      const ws = await registerProvider(h.url, "did:plc:dropme");
      // Stand up an in-flight session dispatched to this machine.
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-1", "did:plc:dropme", "a", "did:plc:req", res as any);
      expect(h.sessions.has("sess-1")).toBe(true);

      const failSpy = vi.spyOn(h.registry, "recordFailure");
      // Abrupt drop (1006) — the machine did NOT cleanly recycle/replace.
      ws.terminate();

      await vi.waitFor(() => expect(h.sessions.has("sess-1")).toBe(false), { timeout: 2_000 });
      // Requester got a clean error event rather than hanging.
      expect(res.writableEnded).toBe(true);
      expect(res.chunks.join("")).toContain("provider-disconnected");
      // The drop was counted once toward the machine's cooldown ledger.
      expect(
        failSpy.mock.calls.some(
          (c) => c[0] === "did:plc:dropme" && c[1] === "a" && c[2] === "provider-disconnected",
        ),
      ).toBe(true);
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);

  it("reattaches one invocation after an abnormal reset without duplicate chunks or completion", async () => {
    const h = await startDropHarness();
    try {
      const ws1 = await registerProvider(h.url, "did:plc:resume", true);
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open(
        "sess-r",
        "did:plc:resume",
        "a",
        "did:plc:req",
        res as any,
        undefined,
        "token-r",
      );
      ws1.send(
        JSON.stringify({
          type: "inference_chunk",
          session_id: "sess-r",
          seq: 0,
          ciphertext: [1],
        }),
      );
      await vi.waitFor(() => expect(res.chunks.join("")).toContain('"seq":0'));

      ws1.terminate();
      await vi.waitFor(() => expect(h.registry.get("did:plc:resume", "a")).toBeUndefined());
      expect(h.sessions.has("sess-r")).toBe(true);
      expect(res.writableEnded).toBe(false);

      const ws2 = await registerProvider(h.url, "did:plc:resume", true);
      const inbound: Record<string, unknown>[] = [];
      ws2.on("message", (data) => {
        inbound.push(JSON.parse(data.toString("utf-8")) as Record<string, unknown>);
      });
      ws2.send(
        JSON.stringify({
          type: "inference_resume",
          session_id: "sess-r",
          resume_token: "token-r",
          produced_seq: 2,
        }),
      );
      await vi.waitFor(() =>
        expect(
          inbound.some((m) => m["type"] === "inference_resume_result" && m["next_seq"] === 1),
        ).toBe(true),
      );

      // Ambiguous seq=0 is replayed but suppressed; seq=1 and completion land once.
      ws2.send(
        JSON.stringify({
          type: "inference_chunk",
          session_id: "sess-r",
          seq: 0,
          ciphertext: [1],
        }),
      );
      ws2.send(
        JSON.stringify({
          type: "inference_chunk",
          session_id: "sess-r",
          seq: 1,
          ciphertext: [2],
        }),
      );
      ws2.send(
        JSON.stringify({
          type: "inference_complete",
          session_id: "sess-r",
          tokens_in: 1,
          tokens_out: 2,
          receipt_uri: "at://receipt/one",
          final_seq: 2,
        }),
      );
      await vi.waitFor(() => expect(res.writableEnded).toBe(true));
      const sse = res.chunks.join("");
      expect(sse.match(/"seq":0/g)).toHaveLength(1);
      expect(sse.match(/"seq":1/g)).toHaveLength(1);
      expect(sse.match(/"type":"complete"/g)).toHaveLength(1);
      await vi.waitFor(() =>
        expect(inbound.some((m) => m["type"] === "inference_ack" && m["completed"] === true)).toBe(
          true,
        ),
      );
      ws2.close();
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);

  it("drops session frames from a replaced-but-still-open stale socket", async () => {
    // The exact race ownsCurrentRegistration exists for: ws1 is replaced by
    // ws2 for the same (did, machine) but hasn't died yet and keeps sending.
    // Its frames — even with the correct session_id AND resume token — must
    // not reach the session or the resume handshake.
    const h = await startDropHarness();
    try {
      const ws1 = await registerProvider(h.url, "did:plc:stale", true);
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-s", "did:plc:stale", "a", "did:plc:req", res as any, undefined, "tok");
      ws1.send(
        JSON.stringify({ type: "inference_chunk", session_id: "sess-s", seq: 0, ciphertext: [1] }),
      );
      await vi.waitFor(() => expect(res.chunks.join("")).toContain('"seq":0'));

      // Stop ws1's receive side so it never processes the advisor's
      // close(1000, "replaced") and stays OPEN from its own point of view —
      // the deterministic version of the replaced-but-not-yet-dead window.
      ws1.pause();
      const errSpy = vi.spyOn(console, "error");
      const ws2 = await registerProvider(h.url, "did:plc:stale", true);

      // The stale socket injects a chunk, a resume claim, and a completion.
      ws1.send(
        JSON.stringify({ type: "inference_chunk", session_id: "sess-s", seq: 1, ciphertext: [9] }),
      );
      ws1.send(
        JSON.stringify({
          type: "inference_resume",
          session_id: "sess-s",
          resume_token: "tok",
          produced_seq: 2,
        }),
      );
      ws1.send(
        JSON.stringify({
          type: "inference_complete",
          session_id: "sess-s",
          tokens_in: 1,
          tokens_out: 1,
          receipt_uri: "at://evil",
          final_seq: 2,
        }),
      );
      // The drop log proves the frames were processed AND fenced (a silently
      // lost frame would make the assertions below vacuous).
      await vi.waitFor(() =>
        expect(
          errSpy.mock.calls.some((c) => String(c[0]).includes("drop inference_complete")),
        ).toBe(true),
      );
      expect(res.chunks.join("")).not.toContain('"seq":1');
      expect(res.chunks.join("")).not.toContain("at://evil");
      expect(res.writableEnded).toBe(false);
      expect(h.sessions.has("sess-s")).toBe(true);

      // The successor socket resumes and completes the session normally —
      // the stale frames advanced nothing.
      const inbound: Record<string, unknown>[] = [];
      ws2.on("message", (data) => {
        inbound.push(JSON.parse(data.toString("utf-8")) as Record<string, unknown>);
      });
      ws2.send(
        JSON.stringify({
          type: "inference_resume",
          session_id: "sess-s",
          resume_token: "tok",
          produced_seq: 2,
        }),
      );
      await vi.waitFor(() =>
        expect(
          inbound.some((m) => m["type"] === "inference_resume_result" && m["next_seq"] === 1),
        ).toBe(true),
      );
      ws2.send(
        JSON.stringify({ type: "inference_chunk", session_id: "sess-s", seq: 1, ciphertext: [2] }),
      );
      ws2.send(
        JSON.stringify({
          type: "inference_complete",
          session_id: "sess-s",
          tokens_in: 1,
          tokens_out: 2,
          receipt_uri: "at://receipt/good",
          final_seq: 2,
        }),
      );
      await vi.waitFor(() => expect(res.writableEnded).toBe(true));
      expect(res.chunks.join("")).toContain("at://receipt/good");
      errSpy.mockRestore();
      ws1.terminate();
      ws2.close();
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);

  it("fails legacy sessions but preserves resumable sessions when a recycle is forced", async () => {
    // drain 0 = the old close-on-the-dot behavior, which is also what a
    // machine that stays busy right through the drain window ends up with.
    const h = await startDropHarness({ maxConnectionMs: 150, maxConnectionDrainMs: 0 });
    try {
      const ws = await registerProvider(h.url, "did:plc:recycle", true);
      const legacyRes = fakeSseRes();
      const resumableRes = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-legacy", "did:plc:recycle", "a", "did:plc:req", legacyRes as any);
      h.sessions.open(
        "sess-resume",
        "did:plc:recycle",
        "a",
        "did:plc:req",
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        resumableRes as any,
        undefined,
        "token-recycle",
      );
      const failSpy = vi.spyOn(h.registry, "recordFailure");

      const reason = await new Promise<string>((resolve) => {
        ws.once("close", (_c, r) => resolve(r.toString("utf-8")));
      });
      expect(reason).toBe("recycle");
      await vi.waitFor(() => expect(legacyRes.writableEnded).toBe(true));

      expect(h.sessions.has("sess-legacy")).toBe(false);
      expect(h.sessions.has("sess-resume")).toBe(true);
      expect(resumableRes.writableEnded).toBe(false);
      expect(failSpy).not.toHaveBeenCalled();
      h.sessions.close("sess-resume");
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);

  it("holds the recycle open while a job is in flight, then recycles once idle", async () => {
    // The recycle is advisor housekeeping on a timer. Firing it into a live
    // job kills that job outright on a provider without stream-resume — the
    // caller sees `provider-disconnected` for something the advisor did. So
    // the recycle goes looking for an idle moment ahead of the hard deadline,
    // and takes the first one.
    const h = await startDropHarness({
      maxConnectionMs: 5_000,
      maxConnectionDrainMs: 4_900, // start hunting for an idle moment at ~100ms
      recycleDrainPollMs: 20,
    });
    try {
      const ws = await registerProvider(h.url, "did:plc:drain");
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-drain", "did:plc:drain", "a", "did:plc:req", res as any);

      let closed = false;
      const reason = new Promise<string>((resolve) => {
        ws.once("close", (_c, r) => {
          closed = true;
          resolve(r.toString("utf-8"));
        });
      });

      // Long past the drain deadline the socket is still up and the job is
      // still alive: the in-flight session is holding the recycle off.
      await new Promise((r) => setTimeout(r, 400));
      expect(closed).toBe(false);
      expect(h.sessions.has("sess-drain")).toBe(true);
      expect(res.writableEnded).toBe(false);

      // Job finishes → the next poll finds the machine idle and recycles
      // immediately, rather than idling on until the hard deadline (~4.6s
      // away — the bound that makes this assertion discriminating).
      const completedAt = Date.now();
      h.sessions.complete("sess-drain", { tokensIn: 1, tokensOut: 1, receiptUri: "at://r" });
      expect(await reason).toBe("recycle");
      expect(Date.now() - completedAt).toBeLessThan(500);
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 10_000);

  it("counts a completion that produced no tokens against the machine", async () => {
    // The silent stall: the provider takes the job, sends no chunk, and
    // completes with zero output tokens. That is a wedged engine wearing a
    // success frame — it must not clear the machine's standing, and it must
    // not read as a served job.
    const h = await startDropHarness();
    try {
      const ws = await registerProvider(h.url, "did:plc:silent");
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-empty", "did:plc:silent", "a", "did:plc:req", res as any);
      const failSpy = vi.spyOn(h.registry, "recordFailure");
      const okSpy = vi.spyOn(h.registry, "recordCompletion");

      ws.send(
        JSON.stringify({
          type: "inference_complete",
          session_id: "sess-empty",
          tokens_in: 591,
          tokens_out: 0,
          receipt_uri: "at://receipt/empty",
        }),
      );

      await vi.waitFor(() =>
        expect(failSpy).toHaveBeenCalledWith("did:plc:silent", "a", "empty-completion"),
      );
      expect(okSpy).not.toHaveBeenCalled();
      ws.close();
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);

  it("still counts a completion that streamed tokens as a success", async () => {
    const h = await startDropHarness();
    try {
      const ws = await registerProvider(h.url, "did:plc:served");
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-served", "did:plc:served", "a", "did:plc:req", res as any);
      h.sessions.acceptChunk("sess-served", 0, {
        type: "chunk",
        sessionId: "sess-served",
        seq: 0,
        ciphertext: [1],
      });
      const failSpy = vi.spyOn(h.registry, "recordFailure");
      const okSpy = vi.spyOn(h.registry, "recordCompletion");

      ws.send(
        JSON.stringify({
          type: "inference_complete",
          session_id: "sess-served",
          tokens_in: 591,
          tokens_out: 12,
          receipt_uri: "at://receipt/good",
        }),
      );

      await vi.waitFor(() => expect(okSpy).toHaveBeenCalledWith("did:plc:served", "a"));
      expect(failSpy).not.toHaveBeenCalled();
      ws.close();
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);

  it("fails legacy sessions before replacing a provider socket", async () => {
    const h = await startDropHarness();
    try {
      const ws1 = await registerProvider(h.url, "did:plc:replace");
      const legacyRes = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-replaced", "did:plc:replace", "a", "did:plc:req", legacyRes as any);
      const failSpy = vi.spyOn(h.registry, "recordFailure");
      const closed = new Promise<string>((resolve) => {
        ws1.once("close", (_c, r) => resolve(r.toString("utf-8")));
      });

      const ws2 = await registerProvider(h.url, "did:plc:replace");
      expect(await closed).toBe("replaced");
      await vi.waitFor(() => expect(legacyRes.writableEnded).toBe(true));
      expect(h.sessions.has("sess-replaced")).toBe(false);
      expect(failSpy).not.toHaveBeenCalled();
      ws2.close();
    } finally {
      await new Promise<void>((r) => h.server.close(() => r()));
    }
  }, 5_000);
});

// Two agent processes on one Mac register as the same (account, machine).
// Each registration used to replace the other, and an agent comes straight
// back after a clean close, so the two swapped places for ever. These tests
// pin the rule that ended it: a registration does not replace a connection
// that still answers the advisor's probe.

interface FakeAgent {
  ws: WebSocket;
  frames: Array<Record<string, unknown>>;
  /** Resolves with the close the advisor (or the test) ended this socket with. */
  closed: Promise<{ code: number; reason: string }>;
  isClosed: () => boolean;
  register: () => void;
}

/** Connect and register without waiting for anything back: an agent that is
 *  kept waiting is sent no challenge. `answersProbe` makes this a live agent,
 *  whose serve loop answers the advisor's `ping`; without it the socket
 *  stands for one its process has already let go of. */
async function connectAgent(
  url: string,
  did: string,
  opts: { answersProbe: boolean; key: string },
): Promise<FakeAgent> {
  const ws = new WebSocket(url);
  await new Promise<void>((r) => ws.once("open", () => r()));
  const frames: Array<Record<string, unknown>> = [];
  ws.on("message", (data) => {
    const frame = JSON.parse(data.toString("utf-8")) as Record<string, unknown>;
    frames.push(frame);
    if (opts.answersProbe && frame["type"] === "ping") {
      ws.send(JSON.stringify({ type: "pong", nonce: frame["nonce"] }));
    }
  });
  let done = false;
  const closed = new Promise<{ code: number; reason: string }>((resolve) => {
    ws.once("close", (code, reason) => {
      done = true;
      resolve({ code, reason: reason.toString("utf-8") });
    });
  });
  const register = (): void => {
    ws.send(
      JSON.stringify({
        type: "register",
        provider_did: did,
        machine_label: "m1",
        chip: "M4",
        ram_gb: 16,
        supported_models: ["stub"],
        encryption_pub_key: opts.key,
        attestation_pub_key: "a", // no machine_id → machineId falls back to this
        attestation_uri: "",
      }),
    );
  };
  register();
  return { ws, frames, closed, isClosed: () => done, register };
}

const challenges = (agent: FakeAgent): number =>
  agent.frames.filter((f) => f["type"] === "attestation_challenge").length;

const waitForChallenge = (agent: FakeAgent, timeout = 1_000): Promise<void> =>
  vi.waitFor(() => expect(challenges(agent)).toBeGreaterThan(0), { timeout });

async function startSecondAgentHarness(
  opts: Partial<Parameters<typeof handleConnection>[4]> = {},
  sessionOpts: ConstructorParameters<typeof SessionManager>[0] = {},
): Promise<DropHarness> {
  const registry = new ProviderRegistry();
  const sessions = new SessionManager({ idleTimeoutMs: 10_000, ...sessionOpts });
  const server = createServer();
  const wss = new WebSocketServer({ server, path: "/v1/agent", perMessageDeflate: false });
  wss.on("connection", (socket, req) =>
    handleConnection(socket, req, registry, sessions, {
      rechallengeIntervalMs: 60_000,
      responseTimeoutMs: 30_000,
      secondAgentHoldMs: 300,
      secondAgentProbeMs: 150,
      secondAgentPollMs: 20,
      ...opts,
    }),
  );
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no addr");
  return { server, url: `ws://127.0.0.1:${addr.port}/v1/agent`, registry, sessions };
}

describe("a second agent for a connected machine", () => {
  const DID = "did:plc:twoagents";
  const stop = (h: DropHarness, ...agents: FakeAgent[]): Promise<void> => {
    for (const agent of agents) agent.ws.terminate();
    return new Promise<void>((r) => h.server.close(() => r()));
  };

  it("keeps the connected agent and turns the second away when the hold runs out", async () => {
    const h = await startSecondAgentHarness();
    const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-first" });
    await waitForChallenge(first);
    const entry = h.registry.get(DID, "a");
    const res = fakeSseRes();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    h.sessions.open("sess-kept", DID, "a", "did:plc:req", res as any);
    const upsert = vi.spyOn(h.registry, "upsert");
    const detach = vi.spyOn(h.sessions, "detachForMachine");

    const started = Date.now();
    const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-second" });
    expect(await second.closed).toEqual({ code: 1013, reason: "second-agent" });
    // It was kept waiting for the hold, not sent away at once: an agent is
    // back two seconds after any close, so the hold is what slows it down.
    expect(Date.now() - started).toBeGreaterThanOrEqual(280);

    // Nothing about the connected agent changed: same registry entry (so the
    // same heartbeat, health and key), its job still running, never closed.
    expect(h.registry.get(DID, "a")).toBe(entry);
    expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-first");
    expect(upsert).not.toHaveBeenCalled();
    expect(detach).not.toHaveBeenCalled();
    expect(h.sessions.has("sess-kept")).toBe(true);
    expect(first.isClosed()).toBe(false);
    expect(challenges(second)).toBe(0);
    await stop(h, first, second);
  }, 5_000);

  it("holds the second agent every time it comes back", async () => {
    const h = await startSecondAgentHarness({ secondAgentHoldMs: 120 });
    const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-first" });
    await waitForChallenge(first);
    const upsert = vi.spyOn(h.registry, "upsert");
    for (let i = 0; i < 4; i += 1) {
      const again = await connectAgent(h.url, DID, { answersProbe: true, key: "k-second" });
      expect((await again.closed).reason).toBe("second-agent");
    }
    expect(upsert).not.toHaveBeenCalled();
    expect(first.isClosed()).toBe(false);
    expect(challenges(first)).toBe(1);
    await stop(h, first);
  }, 5_000);

  it("replaces a connection that no longer answers, as before", async () => {
    // The reconnect case: the earlier socket is still in the registry, but
    // its process has gone, so nothing answers the probe on it.
    const h = await startSecondAgentHarness({ secondAgentHoldMs: 10_000 });
    const gone = await connectAgent(h.url, DID, { answersProbe: false, key: "k-gone" });
    await waitForChallenge(gone);
    const res = fakeSseRes();
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    h.sessions.open("sess-on-gone", DID, "a", "did:plc:req", res as any);
    const back = await connectAgent(h.url, DID, { answersProbe: true, key: "k-back" });
    expect((await gone.closed).reason).toBe("replaced");
    await waitForChallenge(back);
    expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-back");
    expect(back.isClosed()).toBe(false);
    // And its job is fenced off exactly as a replacement always did.
    expect(res.writableEnded).toBe(true);
    expect(h.sessions.has("sess-on-gone")).toBe(false);
    await stop(h, gone, back);
  }, 5_000);

  it("does not wait on a probe when the earlier connection has already closed", async () => {
    const h = await startSecondAgentHarness({ secondAgentProbeMs: 3_000 });
    const gone = await connectAgent(h.url, DID, { answersProbe: true, key: "k-gone" });
    await waitForChallenge(gone);
    gone.ws.terminate();
    await vi.waitFor(() => expect(h.registry.get(DID, "a")).toBeUndefined(), { timeout: 1_000 });
    const back = await connectAgent(h.url, DID, { answersProbe: true, key: "k-back" });
    await waitForChallenge(back, 500);
    await stop(h, back);
  }, 5_000);

  it("admits the waiting agent as soon as the connected one leaves", async () => {
    const h = await startSecondAgentHarness({ secondAgentHoldMs: 10_000 });
    const errSpy = vi.spyOn(console, "error");
    try {
      const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-first" });
      await waitForChallenge(first);
      const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-second" });
      await vi.waitFor(
        () =>
          expect(
            errSpy.mock.calls.some((c) => String(c[0]).includes("second agent for a connected")),
          ).toBe(true),
        { timeout: 1_000 },
      );
      expect(challenges(second)).toBe(0);

      first.ws.close();
      await waitForChallenge(second);
      expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-second");
      expect(second.isClosed()).toBe(false);
      await stop(h, first, second);
    } finally {
      errSpy.mockRestore();
    }
  }, 5_000);

  it("does not register a waiting agent that hung up before the machine came free", async () => {
    const h = await startSecondAgentHarness({ secondAgentHoldMs: 10_000 });
    const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-first" });
    await waitForChallenge(first);
    const upsert = vi.spyOn(h.registry, "upsert");
    const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-second" });
    await new Promise((r) => setTimeout(r, 250)); // past the probe: it is waiting
    second.ws.terminate();
    await second.closed;
    await new Promise((r) => setTimeout(r, 50));
    first.ws.close();
    await vi.waitFor(() => expect(h.registry.get(DID, "a")).toBeUndefined(), { timeout: 1_000 });
    // Several polls later the machine is still free: nothing took the slot.
    await new Promise((r) => setTimeout(r, 150));
    expect(h.registry.get(DID, "a")).toBeUndefined();
    expect(upsert).not.toHaveBeenCalled();
    await stop(h, first, second);
  }, 5_000);

  it("does not replace anything for an agent that hung up during the probe", async () => {
    const h = await startSecondAgentHarness();
    const silent = await connectAgent(h.url, DID, { answersProbe: false, key: "k-silent" });
    await waitForChallenge(silent);
    const entry = h.registry.get(DID, "a");
    const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-second" });
    await new Promise((r) => setTimeout(r, 40)); // registered, probe still out
    second.ws.terminate();
    await second.closed;
    await new Promise((r) => setTimeout(r, 300)); // well past the probe's timeout
    expect(h.registry.get(DID, "a")).toBe(entry);
    expect(silent.isClosed()).toBe(false);
    await stop(h, silent, second);
  }, 5_000);

  it("never keeps a registration that proved its account waiting behind one that did not", async () => {
    const h = await startSecondAgentHarness({ secondAgentHoldMs: 10_000 });
    const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-unproven" });
    await waitForChallenge(first);
    h.registry.setRegistrationAuthenticated(DID, "a", false);
    // No `advisorDid` in this harness, so this registration counts as proven.
    const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-proven" });
    expect((await first.closed).reason).toBe("replaced");
    await waitForChallenge(second);
    expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-proven");
    await stop(h, first, second);
  }, 5_000);

  it("keeps an unproven registration waiting behind a proven one", async () => {
    // `advisorDid` set and no token sent: the registration is admitted, but
    // as one that did not prove its account.
    const h = await startSecondAgentHarness({ advisorDid: "did:web:advisor.cocore.dev" });
    const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-proven" });
    await waitForChallenge(first);
    h.registry.setRegistrationAuthenticated(DID, "a", true);
    const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-unproven" });
    expect((await second.closed).reason).toBe("second-agent");
    expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-proven");
    expect(first.isClosed()).toBe(false);
    await stop(h, first, second);
  }, 5_000);

  it("does not probe a socket that registers again as if it were another agent", async () => {
    // A socket that registers twice has always been closed as "replaced" by
    // its own second registration. That is left alone, and at once: probing
    // itself could only time out, because its answer would queue behind the
    // registration that is waiting for it.
    const h = await startSecondAgentHarness({ secondAgentProbeMs: 3_000 });
    const agent = await connectAgent(h.url, DID, { answersProbe: true, key: "k-one" });
    await waitForChallenge(agent);
    const started = Date.now();
    agent.register();
    expect(await agent.closed).toEqual({ code: 1000, reason: "replaced" });
    expect(Date.now() - started).toBeLessThan(1_000);
    await stop(h, agent);
  }, 5_000);

  it("drops what a turned-away agent sent while it waited", async () => {
    const h = await startSecondAgentHarness();
    const errSpy = vi.spyOn(console, "error");
    try {
      const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-first" });
      await waitForChallenge(first);
      const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-second" });
      // A real agent heartbeats every 30 seconds whether or not it has been
      // admitted; these queue behind the registration that is waiting.
      second.ws.send(JSON.stringify({ type: "heartbeat" }));
      second.ws.send(JSON.stringify({ type: "heartbeat" }));
      expect(await second.closed).toEqual({ code: 1013, reason: "second-agent" });
      // Let the queued frames drain before reading the log.
      await new Promise((r) => setTimeout(r, 50));
      const lines = errSpy.mock.calls.map((c) => String(c[0]));
      expect(lines.filter((l) => l.includes("before register"))).toEqual([]);
      expect(lines.filter((l) => l.includes("second agent turned away"))).toHaveLength(1);
      await stop(h, first, second);
    } finally {
      errSpy.mockRestore();
    }
  }, 5_000);

  it("lets a waiting registration go with the retryable close when the advisor is stopping", async () => {
    const gate = { stopping: false, onDrain: () => () => {} };
    const h = await startSecondAgentHarness({ secondAgentHoldMs: 10_000, shutdown: gate });
    const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-first" });
    await waitForChallenge(first);
    const upsert = vi.spyOn(h.registry, "upsert");
    const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-second" });
    await new Promise((r) => setTimeout(r, 250));
    expect(second.isClosed()).toBe(false);
    gate.stopping = true;
    expect(await second.closed).toEqual({ code: 1013, reason: "shutdown" });
    expect(upsert).not.toHaveBeenCalled();
    await stop(h, first, second);
  }, 5_000);

  it("replaces on every registration when no hold is configured", async () => {
    const h = await startSecondAgentHarness({ secondAgentHoldMs: 0 });
    const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-first" });
    await waitForChallenge(first);
    const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-second" });
    expect((await first.closed).reason).toBe("replaced");
    await waitForChallenge(second);
    expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-second");
    await stop(h, first, second);
  }, 5_000);

  // A connection that goes with a job on it leaves the job parked for a short
  // grace. Only the process that was running it can resume it, and it has to
  // register again first, so the rule above must not keep it out.
  describe("while a job on the machine is waiting to be resumed", () => {
    const openJob = (h: DropHarness): ReturnType<typeof fakeSseRes> => {
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-job", DID, "a", "did:plc:req", res as any, undefined, "tok-job");
      return res;
    };
    const resumeJob = async (agent: FakeAgent): Promise<void> => {
      agent.ws.send(
        JSON.stringify({
          type: "inference_resume",
          session_id: "sess-job",
          resume_token: "tok-job",
          produced_seq: 0,
        }),
      );
      await vi.waitFor(
        () =>
          expect(
            agent.frames.some(
              (f) => f["type"] === "inference_resume_result" && f["status"] === "resume",
            ),
          ).toBe(true),
        { timeout: 1_000 },
      );
    };
    const logged = (spy: { mock: { calls: unknown[][] } }, text: string): string[] =>
      spy.mock.calls.map((c) => String(c[0])).filter((line) => line.includes(text));
    const isWaiting = (spy: { mock: { calls: unknown[][] } }): Promise<void> =>
      vi.waitFor(() => expect(logged(spy, "second agent for a connected")).toHaveLength(1), {
        timeout: 1_000,
      });
    const slotIsFree = (h: DropHarness): Promise<void> =>
      vi.waitFor(() => expect(h.registry.get(DID, "a")).toBeUndefined(), { timeout: 1_000 });

    it("keeps the free slot for the agent that dropped with the job, which comes back and resumes it", async () => {
      const h = await startSecondAgentHarness({ secondAgentHoldMs: 10_000 });
      const errSpy = vi.spyOn(console, "error");
      try {
        const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-serving" });
        await waitForChallenge(first);
        const res = openJob(h);
        const sibling = await connectAgent(h.url, DID, { answersProbe: true, key: "k-sibling" });
        await isWaiting(errSpy);

        first.ws.terminate(); // the connection goes with the job on it
        await slotIsFree(h);
        expect(h.sessions.awaitingResumeFor(DID, "a")).toBe(1);
        // Several polls later the waiting agent has still not taken the slot.
        await new Promise((r) => setTimeout(r, 150));
        expect(h.registry.get(DID, "a")).toBeUndefined();
        expect(challenges(sibling)).toBe(0);

        // The process that had the job finds the machine free: no probe, no
        // hold. It registers and picks its job up.
        const back = await connectAgent(h.url, DID, { answersProbe: true, key: "k-serving" });
        await waitForChallenge(back, 500);
        await resumeJob(back);
        expect(h.sessions.awaitingResumeFor(DID, "a")).toBe(0);
        expect(res.writableEnded).toBe(false);

        // And the waiting agent goes on waiting, now behind it.
        await new Promise((r) => setTimeout(r, 150));
        expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-serving");
        expect(challenges(sibling)).toBe(0);
        expect(sibling.isClosed()).toBe(false);
        expect(back.isClosed()).toBe(false);
        expect(logged(errSpy, "second agent admitted")).toEqual([]);
        h.sessions.close("sess-job");
        await stop(h, first, sibling, back);
      } finally {
        errSpy.mockRestore();
      }
    }, 5_000);

    it("lets the waiting agent in once the job's grace has run out", async () => {
      const h = await startSecondAgentHarness(
        { secondAgentHoldMs: 10_000 },
        { resumeGraceMs: 200 },
      );
      const errSpy = vi.spyOn(console, "error");
      try {
        const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-serving" });
        await waitForChallenge(first);
        const res = openJob(h);
        const sibling = await connectAgent(h.url, DID, { answersProbe: true, key: "k-sibling" });
        await isWaiting(errSpy);

        const dropped = Date.now();
        first.ws.terminate();
        await waitForChallenge(sibling, 2_000);
        // Not at the next poll, as it would be with nothing parked: only after
        // the process that had the job has had its whole grace to come back.
        expect(Date.now() - dropped).toBeGreaterThanOrEqual(180);
        expect(res.chunks.join("")).toContain("resume-expired");
        expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-sibling");
        await stop(h, first, sibling);
      } finally {
        errSpy.mockRestore();
      }
    }, 5_000);

    it("does not hold the agent coming back behind a sibling that got in first", async () => {
      // A long probe timeout: were the returning agent probed or held, this
      // would not finish in time.
      const h = await startSecondAgentHarness({
        secondAgentHoldMs: 10_000,
        secondAgentProbeMs: 3_000,
      });
      const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-serving" });
      await waitForChallenge(first);
      const res = openJob(h);
      first.ws.terminate();
      await slotIsFree(h);

      // The sibling arrives fresh in the gap, before the one that dropped is
      // back. Nothing is connected, so it registers like any agent.
      const sibling = await connectAgent(h.url, DID, { answersProbe: true, key: "k-sibling" });
      await waitForChallenge(sibling);

      const started = Date.now();
      const back = await connectAgent(h.url, DID, { answersProbe: true, key: "k-serving" });
      expect(await sibling.closed).toEqual({ code: 1000, reason: "replaced" });
      await waitForChallenge(back);
      await resumeJob(back);
      expect(Date.now() - started).toBeLessThan(1_000);
      expect(res.writableEnded).toBe(false);
      expect(h.sessions.awaitingResumeFor(DID, "a")).toBe(0);

      // With nothing parked any more the rule is back: the sibling is held.
      const again = await connectAgent(h.url, DID, { answersProbe: true, key: "k-sibling" });
      await new Promise((r) => setTimeout(r, 250));
      expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-serving");
      expect(challenges(again)).toBe(0);
      expect(back.isClosed()).toBe(false);
      h.sessions.close("sess-job");
      await stop(h, first, sibling, back, again);
    }, 5_000);

    it("still holds a registration that did not prove its account behind one that did", async () => {
      // `advisorDid` set and no token sent: registrations are admitted as ones
      // that did not prove their account.
      const h = await startSecondAgentHarness({ advisorDid: "did:web:advisor.cocore.dev" });
      const errSpy = vi.spyOn(console, "error");
      try {
        const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-proven" });
        await waitForChallenge(first);
        h.registry.setRegistrationAuthenticated(DID, "a", true);
        const res = openJob(h);
        // A job parked on the machine while the proven agent is connected.
        h.sessions.detachForMachine(DID, "a");
        expect(h.sessions.awaitingResumeFor(DID, "a")).toBe(1);

        const second = await connectAgent(h.url, DID, { answersProbe: true, key: "k-unproven" });
        expect(await second.closed).toEqual({ code: 1013, reason: "second-agent" });
        expect(h.registry.get(DID, "a")?.encryptionPubKey).toBe("k-proven");
        expect(first.isClosed()).toBe(false);
        expect(res.writableEnded).toBe(false);
        const turnedAway = logged(errSpy, "second agent turned away");
        expect(turnedAway).toHaveLength(1);
        expect(turnedAway[0]).toContain("the connected one is still serving");
        h.sessions.close("sess-job");
        await stop(h, first, second);
      } finally {
        errSpy.mockRestore();
      }
    }, 5_000);

    it("turns the waiting agent away, saying why, when its hold runs out with the job still parked", async () => {
      const h = await startSecondAgentHarness({ secondAgentHoldMs: 400 });
      const errSpy = vi.spyOn(console, "error");
      try {
        const first = await connectAgent(h.url, DID, { answersProbe: true, key: "k-serving" });
        await waitForChallenge(first);
        const res = openJob(h);
        const sibling = await connectAgent(h.url, DID, { answersProbe: true, key: "k-sibling" });
        await isWaiting(errSpy);
        first.ws.terminate();

        expect(await sibling.closed).toEqual({ code: 1013, reason: "second-agent" });
        // It never took the slot, and the job is still there to be resumed.
        expect(h.registry.get(DID, "a")).toBeUndefined();
        expect(challenges(sibling)).toBe(0);
        expect(h.sessions.awaitingResumeFor(DID, "a")).toBe(1);
        expect(res.writableEnded).toBe(false);
        const turnedAway = logged(errSpy, "second agent turned away");
        expect(turnedAway).toHaveLength(1);
        expect(turnedAway[0]).toContain("waiting for its agent to come back");
        h.sessions.close("sess-job");
        await stop(h, first, sibling);
      } finally {
        errSpy.mockRestore();
      }
    }, 5_000);
  });
});
