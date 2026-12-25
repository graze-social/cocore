// Graceful stop. First the coordinator on its own (fake sockets, fake timers,
// an injected `exit` so the exit path is observable without ending the test
// runner), then the whole path over a real WebSocket server wired the way
// main.ts wires it: refuse while stopping, else track + handleConnection.

import { EventEmitter } from "node:events";
import { createServer, type Server } from "node:http";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WebSocket, WebSocketServer } from "ws";

import { handleConnection } from "./connection.ts";
import { ProviderRegistry } from "./registry.ts";
import { SessionManager } from "./sessions.ts";
import { GracefulShutdown } from "./shutdown.ts";

function fakeSocket() {
  const socket = new EventEmitter() as EventEmitter & { close: ReturnType<typeof vi.fn> };
  socket.close = vi.fn();
  return socket;
}

/** Close a fake socket and let the deferred exit check run (the coordinator
 *  waits one turn so a socket's other close handlers finish first). */
function closeSocket(socket: EventEmitter): void {
  socket.emit("close");
  vi.advanceTimersByTime(0);
}

function makeShutdown(
  opts: {
    drainDelayMs?: number;
    timeoutMs?: number;
    flush?: () => Promise<unknown>;
    flushTimeoutMs?: number;
  } = {},
) {
  const exit = vi.fn();
  const shutdown = new GracefulShutdown({
    drainDelayMs: 3_000,
    timeoutMs: 25_000,
    exit,
    log: () => {},
    ...opts,
  });
  return { shutdown, exit };
}

describe("GracefulShutdown", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("does nothing until a signal arrives", () => {
    const { shutdown, exit } = makeShutdown();
    const socket = fakeSocket();
    const fresh = fakeSocket();
    const drained = vi.fn();
    shutdown.track(socket);
    shutdown.onDrain(drained);

    expect(shutdown.stopping).toBe(false);
    expect(shutdown.refuse(fresh)).toBe(false);
    expect(fresh.close).not.toHaveBeenCalled();

    vi.advanceTimersByTime(60_000);
    closeSocket(socket);
    expect(drained).not.toHaveBeenCalled();
    expect(exit).not.toHaveBeenCalled();
  });

  it("refuses a new socket with a retryable close once stopping", () => {
    const { shutdown, exit } = makeShutdown();
    shutdown.track(fakeSocket());
    shutdown.begin("SIGTERM");

    const fresh = fakeSocket();
    expect(shutdown.stopping).toBe(true);
    expect(shutdown.refuse(fresh)).toBe(true);
    expect(fresh.close).toHaveBeenCalledWith(1013, "shutdown");
    // A refused socket was never tracked, so it is not what the stop waits on.
    closeSocket(fresh);
    expect(exit).not.toHaveBeenCalled();
  });

  it("asks connections to close only after the drain delay", () => {
    const { shutdown } = makeShutdown({ drainDelayMs: 3_000 });
    shutdown.track(fakeSocket());
    const kept = vi.fn();
    const gone = vi.fn();
    shutdown.onDrain(kept);
    const unsubscribe = shutdown.onDrain(gone); // its socket closed first
    unsubscribe();

    shutdown.begin("SIGTERM");
    vi.advanceTimersByTime(2_999);
    expect(kept).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(kept).toHaveBeenCalledTimes(1);
    expect(gone).not.toHaveBeenCalled();

    // A connection that only subscribes once the drain is under way is told
    // straight away rather than left attached.
    const late = vi.fn();
    shutdown.onDrain(late);
    expect(late).toHaveBeenCalledTimes(1);
  });

  it("exits when the last provider socket closes", () => {
    const { shutdown, exit } = makeShutdown();
    const a = fakeSocket();
    const b = fakeSocket();
    shutdown.track(a);
    shutdown.track(b);

    shutdown.begin("SIGTERM");
    vi.advanceTimersByTime(3_000);
    closeSocket(a);
    expect(exit).not.toHaveBeenCalled();
    // Not inside the close event itself: the socket's own close handling
    // (registry cleanup, its log line) gets to finish first.
    b.emit("close");
    expect(exit).not.toHaveBeenCalled();
    vi.advanceTimersByTime(0);
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(0);

    // The time bound was cancelled with it: no second exit later.
    vi.advanceTimersByTime(60_000);
    expect(exit).toHaveBeenCalledTimes(1);
  });

  it("exits at the time bound while a socket is still open", () => {
    const { shutdown, exit } = makeShutdown({ timeoutMs: 25_000 });
    const stuck = fakeSocket();
    shutdown.track(stuck);

    shutdown.begin("SIGTERM");
    vi.advanceTimersByTime(24_999);
    expect(exit).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(0);

    closeSocket(stuck);
    expect(exit).toHaveBeenCalledTimes(1);
  });

  it("exits at once when no provider is connected", () => {
    const { shutdown, exit } = makeShutdown();
    shutdown.begin("SIGINT");
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(0);
  });

  it("exits without waiting for the drain delay if every provider leaves first", () => {
    const { shutdown, exit } = makeShutdown({ drainDelayMs: 3_000 });
    const socket = fakeSocket();
    const drained = vi.fn();
    shutdown.track(socket);
    shutdown.onDrain(drained);

    shutdown.begin("SIGTERM");
    vi.advanceTimersByTime(1_000);
    closeSocket(socket);
    expect(exit).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(60_000);
    expect(drained).not.toHaveBeenCalled();
    expect(exit).toHaveBeenCalledTimes(1);
  });

  it("ignores a repeated signal", () => {
    const { shutdown, exit } = makeShutdown({ timeoutMs: 25_000 });
    shutdown.track(fakeSocket());

    shutdown.begin("SIGTERM");
    vi.advanceTimersByTime(20_000);
    shutdown.begin("SIGINT"); // must not restart the clock
    vi.advanceTimersByTime(4_999);
    expect(exit).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(exit).toHaveBeenCalledTimes(1);
  });

  it("flushes on the signal and again before exit, and waits for the final flush", async () => {
    const settle: Array<() => void> = [];
    const flush = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          settle.push(resolve);
        }),
    );
    const { shutdown, exit } = makeShutdown({ flush });
    const socket = fakeSocket();
    shutdown.track(socket);

    // Freshest samples first, in case the process is killed before it exits.
    shutdown.begin("SIGTERM");
    expect(flush).toHaveBeenCalledTimes(1);

    socket.emit("close");
    await vi.advanceTimersByTimeAsync(0);
    // The final flush queues behind the first rather than overlapping it.
    expect(flush).toHaveBeenCalledTimes(1);
    expect(exit).not.toHaveBeenCalled();

    settle[0]?.();
    await vi.advanceTimersByTimeAsync(0);
    expect(flush).toHaveBeenCalledTimes(2);
    expect(exit).not.toHaveBeenCalled();

    settle[1]?.();
    await vi.advanceTimersByTimeAsync(0);
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(0);
  });

  it("flushes once when there is nothing to hand over", async () => {
    const flush = vi.fn(async () => {});
    const { shutdown, exit } = makeShutdown({ flush });

    shutdown.begin("SIGTERM");
    await vi.advanceTimersByTimeAsync(0);
    expect(flush).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledTimes(1);
  });

  it("still exits when the flush fails", async () => {
    const flush = vi.fn(async () => {
      throw new Error("disk full");
    });
    const { shutdown, exit } = makeShutdown({ flush });
    const socket = fakeSocket();
    shutdown.track(socket);

    shutdown.begin("SIGTERM");
    socket.emit("close");
    await vi.advanceTimersByTimeAsync(0);
    expect(flush).toHaveBeenCalledTimes(2);
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(0);
  });

  it("still exits when the flush never settles", async () => {
    const flush = vi.fn(() => new Promise<void>(() => {}));
    const { shutdown, exit } = makeShutdown({ flush, flushTimeoutMs: 2_000 });
    const socket = fakeSocket();
    shutdown.track(socket);

    shutdown.begin("SIGTERM");
    socket.emit("close");
    await vi.advanceTimersByTimeAsync(1_999);
    expect(exit).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(0);
  });
});

// --- Over a real socket ------------------------------------------------

interface StopHarness {
  server: Server;
  url: string;
  registry: ProviderRegistry;
  sessions: SessionManager;
  shutdown: GracefulShutdown;
  exit: ReturnType<typeof vi.fn>;
}

async function startStopHarness(opts: {
  drainDelayMs: number;
  timeoutMs: number;
}): Promise<StopHarness> {
  const registry = new ProviderRegistry();
  const sessions = new SessionManager({ idleTimeoutMs: 10_000 });
  const exit = vi.fn();
  const shutdown = new GracefulShutdown({ ...opts, exit, log: () => {} });
  const server = createServer();
  const wss = new WebSocketServer({ server, path: "/v1/agent", perMessageDeflate: false });
  wss.on("connection", (socket, req) => {
    if (shutdown.refuse(socket)) return;
    shutdown.track(socket);
    handleConnection(socket, req, registry, sessions, {
      rechallengeIntervalMs: 60_000, // long — not under test here
      responseTimeoutMs: 30_000,
      shutdown,
      shutdownDrainPollMs: 20,
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no addr");
  return {
    server,
    url: `ws://127.0.0.1:${addr.port}/v1/agent`,
    registry,
    sessions,
    shutdown,
    exit,
  };
}

async function stopHarness(h: StopHarness, ...sockets: WebSocket[]): Promise<void> {
  for (const ws of sockets) ws.terminate();
  await new Promise<void>((r) => h.server.close(() => r()));
}

function registerFrame(did: string): string {
  return JSON.stringify({
    type: "register",
    provider_did: did,
    machine_label: "m1",
    chip: "M4",
    ram_gb: 64,
    supported_models: ["stub"],
    encryption_pub_key: "k",
    attestation_pub_key: "a", // no machine_id → machineId falls back to this
    attestation_uri: "",
  });
}

async function openSocket(url: string): Promise<{ ws: WebSocket; inbound: string[] }> {
  const ws = new WebSocket(url);
  const inbound: string[] = [];
  ws.on("message", (data) => inbound.push(data.toString("utf-8")));
  await new Promise<void>((r) => ws.once("open", () => r()));
  return { ws, inbound };
}

async function registerProvider(url: string, did: string): Promise<WebSocket> {
  const { ws, inbound } = await openSocket(url);
  ws.send(registerFrame(did));
  // Wait for the challenge so we know the register frame was processed.
  await vi.waitFor(
    () => expect(inbound.some((f) => f.includes("attestation_challenge"))).toBe(true),
    { timeout: 1_000 },
  );
  return ws;
}

/** Resolves with the close the client saw; `seen()` says whether it has yet. */
function watchClose(ws: WebSocket) {
  let closed = false;
  const result = new Promise<{ code: number; reason: string }>((resolve) => {
    ws.once("close", (code, reason) => {
      closed = true;
      resolve({ code, reason: reason.toString("utf-8") });
    });
  });
  return { result, seen: () => closed };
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

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

describe("graceful stop over a provider connection", () => {
  it("closes an idle connection cleanly after the signal and the delay, then exits", async () => {
    const h = await startStopHarness({ drainDelayMs: 200, timeoutMs: 5_000 });
    const ws = await registerProvider(h.url, "did:plc:idle");
    try {
      const closed = watchClose(ws);
      const failSpy = vi.spyOn(h.registry, "recordFailure");

      const signalledAt = Date.now();
      h.shutdown.begin("SIGTERM");

      // Not at once: requests can still reach this instance for a moment, and
      // an immediate close would only bounce the provider back here.
      await sleep(80);
      expect(closed.seen()).toBe(false);
      expect(h.registry.get("did:plc:idle", "a")).toBeDefined();
      expect(h.exit).not.toHaveBeenCalled();

      // The recycle's clean close, which the provider answers by rejoining
      // on its graceful path.
      const { code, reason } = await closed.result;
      expect(code).toBe(1000);
      expect(reason).toBe("shutdown");
      expect(Date.now() - signalledAt).toBeGreaterThanOrEqual(190);

      // Last provider socket gone → the exit path runs.
      await vi.waitFor(() => expect(h.exit).toHaveBeenCalledTimes(1));
      expect(h.exit).toHaveBeenCalledWith(0);
      expect(h.registry.get("did:plc:idle", "a")).toBeUndefined();
      expect(failSpy).not.toHaveBeenCalled();
    } finally {
      await stopHarness(h, ws);
    }
  }, 5_000);

  it("leaves a busy connection until its session ends", async () => {
    const h = await startStopHarness({ drainDelayMs: 50, timeoutMs: 5_000 });
    const busy = await registerProvider(h.url, "did:plc:busy");
    const idle = await registerProvider(h.url, "did:plc:bystander");
    try {
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-busy", "did:plc:busy", "a", "did:plc:req", res as any);
      const busyClosed = watchClose(busy);
      const idleClosed = watchClose(idle);
      const failSpy = vi.spyOn(h.registry, "recordFailure");

      h.shutdown.begin("SIGTERM");

      // Long past the drain delay: the idle machine has been let go, the
      // machine with a job in flight has not, and the job is untouched.
      expect((await idleClosed.result).reason).toBe("shutdown");
      await sleep(300);
      expect(busyClosed.seen()).toBe(false);
      expect(h.sessions.has("sess-busy")).toBe(true);
      expect(res.writableEnded).toBe(false);
      expect(h.exit).not.toHaveBeenCalled();

      // Job finishes → the next poll finds the machine idle and closes it the
      // same clean way, well ahead of the time bound (~4.6s away).
      const completedAt = Date.now();
      h.sessions.complete("sess-busy", { tokensIn: 1, tokensOut: 1, receiptUri: "at://r" });
      const { code, reason } = await busyClosed.result;
      expect(code).toBe(1000);
      expect(reason).toBe("shutdown");
      expect(Date.now() - completedAt).toBeLessThan(500);

      await vi.waitFor(() => expect(h.exit).toHaveBeenCalledTimes(1));
      expect(h.exit).toHaveBeenCalledWith(0);
      expect(failSpy).not.toHaveBeenCalled();
    } finally {
      await stopHarness(h, busy, idle);
    }
  }, 10_000);

  it("refuses a registration that arrives after the signal", async () => {
    // A long drain delay, so the only thing that can close this socket inside
    // the test is the refusal itself.
    const h = await startStopHarness({ drainDelayMs: 5_000, timeoutMs: 10_000 });
    // Connected before the signal, but it has not registered yet.
    const { ws, inbound } = await openSocket(h.url);
    try {
      const closed = watchClose(ws);
      h.shutdown.begin("SIGTERM");
      ws.send(registerFrame("did:plc:late"));

      // 1013 "try again later": the provider treats a close as retryable.
      const { code, reason } = await closed.result;
      expect(code).toBe(1013);
      expect(reason).toBe("shutdown");
      expect(h.registry.get("did:plc:late", "a")).toBeUndefined();
      expect(h.registry.size()).toBe(0);
      expect(inbound.some((f) => f.includes("attestation_challenge"))).toBe(false);

      await vi.waitFor(() => expect(h.exit).toHaveBeenCalledTimes(1));
    } finally {
      await stopHarness(h, ws);
    }
  }, 5_000);

  it("refuses a new connection after the signal", async () => {
    const h = await startStopHarness({ drainDelayMs: 5_000, timeoutMs: 10_000 });
    // Already attached when the signal arrives; keeps the stop in progress.
    const held = await registerProvider(h.url, "did:plc:held");
    h.shutdown.begin("SIGTERM");
    const late = new WebSocket(h.url);
    try {
      // It sends nothing: the socket is turned away on arrival, before any
      // frame, with the same retryable close.
      const { code, reason } = await watchClose(late).result;
      expect(code).toBe(1013);
      expect(reason).toBe("shutdown");
      expect(h.registry.size()).toBe(1);
      expect(h.registry.get("did:plc:held", "a")).toBeDefined();
      // The refused socket is not what the stop is waiting on.
      expect(h.exit).not.toHaveBeenCalled();

      // The provider leaving by itself completes the stop just the same.
      held.terminate();
      await vi.waitFor(() => expect(h.exit).toHaveBeenCalledTimes(1));
    } finally {
      await stopHarness(h, held, late);
    }
  }, 5_000);

  it("exits at the time bound with a job still in flight", async () => {
    const h = await startStopHarness({ drainDelayMs: 30, timeoutMs: 300 });
    const ws = await registerProvider(h.url, "did:plc:stuck");
    try {
      const res = fakeSseRes();
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h.sessions.open("sess-stuck", "did:plc:stuck", "a", "did:plc:req", res as any);
      const closed = watchClose(ws);

      const signalledAt = Date.now();
      h.shutdown.begin("SIGTERM");
      await vi.waitFor(() => expect(h.exit).toHaveBeenCalledTimes(1), { timeout: 2_000 });
      expect(h.exit).toHaveBeenCalledWith(0);
      expect(Date.now() - signalledAt).toBeGreaterThanOrEqual(290);

      // The advisor never hung up on the job; the exit itself is what ends it.
      expect(closed.seen()).toBe(false);
      expect(h.sessions.has("sess-stuck")).toBe(true);
      expect(res.writableEnded).toBe(false);
      h.sessions.close("sess-stuck");
    } finally {
      await stopHarness(h, ws);
    }
  }, 5_000);
});
