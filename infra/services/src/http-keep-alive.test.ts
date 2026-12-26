// Tests for the idle keep-alive setting (@cocore/o11y/keep-alive). They live
// here because this package has a test runner and two of the listeners the
// setting is for.
//
// The contract: unset changes nothing; a set value is what the server tells
// its clients and what it does; a connection held past the point where Node's
// default would have ended it still serves a request; a malformed value is an
// error, not a silent fall back to the default; and held idle connections do
// not slow the stop.

import { createServer, type Server, type ServerOptions } from "node:http";
import { connect, type AddressInfo, type Socket } from "node:net";

import { afterEach, describe, expect, it } from "vitest";

import { applyKeepAliveTimeout, keepAliveTimeoutFromEnv } from "@cocore/o11y/keep-alive";

import { closeServer } from "./shutdown.ts";

const SETTING = "COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS";

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Poll until `done()` or the limit. Timers fire late on a busy machine, never
 *  early, so the tests wait for an event rather than assert at a fixed time. */
async function until(done: () => boolean, limitMs: number): Promise<boolean> {
  const deadline = Date.now() + limitMs;
  while (!done()) {
    if (Date.now() > deadline) return false;
    await sleep(25);
  }
  return true;
}

const servers: Server[] = [];
const sockets: Socket[] = [];

afterEach(() => {
  for (const socket of sockets.splice(0)) socket.destroy();
  for (const server of servers.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

async function listen(
  configure: (server: Server) => void,
  options: ServerOptions = {},
): Promise<{ server: Server; port: number }> {
  const server = createServer(options, (_req, res) => {
    res.setHeader("content-type", "text/plain");
    res.end("ok");
  });
  configure(server);
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { server, port: (server.address() as AddressInfo).port };
}

interface Answer {
  status: number;
  keepAlive: string | undefined;
}

/** One raw connection, so the test decides when it is reused and can see the
 *  moment the server ends it. An HTTP client library would hide both. */
interface Connection {
  /** Send a request on this connection and wait for the whole answer. */
  get(): Promise<Answer>;
  /** Send bytes as they are. */
  send(raw: string): void;
  /** True once the server has ended the connection. */
  ended(): boolean;
}

async function open(port: number): Promise<Connection> {
  const socket = connect(port, "127.0.0.1");
  sockets.push(socket);
  let buffer = "";
  let closed = false;
  socket.on("data", (chunk) => (buffer += chunk.toString("latin1")));
  socket.on("close", () => (closed = true));
  socket.on("error", () => (closed = true));
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });

  const complete = (): Answer | null => {
    const split = buffer.indexOf("\r\n\r\n");
    if (split < 0) return null;
    const head = buffer.slice(0, split);
    const length = Number(/\r\ncontent-length: (\d+)/i.exec(head)?.[1] ?? 0);
    if (buffer.length < split + 4 + length) return null;
    return {
      status: Number(/^HTTP\/1\.1 (\d+)/.exec(head)?.[1] ?? 0),
      keepAlive: /\r\nkeep-alive: ([^\r]*)/i.exec(head)?.[1],
    };
  };

  return {
    async get() {
      buffer = "";
      socket.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
      let answer: Answer | null = null;
      const arrived = await until(() => (answer = complete()) !== null || closed, 5_000);
      if (!arrived || answer === null) throw new Error("no answer on this connection");
      return answer;
    },
    send(raw) {
      socket.write(raw);
    },
    ended: () => closed,
  };
}

describe("keepAliveTimeoutFromEnv", () => {
  it("is absent when the setting is unset or empty", () => {
    expect(keepAliveTimeoutFromEnv({})).toBeUndefined();
    expect(keepAliveTimeoutFromEnv({ [SETTING]: undefined })).toBeUndefined();
    expect(keepAliveTimeoutFromEnv({ [SETTING]: "" })).toBeUndefined();
    expect(keepAliveTimeoutFromEnv({ [SETTING]: "   " })).toBeUndefined();
  });

  it("reads a whole number of milliseconds", () => {
    expect(keepAliveTimeoutFromEnv({ [SETTING]: "360000" })).toBe(360_000);
    expect(keepAliveTimeoutFromEnv({ [SETTING]: " 1500 " })).toBe(1_500);
    expect(keepAliveTimeoutFromEnv({ [SETTING]: "1" })).toBe(1);
    expect(keepAliveTimeoutFromEnv({ [SETTING]: "86400000" })).toBe(86_400_000);
  });

  it("reads the process environment when given none", () => {
    const before = process.env[SETTING];
    try {
      process.env[SETTING] = "42000";
      expect(keepAliveTimeoutFromEnv()).toBe(42_000);
      delete process.env[SETTING];
      expect(keepAliveTimeoutFromEnv()).toBeUndefined();
    } finally {
      if (before === undefined) delete process.env[SETTING];
      else process.env[SETTING] = before;
    }
  });

  // Each of these is a value someone could plausibly type. None may be read
  // as a number, and none may fall back to the default without a word.
  for (const bad of [
    "0",
    "-5",
    "20s",
    "360000ms",
    "6m",
    "1.5",
    "1e3",
    "0x10",
    "360_000",
    "360,000",
    "86400001",
    "99999999999999999999",
    "NaN",
    "Infinity",
    "true",
  ]) {
    it(`refuses ${JSON.stringify(bad)}, naming the setting and the value`, () => {
      let message = "";
      try {
        keepAliveTimeoutFromEnv({ [SETTING]: bad });
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).toContain(SETTING);
      expect(message).toContain(JSON.stringify(bad));
    });
  }
});

describe("applyKeepAliveTimeout", () => {
  it("leaves a server on Node's default when there is nothing to apply", async () => {
    const { server, port } = await listen((s) => {
      expect(applyKeepAliveTimeout(s, undefined)).toBeUndefined();
    });
    expect(server.keepAliveTimeout).toBe(5_000);
    const connection = await open(port);
    expect(await connection.get()).toEqual({ status: 200, keepAlive: "timeout=5" });
  });

  it("makes the server tell its clients the hold", async () => {
    const { server, port } = await listen((s) => {
      expect(applyKeepAliveTimeout(s, 360_000)).toBe(360_000);
    });
    expect(server.keepAliveTimeout).toBe(360_000);
    const connection = await open(port);
    expect(await connection.get()).toEqual({ status: 200, keepAlive: "timeout=360" });
  });

  it("keeps an idle connection usable after Node's default has ended one", async () => {
    // Two servers, one left alone and one told to hold. A connection to each
    // is used once and then left idle. The moment the first server ends its
    // connection is the moment a request reusing it would have been lost.
    const plain = await listen(() => {});
    const held = await listen((s) => applyKeepAliveTimeout(s, 60_000));
    const onPlain = await open(plain.port);
    const onHeld = await open(held.port);
    await onPlain.get();
    await onHeld.get();

    const started = Date.now();
    expect(await until(() => onPlain.ended(), 15_000)).toBe(true);
    // Node's default: 5 s, plus the second it adds before closing.
    expect(Date.now() - started).toBeGreaterThan(4_500);

    expect(onHeld.ended()).toBe(false);
    expect((await onHeld.get()).status).toBe(200);
  }, 30_000);

  it("is enough by itself: the headers timeout does not end an idle connection", async () => {
    // Why the setting touches only keepAliveTimeout. The headers timeout here
    // is far below the hold and Node sweeps for it every 100 ms.
    const { port } = await listen(
      (s) => {
        applyKeepAliveTimeout(s, 60_000);
        s.headersTimeout = 400;
      },
      { connectionsCheckingInterval: 100 },
    );
    const idle = await open(port);
    await idle.get();

    // The control: on the same server, a request whose headers never finish
    // IS ended by that timeout. So the sweep runs, and the idle connection
    // surviving it means something.
    const stalled = await open(port);
    stalled.send("GET / HTTP/1.1\r\nHost: localhost\r\n");
    expect(await until(() => stalled.ended(), 10_000)).toBe(true);

    // Well past the headers timeout by now, and several sweeps later.
    await sleep(600);
    expect(idle.ended()).toBe(false);
    expect((await idle.get()).status).toBe(200);
  }, 30_000);
});

describe("closeServer with idle connections held open", () => {
  it("drops them at once instead of waiting out the hold", async () => {
    const { server, port } = await listen((s) => applyKeepAliveTimeout(s, 60_000));
    const connection = await open(port);
    await connection.get();

    const started = Date.now();
    await closeServer(server, 5_000);
    expect(Date.now() - started).toBeLessThan(1_000);
    expect(await until(() => connection.ended(), 1_000)).toBe(true);
  });
});
