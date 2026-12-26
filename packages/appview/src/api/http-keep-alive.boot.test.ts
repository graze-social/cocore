// Boots the standalone AppView (src/api/server.ts run as a program) and asks
// both of its listeners what they do with an idle connection: the configured
// hold when COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS is set, Node's default when it
// is not, and no start at all on a value it cannot read. The setting itself
// is covered where it is shared (infra/services/src/http-keep-alive.test.ts);
// this covers this entry point's wiring of it.

import { spawn, type ChildProcess } from "node:child_process";
import { Agent, createServer, get } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "vitest";

const SERVER = fileURLToPath(new URL("./server.ts", import.meta.url));
const APPVIEW_DIR = fileURLToPath(new URL("../..", import.meta.url));
const SETTING = "COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS";

async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

const running: ChildProcess[] = [];

afterEach(() => {
  for (const child of running.splice(0)) child.kill("SIGKILL");
});

interface Started {
  publicPort: number;
  internalPort: number;
  child: ChildProcess;
  log: () => string;
  /** Resolves with the exit code once the process has gone. */
  exited: Promise<number | null>;
}

/** Run server.ts as a program, with a clean environment (nothing from the
 *  machine running the tests leaks in) plus `extra`. An internal secret and
 *  port are set so the private listener starts too. */
async function start(extra: Record<string, string>): Promise<Started> {
  const publicPort = await freePort();
  const internalPort = await freePort();
  const child = spawn(process.execPath, ["--experimental-strip-types", SERVER], {
    cwd: APPVIEW_DIR,
    env: {
      PATH: process.env["PATH"] ?? "",
      HOME: process.env["HOME"] ?? "",
      COCORE_API_PORT: String(publicPort),
      COCORE_DB: ":memory:",
      COCORE_INTERNAL_SECRET: "test-internal-secret-0000-0000-0000",
      COCORE_APPVIEW_INTERNAL_PORT: String(internalPort),
      ...extra,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  running.push(child);
  let log = "";
  child.stdout?.on("data", (chunk: Buffer) => (log += chunk.toString("utf8")));
  child.stderr?.on("data", (chunk: Buffer) => (log += chunk.toString("utf8")));
  const exited = new Promise<number | null>((resolve) => child.once("exit", resolve));
  return { publicPort, internalPort, child, log: () => log, exited };
}

/** Wait until both listeners have said they are listening. */
async function listening(appview: Started): Promise<void> {
  const ready = [
    `appview api: public listening on :${appview.publicPort}`,
    `appview api: internal listening on 127.0.0.1:${appview.internalPort}`,
  ];
  const deadline = Date.now() + 45_000;
  while (!ready.every((line) => appview.log().includes(line))) {
    if (appview.child.exitCode !== null) {
      throw new Error(`appview exited with code ${appview.child.exitCode}. Log:\n${appview.log()}`);
    }
    if (Date.now() > deadline) throw new Error(`appview did not start. Log:\n${appview.log()}`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

/** The exit code once the process has gone, or "still running" if it has not
 *  within `ms`: a process that should have refused to start but did not. */
function exitWithin(started: Started, ms: number): Promise<number | null | "still running"> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<"still running">((resolve) => {
    timer = setTimeout(() => resolve("still running"), ms);
  });
  return Promise.race([started.exited, late]).finally(() => clearTimeout(timer));
}

/** What the listener on `port` tells a keep-alive client: the `Keep-Alive`
 *  response header, e.g. "timeout=5". */
function keepAliveHeader(port: number): Promise<string | undefined> {
  const agent = new Agent({ keepAlive: true });
  return new Promise<string | undefined>((resolve, reject) => {
    get({ host: "127.0.0.1", port, path: "/healthz", agent }, (res) => {
      res.resume();
      res.on("end", () => resolve([res.headers["keep-alive"]].flat().join(", ") || undefined));
      res.on("error", reject);
    }).on("error", reject);
  }).finally(() => agent.destroy());
}

describe("standalone appview boot: idle keep-alive", () => {
  it("holds idle connections on both listeners for the configured time", async () => {
    const appview = await start({ [SETTING]: "360000" });
    await listening(appview);

    expect(await keepAliveHeader(appview.publicPort)).toBe("timeout=360");
    expect(await keepAliveHeader(appview.internalPort)).toBe("timeout=360");
    expect(appview.log()).toContain("appview api: idle connections held for 360000ms");
  }, 60_000);

  it("keeps Node's default on both listeners when the setting is unset", async () => {
    const appview = await start({});
    await listening(appview);

    expect(await keepAliveHeader(appview.publicPort)).toBe("timeout=5");
    expect(await keepAliveHeader(appview.internalPort)).toBe("timeout=5");
    expect(appview.log()).not.toContain("idle connections held");
  }, 60_000);

  it("refuses to start on a value it cannot read, before opening a listener", async () => {
    const appview = await start({ [SETTING]: "0" });

    expect(await exitWithin(appview, 20_000)).toBe(1);
    expect(appview.log()).toContain(`${SETTING} must be a whole number of milliseconds`);
    expect(appview.log()).toContain('"0"');
    expect(appview.log()).not.toContain("listening on");
  }, 60_000);
});
