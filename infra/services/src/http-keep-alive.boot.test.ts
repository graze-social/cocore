// Boots the real services process (src/main.ts) and asks both of its HTTP
// listeners what they do with an idle connection. The unit tests cover the
// setting itself; this covers the wiring: that the process reads it, applies
// it to the public listener AND the internal one, changes nothing when it is
// unset, and refuses to start on a value it cannot read.

import { spawn, type ChildProcess } from "node:child_process";
import { Agent, createServer, get } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "vitest";

const SERVICES_DIR = fileURLToPath(new URL("..", import.meta.url));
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
  bridgePort: number;
  appviewPort: number;
  child: ChildProcess;
  log: () => string;
  /** Resolves with the exit code once the process has gone. */
  exited: Promise<number | null>;
}

/** Start src/main.ts with a clean environment (nothing from the machine
 *  running the tests leaks in) plus `extra`. Does not wait for it. */
async function start(extra: Record<string, string>): Promise<Started> {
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
      ...extra,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  running.push(child);
  let log = "";
  child.stdout?.on("data", (chunk: Buffer) => (log += chunk.toString("utf8")));
  child.stderr?.on("data", (chunk: Buffer) => (log += chunk.toString("utf8")));
  const exited = new Promise<number | null>((resolve) => child.once("exit", resolve));
  return { bridgePort, appviewPort, child, log: () => log, exited };
}

/** Wait until the bridge, the last listener to open, says it is listening. */
async function listening(svc: Started): Promise<void> {
  const ready = `bridge: listening on :${svc.bridgePort}`;
  const deadline = Date.now() + 45_000;
  while (!svc.log().includes(ready)) {
    if (svc.child.exitCode !== null) {
      throw new Error(`services exited with code ${svc.child.exitCode}. Log:\n${svc.log()}`);
    }
    if (Date.now() > deadline) throw new Error(`services did not start. Log:\n${svc.log()}`);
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

describe("services boot: idle keep-alive", () => {
  it("holds idle connections on both listeners for the configured time", async () => {
    const svc = await start({ [SETTING]: "360000" });
    await listening(svc);

    expect(await keepAliveHeader(svc.bridgePort)).toBe("timeout=360");
    expect(await keepAliveHeader(svc.appviewPort)).toBe("timeout=360");
    expect(svc.log()).toContain("http: idle connections held for 360000ms on both listeners");
  }, 60_000);

  it("keeps Node's default on both listeners when the setting is unset", async () => {
    const svc = await start({});
    await listening(svc);

    expect(await keepAliveHeader(svc.bridgePort)).toBe("timeout=5");
    expect(await keepAliveHeader(svc.appviewPort)).toBe("timeout=5");
    expect(svc.log()).not.toContain("idle connections held");
  }, 60_000);

  it("refuses to start on a value it cannot read, before opening a listener", async () => {
    const svc = await start({ [SETTING]: "6m" });

    expect(await exitWithin(svc, 20_000)).toBe(1);
    expect(svc.log()).toContain(`${SETTING} must be a whole number of milliseconds`);
    expect(svc.log()).toContain('"6m"');
    expect(svc.log()).not.toContain("listening on");
  }, 60_000);
});
