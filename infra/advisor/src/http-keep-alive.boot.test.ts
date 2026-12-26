// Boots the real advisor (src/main.ts) and asks its HTTP listener what it
// does with an idle connection: the configured hold when
// COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS is set, Node's default when it is not,
// and no start at all on a value it cannot read. The setting itself is
// covered where it is shared (infra/services/src/http-keep-alive.test.ts);
// this covers the advisor's wiring of it.

import { spawn, type ChildProcess } from "node:child_process";
import { Agent, get } from "node:http";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "vitest";

const ADVISOR_DIR = fileURLToPath(new URL("..", import.meta.url));
const SETTING = "COCORE_HTTP_KEEP_ALIVE_TIMEOUT_MS";

const running: ChildProcess[] = [];

afterEach(() => {
  for (const child of running.splice(0)) child.kill("SIGKILL");
});

interface Started {
  child: ChildProcess;
  log: () => string;
  /** Resolves with the exit code once the process has gone. */
  exited: Promise<number | null>;
}

/** Start src/main.ts on a port the OS picks, with a clean environment (nothing
 *  from the machine running the tests leaks in) plus `extra`. */
function start(extra: Record<string, string>): Started {
  const child = spawn(process.execPath, ["--experimental-strip-types", "src/main.ts"], {
    cwd: ADVISOR_DIR,
    env: {
      PATH: process.env["PATH"] ?? "",
      HOME: process.env["HOME"] ?? "",
      PORT: "0",
      ...extra,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  running.push(child);
  let log = "";
  child.stdout?.on("data", (chunk: Buffer) => (log += chunk.toString("utf8")));
  child.stderr?.on("data", (chunk: Buffer) => (log += chunk.toString("utf8")));
  const exited = new Promise<number | null>((resolve) => child.once("exit", resolve));
  return { child, log: () => log, exited };
}

/** Wait for the line that names the port the OS bound, and return the port. */
async function listeningPort(advisor: Started): Promise<number> {
  const deadline = Date.now() + 45_000;
  for (;;) {
    const bound = /advisor: http\+ws on :(\d+)/.exec(advisor.log());
    if (bound) return Number(bound[1]);
    if (advisor.child.exitCode !== null) {
      throw new Error(`advisor exited with code ${advisor.child.exitCode}. Log:\n${advisor.log()}`);
    }
    if (Date.now() > deadline) throw new Error(`advisor did not start. Log:\n${advisor.log()}`);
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

/** What the listener tells a keep-alive client: the `Keep-Alive` response
 *  header, e.g. "timeout=5". */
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

describe("advisor boot: idle keep-alive", () => {
  it("holds idle connections for the configured time", async () => {
    const advisor = start({ [SETTING]: "360000" });
    const port = await listeningPort(advisor);

    expect(await keepAliveHeader(port)).toBe("timeout=360");
    expect(advisor.log()).toContain("[advisor] http idle connections held for 360000ms");
  }, 60_000);

  it("keeps Node's default when the setting is unset", async () => {
    const advisor = start({});
    const port = await listeningPort(advisor);

    expect(await keepAliveHeader(port)).toBe("timeout=5");
    expect(advisor.log()).not.toContain("idle connections held");
  }, 60_000);

  it("refuses to start on a value it cannot read, before opening the listener", async () => {
    const advisor = start({ [SETTING]: "360000ms" });

    expect(await exitWithin(advisor, 20_000)).toBe(1);
    expect(advisor.log()).toContain(`${SETTING} must be a whole number of milliseconds`);
    expect(advisor.log()).toContain('"360000ms"');
    expect(advisor.log()).not.toContain("advisor: http+ws on");
  }, 60_000);
});
