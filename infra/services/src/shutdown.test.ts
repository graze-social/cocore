// Tests for the orderly stop.
//
// The contract a container stop depends on: input stops before the databases
// close, one stuck or failing step cannot keep the databases open past the
// budget, and a second signal does not run the teardown twice.

import { createServer, request, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import Database from "better-sqlite3";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { closeServer, createShutdown } from "./shutdown.ts";

function harness(timeoutMs = 1_000) {
  const events: string[] = [];
  const logs: string[] = [];
  const exits: number[] = [];
  const shutdown = createShutdown({
    timeoutMs,
    log: (line) => logs.push(line),
    exit: (code) => exits.push(code),
  });
  return { events, logs, exits, shutdown };
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

describe("createShutdown", () => {
  it("finishes every stop step before it closes anything, newest close first", async () => {
    const { events, exits, shutdown } = harness();
    shutdown.onClose("db-a", () => events.push("close db-a"));
    shutdown.onStop("intake", async () => {
      await sleep(30);
      events.push("stop intake");
    });
    shutdown.onClose("db-b", () => events.push("close db-b"));
    shutdown.onStop("http", () => {
      events.push("stop http");
    });

    await shutdown.run("SIGTERM");

    expect(events).toEqual(["stop http", "stop intake", "close db-b", "close db-a"]);
    expect(exits).toEqual([0]);
  });

  it("runs once when the signal repeats", async () => {
    const { events, exits, shutdown } = harness();
    shutdown.onStop("intake", async () => {
      await sleep(20);
      events.push("stop");
    });
    shutdown.onClose("db", () => events.push("close"));

    await Promise.all([shutdown.run("SIGTERM"), shutdown.run("SIGTERM"), shutdown.run("SIGINT")]);

    expect(events).toEqual(["stop", "close"]);
    expect(exits).toEqual([0]);
  });

  it("still closes when a stop step throws", async () => {
    const { events, logs, exits, shutdown } = harness();
    shutdown.onStop("relay", async () => {
      throw new Error("socket already gone");
    });
    shutdown.onClose("db", () => events.push("close"));

    await shutdown.run("SIGTERM");

    expect(events).toEqual(["close"]);
    expect(exits).toEqual([0]);
    expect(logs.join("\n")).toContain('stop step "relay" failed: socket already gone');
  });

  it("closes after the budget when a stop step never finishes, and names it", async () => {
    const { events, logs, exits, shutdown } = harness(50);
    shutdown.onStop("stuck-stream", () => new Promise<void>(() => {}));
    shutdown.onStop("quick", () => {
      events.push("stop quick");
    });
    shutdown.onClose("db", () => events.push("close"));

    const startedAt = Date.now();
    await shutdown.run("SIGTERM");

    expect(Date.now() - startedAt).toBeLessThan(1_000);
    expect(events).toEqual(["stop quick", "close"]);
    expect(exits).toEqual([0]);
    expect(logs.join("\n")).toContain("still running after 50ms: stuck-stream");
  });

  it("exits 1 when a close step throws, after trying the others", async () => {
    const { events, logs, exits, shutdown } = harness();
    shutdown.onClose("db-a", () => events.push("close db-a"));
    shutdown.onClose("db-b", () => {
      throw new Error("disk I/O error");
    });

    await shutdown.run("SIGTERM");

    expect(events).toEqual(["close db-a"]);
    expect(exits).toEqual([1]);
    expect(logs.join("\n")).toContain('close step "db-b" failed: disk I/O error');
  });

  it("closes a resource that was registered while the stop steps ran", async () => {
    const { events, shutdown } = harness();
    shutdown.onStop("intake", () => sleep(30));
    const done = shutdown.run("SIGTERM");
    shutdown.onClose("opened-during-boot", () => events.push("close late"));

    await done;

    expect(events).toEqual(["close late"]);
  });

  it("leaves a WAL database checkpointed, with no -wal or -shm file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cocore-shutdown-"));
    try {
      const path = join(dir, "store.db");
      const db = new Database(path);
      db.pragma("journal_mode = WAL");
      db.exec("CREATE TABLE t (v TEXT)");
      db.prepare("INSERT INTO t (v) VALUES (?)").run("written before the stop");
      expect(existsSync(`${path}-wal`)).toBe(true);

      const { exits, shutdown } = harness();
      shutdown.onClose("store", () => db.close());
      await shutdown.run("SIGTERM");

      expect(exits).toEqual([0]);
      expect(existsSync(`${path}-wal`)).toBe(false);
      expect(existsSync(`${path}-shm`)).toBe(false);
      const reopened = new Database(path, { readonly: true });
      expect(reopened.prepare("SELECT v FROM t").pluck().all()).toEqual([
        "written before the stop",
      ]);
      reopened.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("closeServer", () => {
  let server: Server | undefined;
  afterEach(() => {
    server?.closeAllConnections();
    server?.close();
    server = undefined;
  });

  async function listen(handler: Parameters<typeof createServer>[1]): Promise<number> {
    server = createServer(handler);
    await new Promise<void>((r) => server!.listen(0, "127.0.0.1", r));
    return (server.address() as AddressInfo).port;
  }

  /** One request on a keep-alive connection. Resolves with the status, or
   *  rejects when the server drops the socket. */
  function get(port: number): Promise<number> {
    return new Promise((resolve, reject) => {
      const req = request(
        { host: "127.0.0.1", port, path: "/", headers: { connection: "keep-alive" } },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
          res.on("error", reject);
        },
      );
      req.on("error", reject);
      req.end();
    });
  }

  it("lets a request in flight finish, then closes without waiting out the drain", async () => {
    let started!: () => void;
    const inHandler = new Promise<void>((r) => (started = r));
    const port = await listen((_req, res) => {
      started();
      setTimeout(() => res.end("ok"), 150);
    });

    const response = get(port);
    await inHandler;
    const startedAt = Date.now();
    await closeServer(server!, 5_000);

    expect(await response).toBe(200);
    expect(Date.now() - startedAt).toBeLessThan(2_000);
    expect(server!.listening).toBe(false);
  });

  it("drops a response that outlives the drain", async () => {
    let started!: () => void;
    const inHandler = new Promise<void>((r) => (started = r));
    const port = await listen((_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write("data: first\n\n");
      started();
      // Never ends: stands in for a long inference stream.
    });

    const response = get(port).then(
      () => "completed",
      () => "dropped",
    );
    await inHandler;
    const startedAt = Date.now();
    await closeServer(server!, 100);

    expect(Date.now() - startedAt).toBeLessThan(2_000);
    expect(await response).toBe("dropped");
  });

  it("resolves for a server that never listened", async () => {
    server = createServer(() => {});
    await closeServer(server, 100);
  });
});
