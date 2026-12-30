// Tests for the time-limited GET the console uses for every request to the
// public bsky appview.
//
// The failure this guards against is an upstream that accepts the connection
// and then says nothing, so the tests talk to a real local server over a real
// socket rather than a stubbed `fetch`: the limit has to work against the
// actual HTTP client, in both places a response can stall (before the headers,
// and between the headers and the end of the body).

import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, test, vi } from "vitest";

vi.mock("./slow-log.server.ts", () => ({ warnFields: vi.fn() }));

import {
  __reportAbandonedNowForTests,
  BSKY_PUBLIC_TIMEOUT_MS,
  bskyPublicGetJson,
} from "./bsky-public.server.ts";
import { warnFields } from "./slow-log.server.ts";

const warn = vi.mocked(warnFields);

// Short, so the suite stays fast; the ceiling is what "did not hang" means
// here and sits far above the limit so a busy machine does not flake.
const LIMIT_MS = 150;
const CEILING_MS = 2_000;

type Handler = (req: IncomingMessage, res: ServerResponse) => void;

let server: Server | undefined;

/** Serve `handler` on a loopback port of its own and return its base URL. */
async function serve(handler: Handler): Promise<string> {
  const s = createServer(handler);
  server = s;
  await new Promise<void>((resolve) => s.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
}

async function timed<T>(run: () => Promise<T>): Promise<{ value: T; ms: number }> {
  const t0 = performance.now();
  const value = await run();
  return { value, ms: performance.now() - t0 };
}

/** The warnings written for everything abandoned so far. Reporting is
 *  batched on a timer; this reports now so a test can look straight away. */
function reported() {
  __reportAbandonedNowForTests();
  return warn.mock.calls;
}

beforeEach(() => {
  __reportAbandonedNowForTests(); // nothing carried over from the test before
  warn.mockClear();
});

afterEach(async () => {
  const s = server;
  server = undefined;
  if (!s) return;
  // Unanswered requests are still open by design; drop them so close() ends.
  s.closeAllConnections();
  await new Promise<void>((resolve) => s.close(() => resolve()));
});

test("returns the parsed body of a 2xx answer", async () => {
  const base = await serve((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ did: "did:plc:alice", handle: "alice.example" }));
  });
  const out = await bskyPublicGetJson(new URL("/xrpc/app.bsky.actor.getProfile", base), LIMIT_MS);
  assert.deepEqual(out, { did: "did:plc:alice", handle: "alice.example" });
  assert.equal(reported().length, 0);
});

test("asks for JSON", async () => {
  let accept: string | undefined;
  const base = await serve((req, res) => {
    accept = req.headers.accept;
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
  await bskyPublicGetJson(new URL("/xrpc/app.bsky.actor.getProfile", base), LIMIT_MS);
  assert.equal(accept, "application/json");
});

test("an upstream that accepts the request and never answers is abandoned at the limit", async () => {
  let asked = 0;
  const base = await serve(() => {
    asked += 1; // and then nothing: no headers, no body, no close
  });
  const url = new URL("/xrpc/app.bsky.actor.getProfile?actor=did%3Aplc%3Aquiet", base);

  const { value, ms } = await timed(() => bskyPublicGetJson(url, LIMIT_MS));

  assert.equal(value, null);
  assert.equal(asked, 1);
  assert.ok(ms >= LIMIT_MS - 20, `returned before the limit (${ms.toFixed(0)}ms)`);
  assert.ok(ms < CEILING_MS, `waited on the unanswered request (${ms.toFixed(0)}ms)`);
});

test("a body that never finishes is abandoned at the limit too", async () => {
  const base = await serve((_req, res) => {
    // Headers and the first bytes arrive promptly; the rest never does.
    res.writeHead(200, { "content-type": "application/json" });
    res.write('{"did":"did:plc:half",');
  });
  const url = new URL("/xrpc/app.bsky.actor.getProfile", base);

  const { value, ms } = await timed(() => bskyPublicGetJson(url, LIMIT_MS));

  assert.equal(value, null);
  assert.ok(ms >= LIMIT_MS - 20, `returned before the limit (${ms.toFixed(0)}ms)`);
  assert.ok(ms < CEILING_MS, `waited on the unfinished body (${ms.toFixed(0)}ms)`);
});

test("an abandoned request is reported with its path and without the query", async () => {
  const base = await serve(() => {});
  const url = new URL("/xrpc/app.bsky.actor.getProfile?actor=did%3Aplc%3Aquiet", base);

  await bskyPublicGetJson(url, LIMIT_MS);

  const calls = reported();
  assert.equal(calls.length, 1);
  const [message, fields] = calls[0]!;
  assert.equal(message, "bsky public lookups abandoned");
  assert.equal(fields["path"], "/xrpc/app.bsky.actor.getProfile");
  assert.equal(fields["count"], 1);
  assert.equal(fields["limitMs"], LIMIT_MS);
  assert.equal(typeof fields["maxMs"], "number");
  // Who was being looked up stays out of the log.
  assert.deepEqual(Object.keys(fields).sort(), ["count", "limitMs", "maxMs", "path"]);
  assert.doesNotMatch(JSON.stringify(fields), /quiet|did|\?|=/);
});

test("a burst of abandoned requests is one line with a count, per path", async () => {
  // A page listing people: many lookups at once, all unanswered.
  const base = await serve(() => {});
  const profile = (n: number) =>
    new URL(`/xrpc/app.bsky.actor.getProfile?actor=did%3Aplc%3Aperson${n}`, base);
  const search = new URL("/xrpc/app.bsky.actor.searchActorsTypeahead?q=al", base);

  const results = await Promise.all([
    ...[1, 2, 3, 4, 5, 6].map((n) => bskyPublicGetJson(profile(n), LIMIT_MS)),
    bskyPublicGetJson(search, LIMIT_MS),
  ]);
  assert.deepEqual(results, [null, null, null, null, null, null, null]);

  // Nothing is written at the moment each one gives up...
  assert.equal(warn.mock.calls.length, 0);
  // ...and the batch comes out as one line for each path.
  const byPath = new Map(reported().map(([, fields]) => [fields["path"], fields["count"]]));
  assert.deepEqual([...byPath.entries()].sort(), [
    ["/xrpc/app.bsky.actor.getProfile", 6],
    ["/xrpc/app.bsky.actor.searchActorsTypeahead", 1],
  ]);

  // Reported once: a second look finds nothing new.
  warn.mockClear();
  assert.equal(reported().length, 0);
});

test("the batch is written by itself when the window ends", async () => {
  const base = await serve(() => {});
  await bskyPublicGetJson(new URL("/xrpc/app.bsky.actor.getProfile", base), LIMIT_MS);
  assert.equal(warn.mock.calls.length, 0);

  // No nudge from the test this time: the timer has to do it.
  await vi.waitFor(() => assert.equal(warn.mock.calls.length, 1), { timeout: 4_000, interval: 50 });
  assert.equal(warn.mock.calls[0]![1]["count"], 1);
});

test("an answer that is slow but inside the limit is kept", async () => {
  const base = await serve((_req, res) => {
    setTimeout(() => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ handle: "slow.example" }));
    }, 40);
  });
  // A roomy limit: the point is late-but-in-time, and a busy machine must not
  // turn 40ms into a miss.
  const out = await bskyPublicGetJson(new URL("/xrpc/app.bsky.actor.getProfile", base), 1_500);
  assert.deepEqual(out, { handle: "slow.example" });
  assert.equal(reported().length, 0);
});

test("a non-2xx answer is a plain miss, not an abandoned request", async () => {
  const base = await serve((_req, res) => {
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "NotFound" }));
  });
  const out = await bskyPublicGetJson(new URL("/xrpc/app.bsky.actor.getProfile", base), LIMIT_MS);
  assert.equal(out, null);
  assert.equal(reported().length, 0);
});

test("a body that is not JSON is a plain miss", async () => {
  const base = await serve((_req, res) => {
    res.writeHead(200, { "content-type": "text/html" });
    res.end("<html>upstream error page</html>");
  });
  const out = await bskyPublicGetJson(new URL("/xrpc/app.bsky.actor.getProfile", base), LIMIT_MS);
  assert.equal(out, null);
  assert.equal(reported().length, 0);
});

test("a refused connection is a plain miss and never rejects", async () => {
  // Take a port, then give it back, so nothing is listening there.
  const base = await serve(() => {});
  const s = server!;
  server = undefined;
  await new Promise<void>((resolve) => s.close(() => resolve()));

  const out = await bskyPublicGetJson(new URL("/xrpc/app.bsky.actor.getProfile", base), LIMIT_MS);
  assert.equal(out, null);
  assert.equal(reported().length, 0);
});

test("the default limit is three seconds", () => {
  assert.equal(BSKY_PUBLIC_TIMEOUT_MS, 3_000);
});
