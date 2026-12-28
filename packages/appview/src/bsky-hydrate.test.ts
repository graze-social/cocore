import { afterEach, beforeEach, test, vi } from "vitest";
import assert from "node:assert/strict";
import {
  __resetHydrateCacheForTests,
  __setLookupTimeoutForTests,
  hydrateDids,
} from "./bsky-hydrate.ts";

// A stand-in for the public bsky appview. Each DID is either answered
// (optionally after a delay) or left unanswered, which is what a
// request that never gets a response looks like to `fetch`: a promise
// that stays pending until the caller aborts it.
type Plan =
  | { handle: string; delayMs?: number }
  /** Never answers; rejects when aborted, as the real fetch does. */
  | "silent"
  /** Never answers and never settles, even when aborted. */
  | "deaf";

let originalFetch: typeof fetch;
let asked: Map<string, number>;
let aborted: Set<string>;

function fakeBsky(plans: Record<string, Plan>): void {
  globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const actor = new URL(url).searchParams.get("actor") ?? "";
    asked.set(actor, (asked.get(actor) ?? 0) + 1);
    const plan = plans[actor];
    if (plan === undefined) {
      return Promise.resolve(new Response("not found", { status: 404 }));
    }
    if (plan === "silent" || plan === "deaf") {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          aborted.add(actor);
          if (plan === "silent")
            reject(new DOMException("This operation was aborted", "AbortError"));
        });
      });
    }
    const answer = (): Response =>
      new Response(JSON.stringify({ did: actor, handle: plan.handle }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    const delayMs = plan.delayMs ?? 0;
    return delayMs > 0
      ? new Promise<Response>((resolve) => setTimeout(() => resolve(answer()), delayMs))
      : Promise.resolve(answer());
  }) as unknown as typeof fetch;
}

async function timed<T>(run: () => Promise<T>): Promise<{ value: T; ms: number }> {
  const t0 = performance.now();
  const value = await run();
  return { value, ms: performance.now() - t0 };
}

// Short enough to keep the suite quick, long enough that a healthy
// in-process answer never trips it.
const LIMIT_MS = 120;
// Generous ceiling for "returned at the limit rather than hanging":
// far above LIMIT_MS so a loaded CI box does not flake, far below any
// wait a hung lookup would produce.
const CEILING_MS = 2_000;

let errorLog: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  originalFetch = globalThis.fetch;
  asked = new Map();
  aborted = new Set();
  __resetHydrateCacheForTests();
  __setLookupTimeoutForTests(LIMIT_MS);
  errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  globalThis.fetch = originalFetch;
  __setLookupTimeoutForTests();
  errorLog.mockRestore();
});

test("an unanswered lookup is abandoned at the time limit; the rest of the page still hydrates", async () => {
  fakeBsky({
    "did:plc:quiet": "silent",
    "did:plc:bob": { handle: "bob.bsky.social" },
    "did:plc:carol": { handle: "carol.bsky.social" },
  });

  const { value: out, ms } = await timed(() =>
    hydrateDids(["did:plc:bob", "did:plc:quiet", "did:plc:carol"]),
  );

  assert.equal(out.get("did:plc:bob")?.handle, "bob.bsky.social");
  assert.equal(out.get("did:plc:carol")?.handle, "carol.bsky.social");
  assert.equal(out.has("did:plc:quiet"), false);
  assert.ok(ms >= LIMIT_MS - 20, `returned before the limit (${ms.toFixed(0)}ms)`);
  assert.ok(ms < CEILING_MS, `waited on the unanswered lookup (${ms.toFixed(0)}ms)`);
  // The abandoned request was cancelled, not left open.
  assert.equal(aborted.has("did:plc:quiet"), true);
});

test("an abandoned lookup is remembered as a miss: the next read neither waits nor asks again", async () => {
  fakeBsky({ "did:plc:quiet": "silent", "did:plc:bob": { handle: "bob.bsky.social" } });

  await hydrateDids(["did:plc:quiet", "did:plc:bob"]);
  const again = await hydrateDids(["did:plc:quiet", "did:plc:bob"]);

  assert.equal(again.has("did:plc:quiet"), false);
  assert.equal(again.get("did:plc:bob")?.handle, "bob.bsky.social");
  // Nothing was asked a second time, so there was nothing to wait on.
  assert.equal(asked.get("did:plc:quiet"), 1);
  assert.equal(asked.get("did:plc:bob"), 1);
});

test("reads that overlap on an unanswered lookup share it and all return at the limit", async () => {
  // The shape of a caller retrying while its first attempt is still
  // pending: every attempt joins the one lookup in flight.
  fakeBsky({ "did:plc:quiet": "silent" });

  const { value: results, ms } = await timed(() =>
    Promise.all([
      hydrateDids(["did:plc:quiet"]),
      hydrateDids(["did:plc:quiet"]),
      hydrateDids(["did:plc:quiet"]),
    ]),
  );

  for (const out of results) assert.equal(out.size, 0);
  assert.equal(asked.get("did:plc:quiet"), 1);
  assert.ok(ms < CEILING_MS, `overlapping reads hung (${ms.toFixed(0)}ms)`);
});

test("a lookup that answers inside the limit is kept", async () => {
  // A roomy limit here: the point is the answer arriving late-but-in-time,
  // and a busy machine must not turn 40ms into a miss.
  __setLookupTimeoutForTests(1_500);
  fakeBsky({ "did:plc:slow": { handle: "slow.bsky.social", delayMs: 40 } });

  const out = await hydrateDids(["did:plc:slow"]);

  assert.equal(out.get("did:plc:slow")?.handle, "slow.bsky.social");
  assert.equal(errorLog.mock.calls.length, 0);
});

test("a fetch that ignores the abort still cannot hold the read open", async () => {
  fakeBsky({ "did:plc:deaf": "deaf", "did:plc:bob": { handle: "bob.bsky.social" } });

  const { value: out, ms } = await timed(() => hydrateDids(["did:plc:deaf", "did:plc:bob"]));

  assert.equal(out.has("did:plc:deaf"), false);
  assert.equal(out.get("did:plc:bob")?.handle, "bob.bsky.social");
  assert.ok(ms < CEILING_MS, `waited on a fetch that never settles (${ms.toFixed(0)}ms)`);
});

test("abandoned lookups are logged once per read, with a count", async () => {
  fakeBsky({
    "did:plc:quiet1": "silent",
    "did:plc:quiet2": "silent",
    "did:plc:bob": { handle: "bob.bsky.social" },
  });

  await hydrateDids(["did:plc:quiet1", "did:plc:bob", "did:plc:quiet2"]);

  const lines = errorLog.mock.calls
    .map((c) => String(c[0]))
    .filter((l) => l.startsWith("bsky-hydrate:"));
  assert.equal(lines.length, 1);
  assert.match(lines[0]!, /^bsky-hydrate: 2 profile lookup\(s\) timed out after 120ms/);
  // No account identifiers in the line.
  assert.doesNotMatch(lines[0]!, /did:/);

  // A later read served from the cache has nothing new to report.
  await hydrateDids(["did:plc:quiet1", "did:plc:bob", "did:plc:quiet2"]);
  assert.equal(
    errorLog.mock.calls.map((c) => String(c[0])).filter((l) => l.startsWith("bsky-hydrate:"))
      .length,
    1,
  );
});

test("a not-found or failed lookup is still a plain miss and is not logged as abandoned", async () => {
  fakeBsky({});

  const out = await hydrateDids(["did:plc:ghost"]);

  assert.equal(out.size, 0);
  assert.equal(asked.get("did:plc:ghost"), 1);
  assert.equal(errorLog.mock.calls.length, 0);
});
