// Unit tests for the pure helpers in friends.server.ts.
//
// The PDS-touching paths (listMyFriends, addFriend, removeFriend)
// flow through `session.handle()`, which is deeply integrated with
// @atcute's OAuthSession class — mocking it for a unit test would
// require more scaffolding than the test would catch. Those paths
// are exercised by the e2e flow that runs against a real PDS.
//
// What we cover here:
//   * rowToFriend — input parsing across malformed shapes
//   * parseRkeyFromUri — rkey extraction
//   * appviewProfileFieldsForDid — DID match gating for appview fields
//   * lookupActor — input normalization + bsky-appview response
//     shape parsing, with `fetch` mocked at the module level.
//   * lookupActor / resolveActorsForDids against an upstream that
//     never answers: the lookup comes back empty at the time limit
//     and a fan-out is not held open by its one silent member.

import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, test, vi } from "vitest";

// The real request path, with a short time limit so the never-answers
// cases take milliseconds rather than the production three seconds.
const TEST_LIMIT_MS = 100;
// What "did not hang" means below: far above the limit, so a busy
// machine does not flake, and far below any wait on the upstream.
const CEILING_MS = 2_000;

vi.mock("./slow-log.server.ts", () => ({ warnFields: vi.fn() }));
vi.mock("./bsky-public.server.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./bsky-public.server.ts")>();
  return {
    ...actual,
    bskyPublicGetJson: (url: URL) => actual.bskyPublicGetJson(url, TEST_LIMIT_MS),
  };
});

import {
  appviewProfileFieldsForDid,
  lookupActor,
  parseRkeyFromUri,
  resolveActorsForDids,
  rowToFriend,
} from "./friends.server.ts";

/** A `fetch` that behaves like the real one against an upstream that
 *  accepted the request and then said nothing: it settles only when the
 *  caller's abort signal fires, and then rejects with the signal's reason. */
function neverAnswers(init: RequestInit | undefined): Promise<Response> {
  return new Promise((_resolve, reject) => {
    const signal = init?.signal;
    if (!signal) return; // no signal: pending forever, as it was before the limit
    if (signal.aborted) return reject(signal.reason);
    signal.addEventListener("abort", () => reject(signal.reason), { once: true });
  });
}

function profileAnswer(did: string, handle: string): Response {
  return {
    ok: true,
    json: async () => ({ did, handle, displayName: handle.split(".")[0], avatar: null }),
  } as unknown as Response;
}

describe("parseRkeyFromUri", () => {
  test("extracts the rkey segment from an at:// record URI", () => {
    assert.equal(
      parseRkeyFromUri("at://did:plc:foo/dev.cocore.account.friend/3lvx2h4y6c2"),
      "3lvx2h4y6c2",
    );
  });

  test("returns the bare rkey when given a leading slash + rkey", () => {
    assert.equal(parseRkeyFromUri("/3lvx2h4y6c2"), "3lvx2h4y6c2");
  });

  test("returns null for a string with no slash", () => {
    assert.equal(parseRkeyFromUri("just-a-string"), null);
  });
});

describe("rowToFriend", () => {
  test("parses a complete record", () => {
    const out = rowToFriend("at://did:plc:me/dev.cocore.account.friend/abc123", {
      subject: "did:plc:friend",
      subjectHandle: "alice.bsky.social",
      note: "met at strange loop",
      createdAt: "2026-05-13T10:00:00Z",
    });
    assert.deepEqual(out, {
      rkey: "abc123",
      subject: "did:plc:friend",
      subjectHandle: "alice.bsky.social",
      note: "met at strange loop",
      createdAt: "2026-05-13T10:00:00Z",
    });
  });

  test("missing optional fields land as null (not undefined)", () => {
    const out = rowToFriend("at://did:plc:me/dev.cocore.account.friend/abc", {
      subject: "did:plc:friend",
      createdAt: "2026-05-13T10:00:00Z",
    });
    assert.notEqual(out, null);
    assert.equal(out!.subjectHandle, null);
    assert.equal(out!.note, null);
  });

  test("missing subject (required field) rejects the row", () => {
    const out = rowToFriend("at://did:plc:me/dev.cocore.account.friend/abc", {
      subject: null,
      createdAt: "2026-05-13T10:00:00Z",
    } as unknown as Parameters<typeof rowToFriend>[1]);
    assert.equal(out, null);
  });

  test("empty subject string rejects the row", () => {
    const out = rowToFriend("at://did:plc:me/dev.cocore.account.friend/abc", {
      subject: "",
      createdAt: "2026-05-13T10:00:00Z",
    });
    assert.equal(out, null);
  });

  test("non-string fields are coerced to null rather than crashing", () => {
    const out = rowToFriend("at://did:plc:me/dev.cocore.account.friend/abc", {
      subject: "did:plc:friend",
      subjectHandle: 42 as unknown as string,
      note: { text: "wat" } as unknown as string,
      createdAt: "2026-05-13T10:00:00Z",
    });
    assert.notEqual(out, null);
    assert.equal(out!.subjectHandle, null);
    assert.equal(out!.note, null);
  });

  test("URI with no rkey rejects the row", () => {
    const out = rowToFriend("malformed-uri", {
      subject: "did:plc:friend",
      createdAt: "2026-05-13T10:00:00Z",
    });
    assert.equal(out, null);
  });
});

describe("appviewProfileFieldsForDid", () => {
  test("passes through lookup fields when DID matches", () => {
    const lookup = {
      did: "did:plc:alice",
      handle: "alice.bsky.social",
      displayName: "Alice",
      avatarUrl: "https://cdn.example/a.jpg",
    };
    assert.deepEqual(appviewProfileFieldsForDid(lookup, "did:plc:alice", "old.bsky.social"), {
      avatarUrl: "https://cdn.example/a.jpg",
      displayName: "Alice",
      displayHandle: "alice.bsky.social",
    });
  });

  test("falls back when resolved DID mismatches expected subject", () => {
    const lookup = {
      did: "did:plc:other",
      handle: "other.bsky.social",
      displayName: "Other",
      avatarUrl: "https://cdn.example/o.jpg",
    };
    assert.deepEqual(appviewProfileFieldsForDid(lookup, "did:plc:alice", "alice.bsky.social"), {
      avatarUrl: null,
      displayName: null,
      displayHandle: "alice.bsky.social",
    });
  });

  test("null lookup uses fallback handle only", () => {
    assert.deepEqual(appviewProfileFieldsForDid(null, "did:plc:alice", "alice.bsky.social"), {
      avatarUrl: null,
      displayName: null,
      displayHandle: "alice.bsky.social",
    });
  });
});

describe("lookupActor", () => {
  let originalFetch: typeof fetch;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.clearAllMocks();
  });

  test("returns null for empty / whitespace input without hitting the network", async () => {
    const fetchMock = vi.fn();
    globalThis.fetch = fetchMock as unknown as typeof fetch;
    assert.equal(await lookupActor(""), null);
    assert.equal(await lookupActor("   "), null);
    assert.equal(await lookupActor("@"), null);
    assert.equal(fetchMock.mock.calls.length, 0);
  });

  test("strips a leading @ before resolving", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        did: "did:plc:alice",
        handle: "alice.bsky.social",
        displayName: "Alice",
        avatar: "https://cdn.example/alice.jpg",
      }),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const out = await lookupActor("@alice.bsky.social");
    assert.deepEqual(out, {
      did: "did:plc:alice",
      handle: "alice.bsky.social",
      displayName: "Alice",
      avatarUrl: "https://cdn.example/alice.jpg",
    });
    // The URL we hit must carry the *cleaned* actor.
    const callUrl = String((fetchMock.mock.calls[0]![0] as URL).toString());
    assert.match(callUrl, /actor=alice\.bsky\.social/);
  });

  test("accepts a DID as input", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        did: "did:plc:bob",
        handle: "bob.example",
      }),
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const out = await lookupActor("did:plc:bob");
    assert.notEqual(out, null);
    assert.equal(out!.did, "did:plc:bob");
    assert.equal(out!.displayName, null);
    assert.equal(out!.avatarUrl, null);
  });

  test("returns null on non-2xx response", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 404,
      json: async () => ({}),
    }) as unknown as typeof fetch;
    assert.equal(await lookupActor("alice.bsky.social"), null);
  });

  test("returns null on network failure", async () => {
    globalThis.fetch = vi
      .fn()
      .mockRejectedValue(new Error("ECONNREFUSED")) as unknown as typeof fetch;
    assert.equal(await lookupActor("alice.bsky.social"), null);
  });

  test("returns null when response is missing required fields", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ handle: "alice.bsky.social" }), // no did
    }) as unknown as typeof fetch;
    assert.equal(await lookupActor("alice.bsky.social"), null);
  });

  test("returns null when did is malformed", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ did: "not-a-did", handle: "alice.bsky.social" }),
    }) as unknown as typeof fetch;
    assert.equal(await lookupActor("alice.bsky.social"), null);
  });

  test("returns null when the body is not an object", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => "did:plc:alice",
    }) as unknown as typeof fetch;
    assert.equal(await lookupActor("alice.bsky.social"), null);
  });

  test("returns null at the time limit when the upstream never answers", async () => {
    const fetchMock = vi.fn((_url: URL, init?: RequestInit) => neverAnswers(init));
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const t0 = performance.now();
    const out = await lookupActor("alice.bsky.social");
    const ms = performance.now() - t0;

    assert.equal(out, null);
    assert.equal(fetchMock.mock.calls.length, 1);
    assert.ok(ms < CEILING_MS, `waited on the unanswered lookup (${ms.toFixed(0)}ms)`);
  });
});

describe("resolveActorsForDids", () => {
  let originalFetch: typeof fetch;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.clearAllMocks();
  });

  const actorOf = (url: URL) => url.searchParams.get("actor") ?? "";

  test("resolves each distinct DID once and skips empty entries", async () => {
    const fetchMock = vi.fn(async (url: URL) => {
      const did = actorOf(url);
      return profileAnswer(did, `${did.slice("did:plc:".length)}.example`);
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const out = await resolveActorsForDids(["did:plc:alice", "did:plc:bob", "did:plc:alice", ""]);

    assert.deepEqual([...out.keys()].sort(), ["did:plc:alice", "did:plc:bob"]);
    assert.deepEqual(out.get("did:plc:alice"), {
      handle: "alice.example",
      displayName: "alice",
      avatarUrl: null,
    });
    assert.equal(fetchMock.mock.calls.length, 2);
  });

  test("a DID that does not resolve maps to all-null fields", async () => {
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: false,
      status: 400,
      json: async () => ({}),
    }) as unknown as typeof fetch;
    const out = await resolveActorsForDids(["did:plc:ghost"]);
    assert.deepEqual(out.get("did:plc:ghost"), {
      handle: null,
      displayName: null,
      avatarUrl: null,
    });
  });

  test("one lookup that never answers does not hold back the others", async () => {
    // Three people on a page; bsky answers for two and goes quiet on the
    // third. The page must get the two, promptly, and a blank for the third.
    const asked: string[] = [];
    const fetchMock = vi.fn((url: URL, init?: RequestInit) => {
      const did = actorOf(url);
      asked.push(did);
      if (did === "did:plc:quiet") return neverAnswers(init);
      return Promise.resolve(profileAnswer(did, `${did.slice("did:plc:".length)}.example`));
    });
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const t0 = performance.now();
    const out = await resolveActorsForDids(["did:plc:alice", "did:plc:quiet", "did:plc:bob"]);
    const ms = performance.now() - t0;

    assert.ok(ms < CEILING_MS, `the fan-out waited on the silent lookup (${ms.toFixed(0)}ms)`);
    assert.deepEqual(asked.toSorted(), ["did:plc:alice", "did:plc:bob", "did:plc:quiet"]);
    assert.equal(out.get("did:plc:alice")?.handle, "alice.example");
    assert.equal(out.get("did:plc:bob")?.handle, "bob.example");
    assert.deepEqual(out.get("did:plc:quiet"), {
      handle: null,
      displayName: null,
      avatarUrl: null,
    });
  });

  test("every lookup going quiet still returns, with a blank for each", async () => {
    const fetchMock = vi.fn((_url: URL, init?: RequestInit) => neverAnswers(init));
    globalThis.fetch = fetchMock as unknown as typeof fetch;

    const dids = ["did:plc:a", "did:plc:b", "did:plc:c", "did:plc:d"];
    const t0 = performance.now();
    const out = await resolveActorsForDids(dids);
    const ms = performance.now() - t0;

    // In parallel, so one limit in all rather than one per person.
    assert.ok(ms < CEILING_MS, `waited on the silent lookups (${ms.toFixed(0)}ms)`);
    assert.equal(out.size, 4);
    for (const did of dids) {
      assert.deepEqual(out.get(did), { handle: null, displayName: null, avatarUrl: null });
    }
    assert.equal(fetchMock.mock.calls.length, 4);
  });
});
