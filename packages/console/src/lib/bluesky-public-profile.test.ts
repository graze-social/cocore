// Sign-in and the session read wait on this lookup, so the cases that matter
// are the ones where bsky does not give a usable answer: each must come back
// as `null`, promptly, and never as a failure.
//
// `fetch` is stubbed here. The time limit itself is exercised against a real
// socket in bsky-public.test.ts; what this file pins is that the lookup goes
// through it and turns its outcome into the documented result.

import assert from "node:assert/strict";
import { Effect } from "effect";
import { afterEach, beforeEach, test, vi } from "vitest";

vi.mock("./slow-log.server.ts", () => ({ warnFields: vi.fn() }));

import { fetchBlueskyPublicProfileFieldsEffect } from "./bluesky-public-profile.server.ts";

let originalFetch: typeof fetch;

beforeEach(() => {
  originalFetch = globalThis.fetch;
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  vi.clearAllMocks();
});

const lookup = (did: string) => Effect.runPromise(fetchBlueskyPublicProfileFieldsEffect(did));

test("maps the profile and trims its fields", async () => {
  const fetchMock = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({
      handle: " alice.bsky.social ",
      displayName: " Alice ",
      avatar: " https://cdn.example/alice.jpg ",
    }),
  });
  globalThis.fetch = fetchMock as unknown as typeof fetch;

  assert.deepEqual(await lookup("did:plc:alice"), {
    handle: "alice.bsky.social",
    displayName: "Alice",
    avatarUrl: "https://cdn.example/alice.jpg",
  });
  const url = fetchMock.mock.calls[0]![0] as URL;
  assert.equal(
    url.origin + url.pathname,
    "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile",
  );
  assert.equal(url.searchParams.get("actor"), "did:plc:alice");
});

test("empty fields come back as null", async () => {
  globalThis.fetch = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({ handle: "", displayName: "   ", avatar: "" }),
  }) as unknown as typeof fetch;
  assert.deepEqual(await lookup("did:plc:alice"), {
    handle: null,
    displayName: null,
    avatarUrl: null,
  });
});

test("gives the request a time limit", async () => {
  const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({}) });
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  await lookup("did:plc:alice");
  const init = fetchMock.mock.calls[0]![1] as RequestInit;
  assert.ok(init.signal instanceof AbortSignal, "no abort signal on the request");
});

test("resolves null when the request is abandoned at the time limit", async () => {
  globalThis.fetch = vi
    .fn()
    .mockRejectedValue(
      new DOMException("The operation was aborted due to timeout", "TimeoutError"),
    ) as unknown as typeof fetch;
  assert.equal(await lookup("did:plc:alice"), null);
});

test("resolves null when the body is cut off after the headers", async () => {
  globalThis.fetch = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => {
      throw new DOMException("The operation was aborted due to timeout", "TimeoutError");
    },
  }) as unknown as typeof fetch;
  assert.equal(await lookup("did:plc:alice"), null);
});

test("resolves null on a non-2xx answer, a network failure and a non-JSON body", async () => {
  globalThis.fetch = vi.fn().mockResolvedValue({
    ok: false,
    status: 404,
    json: async () => ({}),
  }) as unknown as typeof fetch;
  assert.equal(await lookup("did:plc:ghost"), null);

  globalThis.fetch = vi
    .fn()
    .mockRejectedValue(new Error("ECONNREFUSED")) as unknown as typeof fetch;
  assert.equal(await lookup("did:plc:alice"), null);

  globalThis.fetch = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => {
      throw new SyntaxError("Unexpected token <");
    },
  }) as unknown as typeof fetch;
  assert.equal(await lookup("did:plc:alice"), null);
});
