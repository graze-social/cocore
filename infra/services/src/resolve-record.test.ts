// Tests for the PDS-backed durable dependency resolver.
//
// The 2026-06 incident: the exchange resolved receipt deps against the local
// store only, so a dead relay + a dropped mirror hint stranded receipts in
// resolve-failed forever. These tests pin the fallback contract: store-first,
// PDS on miss, back-fill the cache, negative-cache genuine absences, and
// NEVER cache a transient error (so it retries).

import { describe, expect, it, vi } from "vitest";

import { Indexer } from "@cocore/appview/indexer";
import { Store } from "@cocore/appview/store";
import type { IndexedRecord } from "@cocore/sdk";
import { ResolveError } from "@cocore/sdk/resolve";

import { makePdsBackedResolver, type ResolverStore } from "./resolve-record.ts";

function makeStore(): ResolverStore & { rows: Map<string, IndexedRecord> } {
  const rows = new Map<string, IndexedRecord>();
  return {
    rows,
    get: (uri) => rows.get(uri) ?? null,
    upsert: (rec) => {
      rows.set(rec.uri, rec);
    },
  };
}

function rec(uri: string): IndexedRecord {
  return {
    uri,
    cid: "bafyfake",
    collection: "dev.cocore.compute.attestation",
    repo: "did:plc:provider",
    rkey: uri.split("/").pop() ?? "",
    body: { hello: "world" },
  } as IndexedRecord;
}

const URI = "at://did:plc:provider/dev.cocore.compute.attestation/att1";

describe("makePdsBackedResolver", () => {
  it("returns a local store hit without touching the PDS", async () => {
    const store = makeStore();
    store.upsert(rec(URI));
    const resolveOverPds = vi.fn();
    const resolve = makePdsBackedResolver({ store, resolveOverPds, log: () => {} });

    expect(await resolve(URI)).toMatchObject({ uri: URI });
    expect(resolveOverPds).not.toHaveBeenCalled();
  });

  it("resolves a record the index stopped serving from the copy held for settlement", async () => {
    const store = makeStore();
    const held = vi.fn((uri: string) => (uri === URI ? rec(URI) : null));
    // The author deleted it, so the PDS has nothing either.
    const resolveOverPds = vi.fn().mockResolvedValue(null);
    const resolve = makePdsBackedResolver({ store, held, resolveOverPds, log: () => {} });

    expect(await resolve(URI)).toMatchObject({ uri: URI });
    expect(resolveOverPds).not.toHaveBeenCalled();
    // A held copy is not put back where reads would serve it.
    expect(store.rows.has(URI)).toBe(false);
  });

  it("prefers the indexed record to a held copy, and the PDS still answers when neither has it", async () => {
    const store = makeStore();
    store.upsert(rec(URI));
    const held = vi.fn(() => null);
    const other = "at://did:plc:provider/dev.cocore.compute.attestation/att2";
    const resolveOverPds = vi.fn().mockResolvedValue(rec(other));
    const resolve = makePdsBackedResolver({ store, held, resolveOverPds, log: () => {} });

    expect(await resolve(URI)).toMatchObject({ uri: URI });
    expect(held).not.toHaveBeenCalled();

    expect(await resolve(other)).toMatchObject({ uri: other });
    expect(held).toHaveBeenCalledWith(other);
    expect(resolveOverPds).toHaveBeenCalledTimes(1);
  });

  it("asks for a held copy again after a miss was cached: the record may have been deleted since", async () => {
    const store = makeStore();
    let kept: IndexedRecord | null = null;
    const resolveOverPds = vi.fn().mockResolvedValue(null);
    const resolve = makePdsBackedResolver({
      store,
      held: () => kept,
      resolveOverPds,
      log: () => {},
    });

    expect(await resolve(URI)).toBeNull();
    kept = rec(URI);
    expect(await resolve(URI)).toMatchObject({ uri: URI });
  });

  it("falls back to the PDS on a store miss and back-fills the cache", async () => {
    const store = makeStore();
    const resolveOverPds = vi.fn().mockResolvedValue(rec(URI));
    const resolve = makePdsBackedResolver({ store, resolveOverPds, log: () => {} });

    // First call: store miss → PDS fetch → back-fill.
    expect(await resolve(URI)).toMatchObject({ uri: URI });
    expect(resolveOverPds).toHaveBeenCalledTimes(1);
    expect(store.rows.has(URI)).toBe(true);

    // Second call: now a local hit — no further PDS round-trip.
    expect(await resolve(URI)).toMatchObject({ uri: URI });
    expect(resolveOverPds).toHaveBeenCalledTimes(1);
  });

  it("negative-caches a genuine not-found, then re-queries after the TTL", async () => {
    const store = makeStore();
    const resolveOverPds = vi.fn().mockResolvedValue(null);
    let clock = 1_000;
    const resolve = makePdsBackedResolver({
      store,
      resolveOverPds,
      log: () => {},
      negativeTtlMs: 30_000,
      now: () => clock,
    });

    expect(await resolve(URI)).toBeNull();
    expect(await resolve(URI)).toBeNull(); // within TTL → no second PDS call
    expect(resolveOverPds).toHaveBeenCalledTimes(1);

    clock += 30_001; // TTL elapsed
    expect(await resolve(URI)).toBeNull();
    expect(resolveOverPds).toHaveBeenCalledTimes(2);
  });

  it("does NOT cache a transient PDS error — every call retries", async () => {
    const store = makeStore();
    const resolveOverPds = vi
      .fn()
      .mockRejectedValue(new ResolveError("plc-fetch", "plc.directory 503"));
    const resolve = makePdsBackedResolver({ store, resolveOverPds, log: () => {} });

    expect(await resolve(URI)).toBeNull();
    expect(await resolve(URI)).toBeNull();
    // No negative cache for errors: both calls hit the PDS.
    expect(resolveOverPds).toHaveBeenCalledTimes(2);
  });

  it("recovers: a transient error then a success resolves + back-fills", async () => {
    const store = makeStore();
    const resolveOverPds = vi
      .fn()
      .mockRejectedValueOnce(new ResolveError("get-record", "getRecord 502"))
      .mockResolvedValueOnce(rec(URI));
    const resolve = makePdsBackedResolver({ store, resolveOverPds, log: () => {} });

    expect(await resolve(URI)).toBeNull(); // transient
    expect(await resolve(URI)).toMatchObject({ uri: URI }); // recovered
    expect(store.rows.has(URI)).toBe(true);
  });
});

// The resolver as services wires it: the AppView's own store, with the
// copies it keeps of deleted settlement inputs. A job dispatched under an
// authorization stays settleable while the authorization runs, whether or
// not the two records are still in the requester's repo.
describe("settlement inputs a requester deleted", () => {
  const REQUESTER = "did:plc:requester";
  const AUTH_COLLECTION = "dev.cocore.compute.paymentAuthorization";
  const JOB_COLLECTION = "dev.cocore.compute.job";
  const AUTH_URI = `at://${REQUESTER}/${AUTH_COLLECTION}/a1`;
  const JOB_URI = `at://${REQUESTER}/${JOB_COLLECTION}/j1`;

  function indexed(expiresAt: string) {
    const store = new Store(":memory:");
    const authBody = { ceiling: { amount: 100, currency: "CC" }, expiresAt };
    const jobBody = { model: "m", paymentAuthorization: { uri: AUTH_URI, cid: "bafyauth" } };
    store.upsert({
      uri: AUTH_URI,
      cid: "bafyauth",
      collection: AUTH_COLLECTION,
      repo: REQUESTER,
      rkey: "a1",
      body: authBody,
    });
    store.upsert({
      uri: JOB_URI,
      cid: "bafyjob",
      collection: JOB_COLLECTION,
      repo: REQUESTER,
      rkey: "j1",
      body: jobBody,
    });
    // Gone from the PDS too: only what the store kept can answer.
    const resolveOverPds = vi.fn().mockResolvedValue(null);
    const resolve = makePdsBackedResolver({
      store,
      held: (uri) => store.getHeldForSettlement(uri),
      resolveOverPds,
      log: () => {},
    });
    const deleteBoth = () => {
      // The same call every intake path and write route ends in.
      const indexer = new Indexer(store);
      indexer.remove({ uri: JOB_URI, collection: JOB_COLLECTION, repo: REQUESTER, rkey: "j1" });
      indexer.remove({ uri: AUTH_URI, collection: AUTH_COLLECTION, repo: REQUESTER, rkey: "a1" });
    };
    return { store, resolve, resolveOverPds, deleteBoth, authBody, jobBody };
  }

  it("still resolve for the exchange while the authorization can be charged", async () => {
    const w = indexed(new Date(Date.now() + 60 * 60 * 1000).toISOString());
    w.deleteBoth();

    // The index no longer serves either record.
    expect(w.store.get(AUTH_URI)).toBeNull();
    expect(w.store.get(JOB_URI)).toBeNull();

    expect(await w.resolve(AUTH_URI)).toMatchObject({
      uri: AUTH_URI,
      cid: "bafyauth",
      repo: REQUESTER,
      body: w.authBody,
    });
    expect(await w.resolve(JOB_URI)).toMatchObject({
      uri: JOB_URI,
      cid: "bafyjob",
      repo: REQUESTER,
      body: w.jobBody,
    });
    expect(w.resolveOverPds).not.toHaveBeenCalled();
    // Resolving them did not put them back where reads would serve them.
    expect(w.store.get(AUTH_URI)).toBeNull();
    expect(w.store.get(JOB_URI)).toBeNull();
  });

  it("no longer resolve once the authorization has expired", async () => {
    const w = indexed(new Date(Date.now() - 1_000).toISOString());
    w.deleteBoth();

    expect(await w.resolve(AUTH_URI)).toBeNull();
    expect(await w.resolve(JOB_URI)).toBeNull();
  });
});
