// What the store keeps when a requester deletes a job or a payment
// authorization, and the watch a proof-fetching writer puts on a row.
//
// The index follows deletes: a record its author removed is no longer
// served. A job and its payment authorization are also what the exchange
// reads when the provider's receipt for that job arrives, which can be after
// the requester removed them. So those two records are kept, out of every
// read but the settlement resolver's, until the authorization expires.

import { describe, expect, it } from "vitest";

import { SETTLEMENT_HOLD_MAX_MS, Store } from "./store.ts";

const REQUESTER = "did:plc:requester";
const AUTH = "dev.cocore.compute.paymentAuthorization";
const JOB = "dev.cocore.compute.job";
const RECEIPT = "dev.cocore.compute.receipt";
const AUTH_URI = `at://${REQUESTER}/${AUTH}/a1`;
const JOB_URI = `at://${REQUESTER}/${JOB}/j1`;

const NOW = Date.parse("2026-12-29T12:00:00Z");
const HOUR = 60 * 60 * 1000;
const iso = (ms: number) => new Date(ms).toISOString();

function put(store: Store, uri: string, body: Record<string, unknown>): void {
  const [repo, collection, rkey] = uri.slice("at://".length).split("/") as [string, string, string];
  store.upsert({ uri, cid: `cid-${rkey}`, collection, repo, rkey, body });
}

function withAuthAndJob(expiresAtMs: number): Store {
  const store = new Store(":memory:");
  put(store, AUTH_URI, { ceiling: { amount: 100, currency: "CC" }, expiresAt: iso(expiresAtMs) });
  put(store, JOB_URI, { model: "m", paymentAuthorization: { uri: AUTH_URI, cid: "cid-a1" } });
  return store;
}

describe("a deleted job or payment authorization is kept for settlement", () => {
  it("stops serving the record and keeps a copy until the authorization expires", () => {
    const store = withAuthAndJob(NOW + HOUR);
    expect(store.delete(AUTH_URI, NOW)).toBe(true);

    // Gone from every read the index serves.
    expect(store.get(AUTH_URI)).toBeNull();
    expect(store.listByCollection(AUTH)).toEqual([]);

    // Still there for the exchange, exactly as it was indexed.
    expect(store.getHeldForSettlement(AUTH_URI, NOW + 1)).toMatchObject({
      uri: AUTH_URI,
      cid: "cid-a1",
      collection: AUTH,
      repo: REQUESTER,
      rkey: "a1",
      body: { ceiling: { amount: 100, currency: "CC" } },
    });

    // An expired authorization cannot be charged, so there is nothing left
    // to keep it for.
    expect(store.getHeldForSettlement(AUTH_URI, NOW + HOUR)).toBeNull();
    // And it does not come back if the clock is read earlier again: it was
    // dropped, not hidden.
    expect(store.getHeldForSettlement(AUTH_URI, NOW + 1)).toBeNull();
  });

  it("keeps a job as long as the authorization it is charged under", () => {
    const store = withAuthAndJob(NOW + HOUR);
    store.delete(JOB_URI, NOW);
    expect(store.get(JOB_URI)).toBeNull();
    expect(store.getHeldForSettlement(JOB_URI, NOW + HOUR - 1)).toMatchObject({ uri: JOB_URI });
    expect(store.getHeldForSettlement(JOB_URI, NOW + HOUR)).toBeNull();
  });

  it("keeps the job when the authorization was deleted first", () => {
    const store = withAuthAndJob(NOW + HOUR);
    store.delete(AUTH_URI, NOW);
    store.delete(JOB_URI, NOW + 1);
    expect(store.getHeldForSettlement(JOB_URI, NOW + 2)).toMatchObject({ uri: JOB_URI });
    expect(store.getHeldForSettlement(AUTH_URI, NOW + 2)).toMatchObject({ uri: AUTH_URI });
    expect(store.getHeldForSettlement(JOB_URI, NOW + HOUR)).toBeNull();
  });

  it("never keeps a copy longer than the cap, whatever expiry the record states", () => {
    const store = withAuthAndJob(NOW + 10 * SETTLEMENT_HOLD_MAX_MS);
    store.delete(AUTH_URI, NOW);
    expect(store.getHeldForSettlement(AUTH_URI, NOW + SETTLEMENT_HOLD_MAX_MS - 1)).not.toBeNull();
    expect(store.getHeldForSettlement(AUTH_URI, NOW + SETTLEMENT_HOLD_MAX_MS)).toBeNull();
  });

  it("applies the cap when there is no expiry to read", () => {
    const store = new Store(":memory:");
    put(store, JOB_URI, { model: "m", paymentAuthorization: { uri: AUTH_URI, cid: "x" } });
    store.delete(JOB_URI, NOW);
    expect(store.getHeldForSettlement(JOB_URI, NOW + SETTLEMENT_HOLD_MAX_MS - 1)).not.toBeNull();
    expect(store.getHeldForSettlement(JOB_URI, NOW + SETTLEMENT_HOLD_MAX_MS)).toBeNull();
  });

  it("keeps nothing once the authorization has expired", () => {
    const store = withAuthAndJob(NOW - 1);
    // The job first: its authorization is still indexed, and says it is over.
    store.delete(JOB_URI, NOW);
    store.delete(AUTH_URI, NOW);
    expect(store.getHeldForSettlement(JOB_URI, NOW)).toBeNull();
    expect(store.getHeldForSettlement(AUTH_URI, NOW)).toBeNull();
  });

  it("keeps nothing for any other kind of record", () => {
    const store = new Store(":memory:");
    const uri = `at://${REQUESTER}/${RECEIPT}/r1`;
    put(store, uri, { expiresAt: iso(NOW + HOUR) });
    store.delete(uri, NOW);
    expect(store.getHeldForSettlement(uri, NOW + 1)).toBeNull();
  });

  it("keeps nothing when there was no row to delete", () => {
    const store = new Store(":memory:");
    expect(store.delete(AUTH_URI, NOW)).toBe(false);
    expect(store.getHeldForSettlement(AUTH_URI, NOW)).toBeNull();
  });

  it("drops the copy when the record is indexed again", () => {
    const store = withAuthAndJob(NOW + HOUR);
    store.delete(AUTH_URI, NOW);
    put(store, AUTH_URI, { ceiling: { amount: 5, currency: "CC" }, expiresAt: iso(NOW + HOUR) });
    expect(store.get(AUTH_URI)).not.toBeNull();
    expect(store.getHeldForSettlement(AUTH_URI, NOW + 1)).toBeNull();
  });

  it("drops the copy of a versioned record when it is indexed again", () => {
    const store = new Store(":memory:");
    put(store, JOB_URI, { model: "m", createdAt: iso(NOW - HOUR) });
    store.delete(JOB_URI, NOW);
    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).not.toBeNull();
    put(store, JOB_URI, { model: "m", createdAt: iso(NOW) });
    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).toBeNull();
  });

  it("keeps the newest copy when a record is deleted twice", () => {
    const store = withAuthAndJob(NOW + HOUR);
    store.delete(AUTH_URI, NOW);
    put(store, AUTH_URI, {
      ceiling: { amount: 7, currency: "CC" },
      expiresAt: iso(NOW + 2 * HOUR),
    });
    store.delete(AUTH_URI, NOW + 1);
    expect(store.getHeldForSettlement(AUTH_URI, NOW + HOUR + 1)).toMatchObject({
      body: { ceiling: { amount: 7 } },
    });
  });

  it("wiping an account removes its kept copies too", () => {
    const store = withAuthAndJob(NOW + HOUR);
    store.delete(AUTH_URI, NOW);
    store.delete(JOB_URI, NOW);
    store.purgeForDid(REQUESTER);
    expect(store.getHeldForSettlement(AUTH_URI, NOW + 1)).toBeNull();
    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).toBeNull();
  });
});

describe("watchRow", () => {
  const OTHER = `at://${REQUESTER}/${RECEIPT}/other`;

  it("reports a write to the row, and only to that row", () => {
    const store = new Store(":memory:");
    const watch = store.watchRow(JOB_URI);
    expect(watch.changed()).toBe(false);
    put(store, OTHER, { n: 1 });
    expect(watch.changed()).toBe(false);
    put(store, JOB_URI, { model: "m" });
    expect(watch.changed()).toBe(true);
    watch.close();
  });

  it("reports a delete, whether or not a row was there", () => {
    const store = new Store(":memory:");
    const watch = store.watchRow(JOB_URI);
    store.delete(JOB_URI, NOW);
    expect(watch.changed()).toBe(true);
    watch.close();
  });

  it("reports a write the version guard turned away: someone had newer news", () => {
    const store = new Store(":memory:");
    put(store, JOB_URI, { model: "m", createdAt: iso(NOW) });
    const watch = store.watchRow(JOB_URI);
    put(store, JOB_URI, { model: "m", createdAt: iso(NOW - HOUR) });
    expect(watch.changed()).toBe(true);
    watch.close();
  });

  it("reports an account wipe", () => {
    const store = new Store(":memory:");
    put(store, JOB_URI, { model: "m" });
    const watch = store.watchRow(JOB_URI);
    store.purgeForDid(REQUESTER);
    expect(watch.changed()).toBe(true);
    watch.close();
  });

  it("gives each watcher its own answer and stops counting after close", () => {
    const store = new Store(":memory:");
    const first = store.watchRow(JOB_URI);
    put(store, JOB_URI, { model: "m" });
    const second = store.watchRow(JOB_URI);
    expect(first.changed()).toBe(true);
    expect(second.changed()).toBe(false);
    first.close();
    second.close();
    // Closed watches are forgotten; a later write has nothing to mark.
    put(store, JOB_URI, { model: "n" });
    expect(second.changed()).toBe(false);
  });
});
