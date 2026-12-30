// Where two things the store does meet.
//
// One: the rows of an account that is inactive at its PDS are set aside
// (store.account-standing.test.ts). Two: a deleted job or payment
// authorization is kept for the exchange, and a writer that fetched a proof
// watches the row it is about to write (store.settlement-hold.test.ts).
//
// Each test here is a case neither of those files can state by itself: a
// delete of a row that is set aside, a write for a set-aside account while a
// copy is held, a wipe, an account's rows being removed for good, and a
// watch that is open while an account's rows move.

import { describe, expect, it } from "vitest";

import { SETTLEMENT_HOLD_MAX_MS, Store } from "./store.ts";

const REQUESTER = "did:plc:requester";
const PROVIDER = "did:plc:provider";
const AUTH = "dev.cocore.compute.paymentAuthorization";
const JOB = "dev.cocore.compute.job";
const RECEIPT = "dev.cocore.compute.receipt";
const PROFILE = "dev.cocore.account.profile";
const AUTH_URI = `at://${REQUESTER}/${AUTH}/a1`;
const JOB_URI = `at://${REQUESTER}/${JOB}/j1`;
const PROFILE_URI = `at://${REQUESTER}/${PROFILE}/self`;

const NOW = Date.parse("2026-12-30T12:00:00Z");
const HOUR = 60 * 60 * 1000;
const iso = (ms: number) => new Date(ms).toISOString();

function put(store: Store, uri: string, body: Record<string, unknown> = {}): void {
  const [repo, collection, rkey] = uri.slice("at://".length).split("/") as [string, string, string];
  store.upsert({ uri, cid: `cid-${rkey}`, collection, repo, rkey, body });
}

const jobBody = (extra: Record<string, unknown> = {}) => ({
  model: "m",
  paymentAuthorization: { uri: AUTH_URI, cid: "cid-a1" },
  ...extra,
});

/** A requester with a profile, a payment authorization and a job under it. */
function requester(expiresAtMs: number): Store {
  const store = new Store(":memory:");
  put(store, PROFILE_URI, { displayName: "R" });
  put(store, AUTH_URI, { ceiling: { amount: 100, currency: "CC" }, expiresAt: iso(expiresAtMs) });
  put(store, JOB_URI, jobBody());
  return store;
}

function drain(step: (limit: number) => number): number {
  let total = 0;
  for (;;) {
    const n = step(1_000);
    if (n === 0) return total;
    total += n;
  }
}

/** What the account follower does when a PDS says an account is inactive. */
function setAside(store: Store, did: string, status = "deactivated"): void {
  store.markRepoInactive(did, status, NOW);
  drain((limit) => store.setAsideRows(did, limit));
}

/** What it does when the PDS says the account is active again. */
function restore(store: Store, did: string): void {
  drain((limit) => store.restoreRows(did, limit));
  store.clearRepoInactive(did, true);
}

function countIn(store: Store, table: string, repo: string): number {
  const row = store.db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE repo = ?`).get(repo) as {
    n: number;
  };
  return row.n;
}

describe("deleting a record that is set aside", () => {
  it("keeps a copy of a job for the exchange, as it does for a served one", () => {
    const store = requester(NOW + HOUR);
    setAside(store, REQUESTER);

    expect(store.delete(JOB_URI, NOW)).toBe(true);

    // The set-aside copy is gone: the authorization and the profile remain.
    expect(countIn(store, "records_set_aside", REQUESTER)).toBe(2);
    expect(store.getEvenIfSetAside(JOB_URI)).toBeNull();
    // Kept where only the exchange's lookup reads it, exactly as indexed.
    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).toMatchObject({
      uri: JOB_URI,
      cid: "cid-j1",
      collection: JOB,
      repo: REQUESTER,
      rkey: "j1",
      body: { model: "m" },
    });

    // The account comes back. The job its author deleted does not.
    restore(store, REQUESTER);
    expect(store.get(AUTH_URI)).not.toBeNull();
    expect(store.get(JOB_URI)).toBeNull();
    expect(store.listByCollection(JOB)).toEqual([]);
    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).not.toBeNull();
  });

  it("keeps a copy of a payment authorization until it expires", () => {
    const store = requester(NOW + HOUR);
    setAside(store, REQUESTER);

    expect(store.delete(AUTH_URI, NOW)).toBe(true);

    expect(store.getEvenIfSetAside(AUTH_URI)).toBeNull();
    expect(store.getHeldForSettlement(AUTH_URI, NOW + HOUR - 1)).toMatchObject({ uri: AUTH_URI });
    expect(store.getHeldForSettlement(AUTH_URI, NOW + HOUR)).toBeNull();
  });

  it("keeps nothing for a record of another kind", () => {
    const store = requester(NOW + HOUR);
    setAside(store, REQUESTER);

    expect(store.delete(PROFILE_URI, NOW)).toBe(true);

    expect(store.getEvenIfSetAside(PROFILE_URI)).toBeNull();
    expect(store.getHeldForSettlement(PROFILE_URI, NOW + 1)).toBeNull();
    expect(countIn(store, "settlement_holds", REQUESTER)).toBe(0);
  });

  it("answers false for a record in neither table, and tells a watcher either way", () => {
    const store = requester(NOW + HOUR);
    setAside(store, REQUESTER);
    const onJob = store.watchRow(JOB_URI);
    const onNothing = store.watchRow(`at://${REQUESTER}/${JOB}/none`);

    expect(store.delete(JOB_URI, NOW)).toBe(true);
    expect(store.delete(`at://${REQUESTER}/${JOB}/none`, NOW)).toBe(false);

    expect(onJob.changed()).toBe(true);
    expect(onNothing.changed()).toBe(true);
  });

  it("keeps a deleted job only as long as its authorization runs, when that authorization is set aside", () => {
    // The authorization is in neither the served table nor the holds: it is
    // set aside with its account. Its expiry still bounds the job's copy. If
    // it were not found, the copy would be kept for the seven-day cap.
    const store = requester(NOW + HOUR);
    setAside(store, REQUESTER);

    store.delete(JOB_URI, NOW);

    expect(HOUR).toBeLessThan(SETTLEMENT_HOLD_MAX_MS);
    expect(store.getHeldForSettlement(JOB_URI, NOW + HOUR - 1)).not.toBeNull();
    expect(store.getHeldForSettlement(JOB_URI, NOW + HOUR)).toBeNull();
  });
});

describe("a write for a set-aside account", () => {
  it.each([
    ["without a version", {}],
    ["with a version", { createdAt: "2026-12-30T12:00:01.000000Z" }],
  ])("drops the copy that was held for the exchange (%s)", (_name, extra) => {
    const store = requester(NOW + HOUR);
    store.delete(JOB_URI, NOW);
    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).not.toBeNull();
    setAside(store, REQUESTER);

    // The record is in its repo again.
    put(store, JOB_URI, jobBody({ model: "m2", ...extra }));

    // Not served: its account is inactive. The exchange reads the row
    // itself, so the older copy is not kept beside it.
    expect(store.get(JOB_URI)).toBeNull();
    expect(store.getEvenIfSetAside(JOB_URI)).toMatchObject({ body: { model: "m2" } });
    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).toBeNull();
    expect(countIn(store, "settlement_holds", REQUESTER)).toBe(0);
  });

  it("tells a watcher of the row, whether or not the write is applied", () => {
    const store = requester(NOW + HOUR);
    put(store, JOB_URI, jobBody({ createdAt: "2026-12-30T12:00:02.000000Z" }));
    setAside(store, REQUESTER);
    const watch = store.watchRow(JOB_URI);

    // Older than what is held: the version guard refuses it.
    put(store, JOB_URI, jobBody({ model: "old", createdAt: "2026-12-30T12:00:01.000000Z" }));

    expect(store.getEvenIfSetAside(JOB_URI)).toMatchObject({ body: { model: "m" } });
    expect(watch.changed()).toBe(true);
  });
});

describe("wiping an account's data", () => {
  it("removes held copies with the served rows, the set-aside rows and the standing marks", () => {
    const store = requester(NOW + HOUR);
    // A provider's receipt that names the requester, in a repo that is
    // itself set aside.
    put(store, `at://${PROVIDER}/${RECEIPT}/r1`, { requester: REQUESTER, provider: PROVIDER });
    setAside(store, PROVIDER, "suspended");
    // The requester deleted the job (held), then went inactive.
    store.delete(JOB_URI, NOW);
    setAside(store, REQUESTER);
    store.queueAccountCheck(REQUESTER);
    const elsewhere = store.watchRow(`at://${PROVIDER}/${RECEIPT}/r2`);

    // The authorization and the profile (set aside), and the receipt.
    expect(store.purgeForDid(REQUESTER)).toBe(3);

    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).toBeNull();
    expect(countIn(store, "settlement_holds", REQUESTER)).toBe(0);
    expect(countIn(store, "records_set_aside", REQUESTER)).toBe(0);
    expect(countIn(store, "records_set_aside", PROVIDER)).toBe(0);
    expect(store.inactiveStatus(REQUESTER)).toBeNull();
    expect(store.pendingAccountChecks()).toEqual([]);
    // Someone else's standing is not this account's to clear.
    expect(store.inactiveStatus(PROVIDER)).toBe("suspended");
    // Rows in other repos went too, so every proof in flight is stale.
    expect(elsewhere.changed()).toBe(true);
  });

  it("leaves another account's held copies", () => {
    const store = requester(NOW + HOUR);
    const otherJob = `at://${PROVIDER}/${JOB}/j9`;
    put(store, otherJob, { model: "m" });
    store.delete(otherJob, NOW);

    store.purgeForDid(REQUESTER);

    expect(store.getHeldForSettlement(otherJob, NOW + 1)).not.toBeNull();
  });
});

describe("removing a deleted account's rows for good", () => {
  it("removes the copies held for the exchange, one made between two batches included", () => {
    const store = requester(NOW + HOUR);
    const otherJob = `at://${PROVIDER}/${JOB}/j9`;
    put(store, otherJob, { model: "m" });
    store.delete(otherJob, NOW);
    // Deleted before the account was: held.
    store.delete(AUTH_URI, NOW);
    setAside(store, REQUESTER, "deleted");
    expect(countIn(store, "settlement_holds", REQUESTER)).toBe(1);

    // The grace period is over. First batch: the profile.
    expect(store.purgeRepoRows(REQUESTER, 1)).toBe(1);
    expect(countIn(store, "settlement_holds", REQUESTER)).toBe(0);
    // A delete of the job lands before the next batch and makes a copy.
    expect(store.delete(JOB_URI, NOW)).toBe(true);
    expect(countIn(store, "settlement_holds", REQUESTER)).toBe(1);
    // The batch that finds nothing left still clears it.
    expect(store.purgeRepoRows(REQUESTER, 1)).toBe(0);
    store.clearRepoInactive(REQUESTER);

    expect(countIn(store, "settlement_holds", REQUESTER)).toBe(0);
    expect(store.getHeldForSettlement(JOB_URI, NOW + 1)).toBeNull();
    expect(store.getHeldForSettlement(AUTH_URI, NOW + 1)).toBeNull();
    expect(store.tracksRepo(REQUESTER)).toBe(false);
    // Nobody else's.
    expect(store.getHeldForSettlement(otherJob, NOW + 1)).not.toBeNull();
  });

  it("tells every watcher of that account's rows, and no other account's", () => {
    const store = requester(NOW + HOUR);
    // An account whose DID begins with the same characters.
    const lookalike = `at://${REQUESTER}2/${PROFILE}/self`;
    put(store, lookalike);
    put(store, `at://${PROVIDER}/${PROFILE}/self`);
    setAside(store, REQUESTER, "deleted");
    const onRow = store.watchRow(JOB_URI);
    const onRowNotThereYet = store.watchRow(`at://${REQUESTER}/${JOB}/j2`);
    const onLookalike = store.watchRow(lookalike);
    const onOther = store.watchRow(`at://${PROVIDER}/${PROFILE}/self`);

    drain((limit) => store.purgeRepoRows(REQUESTER, limit));

    expect(onRow.changed()).toBe(true);
    expect(onRowNotThereYet.changed()).toBe(true);
    expect(onLookalike.changed()).toBe(false);
    expect(onOther.changed()).toBe(false);
  });
});

describe("a watch that is open while an account's rows move", () => {
  it("is not told when the rows are set aside or brought back, and a write then lands where the account's standing says", () => {
    const store = requester(NOW + HOUR);
    const watch = store.watchRow(JOB_URI);

    // Neither move changes what the repo holds.
    setAside(store, REQUESTER);
    expect(watch.changed()).toBe(false);

    // A proof that lands now goes with the account's other rows.
    put(store, JOB_URI, jobBody({ model: "while-aside" }));
    expect(store.get(JOB_URI)).toBeNull();
    expect(store.getEvenIfSetAside(JOB_URI)).toMatchObject({ body: { model: "while-aside" } });
    expect(countIn(store, "records", REQUESTER)).toBe(0);

    const again = store.watchRow(JOB_URI);
    restore(store, REQUESTER);
    expect(again.changed()).toBe(false);

    // And one that lands after the account is back is served.
    put(store, JOB_URI, jobBody({ model: "after" }));
    expect(store.get(JOB_URI)).toMatchObject({ body: { model: "after" } });
    expect(countIn(store, "records_set_aside", REQUESTER)).toBe(0);
  });
});
