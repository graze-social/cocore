// The list of deletes that could not be proven.
//
// A row is removed only on a signed proof that its record is gone. When the
// author's PDS serves no such proof, the row stays and the store remembers
// the path, so the proof can be asked for again (the asking is the account
// follower's: indexer/account-status.deletes.test.ts). These tests are about
// what the list holds and when an entry leaves it: it must not outgrow the
// index, and it must not outlive the row it is about.

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { Store } from "./store.ts";

const ALICE = "did:plc:alice";
const BOB = "did:plc:bob";
const PROFILE = "dev.cocore.account.profile";
const FRIEND = "dev.cocore.account.friend";
const JOB = "dev.cocore.compute.job";
const RECEIPT = "dev.cocore.compute.receipt";

const pathOf = (did: string, collection: string, rkey: string) => ({ did, collection, rkey });
const uriOf = (did: string, collection: string, rkey: string) =>
  `at://${did}/${collection}/${rkey}`;

function put(
  store: Store,
  did: string,
  collection: string,
  rkey: string,
  body: Record<string, unknown> = {},
): string {
  const uri = uriOf(did, collection, rkey);
  store.upsert({ uri, cid: `cid-${rkey}`, collection, repo: did, rkey, body });
  return uri;
}

function drain(step: (limit: number) => number): void {
  while (step(1_000) > 0) {
    // Until nothing is left.
  }
}

const remembered = (store: Store, did: string) => store.unprovenDeletes(did).map((d) => d.uri);

describe("Store.noteUnprovenDelete", () => {
  it("remembers the path of a row the index serves, and leaves the row", () => {
    const store = new Store(":memory:");
    const uri = put(store, ALICE, FRIEND, "f1");

    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    expect(store.get(uri)).not.toBeNull();
    expect(store.unprovenDeletes(ALICE)).toEqual([
      { uri, did: ALICE, collection: FRIEND, rkey: "f1", asked: 0 },
    ]);
    expect(store.unprovenDeleteCount()).toBe(1);
    expect(store.unprovenDeletes(BOB)).toEqual([]);
  });

  it("remembers the path of a row that is set aside", () => {
    const store = new Store(":memory:");
    const uri = put(store, ALICE, FRIEND, "f1");
    store.markRepoInactive(ALICE, "deactivated");
    drain((limit) => store.setAsideRows(ALICE, limit));

    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    expect(remembered(store, ALICE)).toEqual([uri]);
  });

  it("remembers nothing for a path the index holds no row at, so the list cannot outgrow the index", () => {
    const store = new Store(":memory:");
    put(store, ALICE, FRIEND, "f1");

    for (let i = 0; i < 100; i++) store.noteUnprovenDelete(pathOf(ALICE, FRIEND, `never-${i}`));
    store.noteUnprovenDelete(pathOf(BOB, FRIEND, "f1"));

    expect(store.unprovenDeleteCount()).toBe(0);
  });

  it("keeps one entry, and its count, when the same delete is heard of again", () => {
    const store = new Store(":memory:");
    const uri = put(store, ALICE, FRIEND, "f1");
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));
    expect(store.unprovenDeleteAskedAgain(uri)).toBe(1);
    expect(store.unprovenDeleteAskedAgain(uri)).toBe(2);

    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    expect(store.unprovenDeletes(ALICE)).toMatchObject([{ uri, asked: 2 }]);
    // Nothing to count for a path that is not remembered.
    expect(store.unprovenDeleteAskedAgain(uriOf(ALICE, FRIEND, "other"))).toBe(0);
  });

  it("tells a proof that is on its way for that row that the row has moved on", () => {
    // A write route fetched a proof that the record is in the repo. A delete
    // the index could not prove arrived afterwards. The proof may be the
    // older of the two, so it must not be applied.
    const store = new Store(":memory:");
    const uri = put(store, ALICE, FRIEND, "f1");
    const watch = store.watchRow(uri);
    const other = store.watchRow(uriOf(ALICE, FRIEND, "f2"));

    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    expect(watch.changed()).toBe(true);
    expect(other.changed()).toBe(false);
    watch.close();
    other.close();
  });

  it("lists an account's entries a page at a time, in URI order", () => {
    const store = new Store(":memory:");
    const uris = ["a", "b", "c", "d", "e"].map((rkey) => put(store, ALICE, FRIEND, rkey));
    for (const rkey of ["e", "c", "a", "d", "b"]) {
      store.noteUnprovenDelete(pathOf(ALICE, FRIEND, rkey));
    }

    const first = store.unprovenDeletes(ALICE, "", 2).map((d) => d.uri);
    const second = store.unprovenDeletes(ALICE, first.at(-1), 2).map((d) => d.uri);
    const third = store.unprovenDeletes(ALICE, second.at(-1), 2).map((d) => d.uri);

    expect([...first, ...second, ...third]).toEqual(uris);
    expect(store.unprovenDeletes(ALICE, third.at(-1), 2)).toEqual([]);
  });
});

describe("a remembered delete is forgotten", () => {
  it("when the row is removed on proof", () => {
    const store = new Store(":memory:");
    const uri = put(store, ALICE, FRIEND, "f1");
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    expect(store.delete(uri)).toBe(true);

    expect(store.unprovenDeleteCount()).toBe(0);
  });

  it("when a set-aside row is removed on proof", () => {
    const store = new Store(":memory:");
    const uri = put(store, ALICE, FRIEND, "f1");
    store.markRepoInactive(ALICE, "deactivated");
    drain((limit) => store.setAsideRows(ALICE, limit));
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    expect(store.delete(uri)).toBe(true);

    expect(store.unprovenDeleteCount()).toBe(0);
    expect(store.getEvenIfSetAside(uri)).toBeNull();
  });

  it("when the record is written again", () => {
    const store = new Store(":memory:");
    // One record with a version to compare and one without: the two write
    // paths.
    const versioned = put(store, ALICE, FRIEND, "f1", { createdAt: "2026-12-01T00:00:00Z" });
    const plain = put(store, ALICE, PROFILE, "self");
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));
    store.noteUnprovenDelete(pathOf(ALICE, PROFILE, "self"));

    put(store, ALICE, FRIEND, "f1", { createdAt: "2026-12-02T00:00:00Z" });
    put(store, ALICE, PROFILE, "self", { displayName: "Alice" });

    expect(store.unprovenDeleteCount()).toBe(0);
    expect(store.get(versioned)).not.toBeNull();
    expect(store.get(plain)).not.toBeNull();
  });

  it("when the record is written again for an account whose rows are set aside", () => {
    const store = new Store(":memory:");
    put(store, ALICE, FRIEND, "f1", { createdAt: "2026-12-01T00:00:00Z" });
    put(store, ALICE, PROFILE, "self");
    store.markRepoInactive(ALICE, "deactivated");
    drain((limit) => store.setAsideRows(ALICE, limit));
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));
    store.noteUnprovenDelete(pathOf(ALICE, PROFILE, "self"));

    put(store, ALICE, FRIEND, "f1", { createdAt: "2026-12-02T00:00:00Z" });
    put(store, ALICE, PROFILE, "self", { displayName: "Alice" });

    expect(store.unprovenDeleteCount()).toBe(0);
  });

  it("but not by a write that is older than the row and is not applied", () => {
    // A replayed commit from before the delete proves nothing about now.
    const store = new Store(":memory:");
    const uri = put(store, ALICE, FRIEND, "f1", { createdAt: "2026-12-02T00:00:00Z" });
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    put(store, ALICE, FRIEND, "f1", { createdAt: "2026-12-01T00:00:00Z" });

    expect(remembered(store, ALICE)).toEqual([uri]);
  });

  it("when the account's rows are removed for good, and nobody else's entry with them", () => {
    const store = new Store(":memory:");
    put(store, ALICE, FRIEND, "f1");
    put(store, ALICE, FRIEND, "f2");
    put(store, ALICE, PROFILE, "self");
    const bobs = put(store, BOB, FRIEND, "f1");
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));
    store.noteUnprovenDelete(pathOf(BOB, FRIEND, "f1"));
    store.markRepoInactive(ALICE, "deleted");
    drain((limit) => store.setAsideRows(ALICE, limit));
    // One more arrives while the rows are waiting out the grace period.
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f2"));
    expect(remembered(store, ALICE)).toHaveLength(2);

    // One row at a time: an entry must not survive between two batches.
    expect(store.purgeRepoRows(ALICE, 1)).toBe(1);
    expect(remembered(store, ALICE)).toEqual([]);
    drain((limit) => store.purgeRepoRows(ALICE, limit));
    store.clearRepoInactive(ALICE);

    expect(remembered(store, ALICE)).toEqual([]);
    expect(remembered(store, BOB)).toEqual([bobs]);
  });

  it("when the account's data is wiped, with the entries of rows the wipe took from other repos", () => {
    const store = new Store(":memory:");
    put(store, ALICE, JOB, "j1");
    put(store, ALICE, FRIEND, "f1");
    // BOB's receipt for ALICE's job goes with a wipe of ALICE. His own
    // friend record does not.
    const receipt = put(store, BOB, RECEIPT, "r1", { requester: ALICE });
    const bobsFriend = put(store, BOB, FRIEND, "f1");
    store.noteUnprovenDelete(pathOf(ALICE, JOB, "j1"));
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));
    store.noteUnprovenDelete(pathOf(BOB, RECEIPT, "r1"));
    store.noteUnprovenDelete(pathOf(BOB, FRIEND, "f1"));

    store.purgeForDid(ALICE);

    expect(store.get(receipt)).toBeNull();
    expect(remembered(store, ALICE)).toEqual([]);
    expect(remembered(store, BOB)).toEqual([bobsFriend]);
    expect(store.unprovenDeleteCount()).toBe(1);
  });

  it("when a wiped account's rows were set aside", () => {
    const store = new Store(":memory:");
    put(store, ALICE, FRIEND, "f1");
    store.markRepoInactive(ALICE, "deactivated");
    drain((limit) => store.setAsideRows(ALICE, limit));
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    store.purgeForDid(ALICE);

    expect(store.unprovenDeleteCount()).toBe(0);
  });
});

describe("a remembered delete stays", () => {
  it("while its account's rows are set aside and when they come back", () => {
    const store = new Store(":memory:");
    const uri = put(store, ALICE, FRIEND, "f1");
    put(store, ALICE, FRIEND, "f2");
    store.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));

    store.markRepoInactive(ALICE, "deactivated");
    drain((limit) => store.setAsideRows(ALICE, limit));
    expect(remembered(store, ALICE)).toEqual([uri]);

    drain((limit) => store.restoreRows(ALICE, limit));
    store.clearRepoInactive(ALICE, true);
    expect(remembered(store, ALICE)).toEqual([uri]);
    // Nothing was proven, so the row is where the account's other rows are.
    expect(store.get(uri)).not.toBeNull();
  });

  it("across a restart", () => {
    // An account can stay inactive for months, and the process does not.
    const path = join(mkdtempSync(join(tmpdir(), "cocore-unproven-")), "appview.db");
    const before = new Store(path);
    const uri = put(before, ALICE, FRIEND, "f1");
    before.noteUnprovenDelete(pathOf(ALICE, FRIEND, "f1"));
    expect(before.unprovenDeleteAskedAgain(uri)).toBe(1);
    before.db.close();

    const after = new Store(path);
    expect(after.unprovenDeletes(ALICE)).toEqual([
      { uri, did: ALICE, collection: FRIEND, rkey: "f1", asked: 1 },
    ]);
    after.db.close();
  });
});
