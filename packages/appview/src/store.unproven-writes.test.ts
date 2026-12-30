// The list of writes that could not be proven.
//
// A record is indexed only on a signed proof that its repo holds it. When
// the author's PDS serves no such proof, nothing is indexed and the store
// remembers the hint, so the proof can be asked for again (the asking is the
// account follower's: indexer/account-status.unproven-writes.test.ts). These
// tests are about what the list holds and when an entry leaves it. Unlike
// the list of deletes there is no row to tie an entry to, so what bounds it
// is tested here: it takes hints only for accounts the index holds rows for,
// and only so many per account.

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { Store, UNPROVEN_WRITES_PER_REPO } from "./store.ts";

const ALICE = "did:plc:alice";
const BOB = "did:plc:bob";
const CAROL = "did:plc:carol";
const PROFILE = "dev.cocore.account.profile";
const FRIEND = "dev.cocore.account.friend";

const uriOf = (did: string, collection: string, rkey: string) =>
  `at://${did}/${collection}/${rkey}`;

function put(
  store: Store,
  did: string,
  collection: string,
  rkey: string,
  body: Record<string, unknown> = {},
  cid = `cid-${rkey}`,
): string {
  const uri = uriOf(did, collection, rkey);
  store.upsert({ uri, cid, collection, repo: did, rkey, body });
  return uri;
}

/** The index hears of a write of ALICE's (or `did`'s) it cannot prove. */
function hear(store: Store, rkey: string, cid = `cid-${rkey}`, did = ALICE) {
  return store.noteUnprovenWrite({ did, collection: FRIEND, rkey, cid });
}

const listed = (store: Store, did = ALICE) =>
  store.unprovenWrites(did).map((w) => `${w.rkey} ${w.cid} ${w.asked}`);

/** A store in which ALICE has one served row. */
function withAlice(): Store {
  const store = new Store(":memory:");
  put(store, ALICE, PROFILE, "self");
  return store;
}

describe("Store.noteUnprovenWrite", () => {
  it("remembers the hint for an account with served rows, and indexes nothing", () => {
    const store = withAlice();

    expect(hear(store, "f1")).toBe("noted");

    expect(listed(store)).toEqual(["f1 cid-f1 0"]);
    expect(store.unprovenWrite(uriOf(ALICE, FRIEND, "f1"))).toMatchObject({
      did: ALICE,
      collection: FRIEND,
      rkey: "f1",
      cid: "cid-f1",
    });
    expect(store.getEvenIfSetAside(uriOf(ALICE, FRIEND, "f1"))).toBeNull();
    expect(store.unprovenWriteCount()).toBe(1);
    store.db.close();
  });

  it("remembers the hint for an account whose rows are set aside", () => {
    const store = withAlice();
    store.markRepoInactive(ALICE, "deactivated");
    while (store.setAsideRows(ALICE, 100) > 0);

    expect(hear(store, "f1")).toBe("noted");

    expect(listed(store)).toEqual(["f1 cid-f1 0"]);
    store.db.close();
  });

  it("remembers nothing for an account the index holds no rows for", () => {
    const store = withAlice();

    expect(hear(store, "f1", "cid-f1", BOB)).toBe("unknown account");

    expect(store.unprovenWriteCount()).toBe(0);
    expect(store.tracksRepo(BOB)).toBe(false);
    store.db.close();
  });

  it("keeps one entry for a path: a newer hint takes its place and its count starts again", () => {
    const store = withAlice();
    const uri = uriOf(ALICE, FRIEND, "f1");
    hear(store, "f1", "cid-a");
    expect(store.unprovenWriteAskedAgain(uri)).toBe(1);
    expect(store.unprovenWriteAskedAgain(uri)).toBe(2);

    // The same hint heard again (a replay) changes nothing.
    expect(hear(store, "f1", "cid-a")).toBe("noted");
    expect(listed(store)).toEqual(["f1 cid-a 2"]);

    // A newer one is a new question.
    expect(hear(store, "f1", "cid-b")).toBe("noted");
    expect(listed(store)).toEqual(["f1 cid-b 0"]);
    expect(store.unprovenWriteCount()).toBe(1);
    store.db.close();
  });

  it("remembers only so many for one account, and other accounts are not crowded out", () => {
    const store = withAlice();
    put(store, BOB, PROFILE, "self");
    for (let i = 0; i < UNPROVEN_WRITES_PER_REPO; i += 1) {
      expect(hear(store, `w${i}`)).toBe("noted");
    }

    expect(hear(store, "one-too-many")).toBe("full");
    expect(store.unprovenWriteCount()).toBe(UNPROVEN_WRITES_PER_REPO);
    expect(store.unprovenWrite(uriOf(ALICE, FRIEND, "one-too-many"))).toBeNull();

    // A newer hint for a path that is listed is still taken.
    expect(hear(store, "w0", "cid-newer")).toBe("noted");
    expect(store.unprovenWrite(uriOf(ALICE, FRIEND, "w0"))?.cid).toBe("cid-newer");
    // And so is another account's.
    expect(hear(store, "f1", "cid-f1", BOB)).toBe("noted");

    // Room is made when an entry goes.
    store.forgetUnprovenWrite(uriOf(ALICE, FRIEND, "w1"));
    expect(hear(store, "one-too-many")).toBe("noted");
    store.db.close();
  });

  it("tells a proof that is on its way for that path that something newer was heard of", () => {
    const store = withAlice();
    const watch = store.watchRow(uriOf(ALICE, FRIEND, "f1"));
    const other = store.watchRow(uriOf(ALICE, FRIEND, "f2"));

    hear(store, "f1");

    expect(watch.changed()).toBe(true);
    expect(other.changed()).toBe(false);
    watch.close();
    other.close();
    store.db.close();
  });

  it("lists an account's entries a page at a time, in URI order", () => {
    const store = withAlice();
    put(store, BOB, PROFILE, "self");
    for (const rkey of ["c", "a", "e", "b", "d"]) hear(store, rkey);
    hear(store, "z", "cid-z", BOB);

    const first = store.unprovenWrites(ALICE, "", 2);
    expect(first.map((w) => w.rkey)).toEqual(["a", "b"]);
    const second = store.unprovenWrites(ALICE, first.at(-1)!.uri, 2);
    expect(second.map((w) => w.rkey)).toEqual(["c", "d"]);
    const third = store.unprovenWrites(ALICE, second.at(-1)!.uri, 2);
    expect(third.map((w) => w.rkey)).toEqual(["e"]);
    expect(store.unprovenWrites(ALICE, third.at(-1)!.uri, 2)).toEqual([]);
    store.db.close();
  });

  it("names the accounts that have an entry, each once", () => {
    const store = withAlice();
    put(store, BOB, PROFILE, "self");
    put(store, CAROL, PROFILE, "self");
    hear(store, "f1");
    hear(store, "f2");
    hear(store, "f1", "cid-f1", CAROL);

    expect(store.unprovenWriteRepos()).toEqual([ALICE, CAROL]);
    store.db.close();
  });
});

describe("a remembered write is forgotten", () => {
  it("when a write at its path is proven and indexed", () => {
    const store = withAlice();
    hear(store, "f1", "cid-a");

    put(store, ALICE, FRIEND, "f1", {}, "cid-a");

    expect(listed(store)).toEqual([]);
    store.db.close();
  });

  it("when a write at its path is proven for an account whose rows are set aside", () => {
    const store = withAlice();
    store.markRepoInactive(ALICE, "suspended");
    while (store.setAsideRows(ALICE, 100) > 0);
    hear(store, "f1", "cid-a");

    put(store, ALICE, FRIEND, "f1", {}, "cid-a");

    expect(listed(store)).toEqual([]);
    expect(store.getEvenIfSetAside(uriOf(ALICE, FRIEND, "f1"))).not.toBeNull();
    store.db.close();
  });

  it("but not by a write that is older than the row and is not applied", () => {
    const store = withAlice();
    put(store, ALICE, FRIEND, "f1", { createdAt: "2026-12-02T00:00:00Z" }, "cid-a");
    hear(store, "f1", "cid-b");

    put(store, ALICE, FRIEND, "f1", { createdAt: "2026-12-01T00:00:00Z" }, "cid-old");

    expect(listed(store)).toEqual(["f1 cid-b 0"]);
    expect(store.get(uriOf(ALICE, FRIEND, "f1"))?.cid).toBe("cid-a");
    store.db.close();
  });

  it("when a delete at its path is proven, row or no row", () => {
    const store = withAlice();
    hear(store, "f1");
    put(store, ALICE, FRIEND, "f2", {}, "cid-old");
    hear(store, "f2", "cid-new");

    expect(store.delete(uriOf(ALICE, FRIEND, "f1"))).toBe(false);
    expect(store.delete(uriOf(ALICE, FRIEND, "f2"))).toBe(true);

    expect(listed(store)).toEqual([]);
    store.db.close();
  });

  it("when asked to, and with a CID only while that is the CID remembered", () => {
    const store = withAlice();
    const uri = uriOf(ALICE, FRIEND, "f1");
    hear(store, "f1", "cid-b");

    store.forgetUnprovenWrite(uri, "cid-a");
    expect(listed(store)).toEqual(["f1 cid-b 0"]);
    store.forgetUnprovenWrite(uri, "cid-b");
    expect(listed(store)).toEqual([]);

    hear(store, "f1", "cid-c");
    store.forgetUnprovenWrite(uri);
    expect(listed(store)).toEqual([]);
    // Counting an entry that is gone counts nothing.
    expect(store.unprovenWriteAskedAgain(uri)).toBe(0);
    store.db.close();
  });

  it("when the account's rows are removed for good, and nobody else's entry with them", () => {
    const store = withAlice();
    put(store, BOB, PROFILE, "self");
    hear(store, "f1");
    hear(store, "f1", "cid-f1", BOB);
    const watch = store.watchRow(uriOf(ALICE, FRIEND, "f1"));

    while (store.purgeRepoRows(ALICE, 100) > 0);

    expect(listed(store)).toEqual([]);
    expect(listed(store, BOB)).toEqual(["f1 cid-f1 0"]);
    // A proof that was on its way is of a repo the index has dropped.
    expect(watch.changed()).toBe(true);
    expect(store.tracksRepo(ALICE)).toBe(false);
    watch.close();
    store.db.close();
  });

  it("when the account's data is wiped", () => {
    const store = withAlice();
    put(store, BOB, PROFILE, "self");
    hear(store, "f1");
    hear(store, "f1", "cid-f1", BOB);

    store.purgeForDid(ALICE);

    expect(listed(store)).toEqual([]);
    expect(listed(store, BOB)).toEqual(["f1 cid-f1 0"]);
    expect(store.tracksRepo(ALICE)).toBe(false);
    store.db.close();
  });
});

describe("a remembered write stays", () => {
  it("while its account's rows are set aside and when they come back", () => {
    const store = withAlice();
    hear(store, "f1");

    store.markRepoInactive(ALICE, "deactivated");
    while (store.setAsideRows(ALICE, 100) > 0);
    expect(listed(store)).toEqual(["f1 cid-f1 0"]);

    while (store.restoreRows(ALICE, 100) > 0);
    store.clearRepoInactive(ALICE, true);
    expect(listed(store)).toEqual(["f1 cid-f1 0"]);
    store.db.close();
  });

  it("and keeps its account followed when the account's last row goes", () => {
    const store = withAlice();
    hear(store, "f1");

    expect(store.delete(uriOf(ALICE, PROFILE, "self"))).toBe(true);

    // No rows, and still something to ask its PDS about.
    expect(store.nextServedRepo("")).toBeNull();
    expect(store.tracksRepo(ALICE)).toBe(true);
    // Nothing new is taken for it, though: it holds no rows now.
    expect(hear(store, "f2")).toBe("unknown account");
    store.forgetUnprovenWrite(uriOf(ALICE, FRIEND, "f1"));
    expect(store.tracksRepo(ALICE)).toBe(false);
    store.db.close();
  });

  it("across a restart", () => {
    const path = join(mkdtempSync(join(tmpdir(), "cocore-unproven-writes-")), "appview.db");
    const before = new Store(path);
    put(before, ALICE, PROFILE, "self");
    hear(before, "f1", "cid-a");
    before.unprovenWriteAskedAgain(uriOf(ALICE, FRIEND, "f1"));
    before.db.close();

    const after = new Store(path);
    expect(listed(after)).toEqual(["f1 cid-a 1"]);
    after.db.close();
  });
});
