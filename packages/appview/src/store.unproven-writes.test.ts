// The list of writes that could not be proven.
//
// A record is indexed only on a signed proof that its repo holds it. When
// the author's PDS serves no such proof, nothing is indexed and the store
// remembers the path, so what it holds can be asked for again (the asking is
// the account follower's: indexer/account-status.unproven-writes.test.ts).
// These tests are about what the list holds and when an entry leaves it.
// Unlike the list of deletes there is no row to tie an entry to, so what
// bounds it is tested here: it takes paths only for accounts the index holds
// rows for, only so many per account, and for a served account only for so
// long.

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
function hear(store: Store, rkey: string, cid = `cid-${rkey}`, did = ALICE, nowMs?: number) {
  return store.noteUnprovenWrite({ did, collection: FRIEND, rkey, cid }, nowMs);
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

  it("leaves a proof that is on its way for that path alone: nothing was written", () => {
    const store = withAlice();
    const watch = store.watchRow(uriOf(ALICE, FRIEND, "f1"));

    hear(store, "f1");
    hear(store, "f1", "cid-newer");
    // Nor for an account it remembers nothing for.
    const stranger = store.watchRow(uriOf(BOB, FRIEND, "f1"));
    hear(store, "f1", "cid-f1", BOB);

    // A good proof of the record, already fetched by a write route, is
    // still applied.
    expect(watch.changed()).toBe(false);
    expect(stranger.changed()).toBe(false);
    watch.close();
    stranger.close();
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

  it("names the accounts that have an entry and no served row, each once", () => {
    const store = withAlice();
    put(store, BOB, PROFILE, "self");
    put(store, CAROL, PROFILE, "self");
    hear(store, "f1");
    hear(store, "f2");
    hear(store, "f1", "cid-f1", BOB);
    hear(store, "f1", "cid-f1", CAROL);
    // ALICE and BOB have rows that are served: a sweep asks about them.
    expect(store.unservedReposWithUnprovenWrites()).toEqual([]);

    // ALICE's last row goes, and CAROL's are set aside.
    store.delete(uriOf(ALICE, PROFILE, "self"));
    store.markRepoInactive(CAROL, "deactivated");
    while (store.setAsideRows(CAROL, 100) > 0);

    expect(store.unservedReposWithUnprovenWrites()).toEqual([ALICE, CAROL]);
    store.db.close();
  });
});

describe("a remembered write is forgotten", () => {
  it("when the write it names is proven and indexed", () => {
    const store = withAlice();
    hear(store, "f1", "cid-a");

    put(store, ALICE, FRIEND, "f1", {}, "cid-a");

    expect(listed(store)).toEqual([]);
    store.db.close();
  });

  it("but not when a write of another CID is: the proof of that one may be the older", () => {
    const store = withAlice();
    hear(store, "f1", "cid-b");

    put(store, ALICE, FRIEND, "f1", {}, "cid-a");

    // The path is still read again, and the repo says which it holds.
    expect(listed(store)).toEqual(["f1 cid-b 0"]);
    store.db.close();
  });

  it("when the write it names is proven for an account whose rows are set aside", () => {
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

  it("but not when a delete at its path is proven: the proof of absence may be the older", () => {
    const store = withAlice();
    hear(store, "f1");
    put(store, ALICE, FRIEND, "f2", {}, "cid-old");
    hear(store, "f2", "cid-new");

    expect(store.delete(uriOf(ALICE, FRIEND, "f1"))).toBe(false);
    expect(store.delete(uriOf(ALICE, FRIEND, "f2"))).toBe(true);

    expect(listed(store)).toEqual(["f1 cid-f1 0", "f2 cid-new 0"]);
    store.db.close();
  });

  it("when asked to, and with a count only if no hint for the path was heard since", () => {
    const store = withAlice();
    const uri = uriOf(ALICE, FRIEND, "f1");
    hear(store, "f1", "cid-a");
    const read = store.unprovenWrite(uri)!;
    expect(read.heard).toBe(0);

    // The same hint is heard again: the same bytes, written once more.
    hear(store, "f1", "cid-a");
    store.forgetUnprovenWrite(uri, read.heard);
    expect(listed(store)).toEqual(["f1 cid-a 0"]);
    // Another write of the path counts as heard too.
    const again = store.unprovenWrite(uri)!;
    hear(store, "f1", "cid-b");
    store.forgetUnprovenWrite(uri, again.heard);
    expect(listed(store)).toEqual(["f1 cid-b 0"]);

    store.forgetUnprovenWrite(uri, store.unprovenWrite(uri)!.heard);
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
    // No new path is taken for it, though: it holds no rows now.
    expect(hear(store, "f2")).toBe("unknown account");
    // Another hint for the path that is remembered still brings it up to
    // date.
    expect(hear(store, "f1", "cid-newer")).toBe("noted");
    expect(listed(store)).toEqual(["f1 cid-newer 0"]);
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

describe("how long a write stays remembered", () => {
  const DAY = 24 * 60 * 60 * 1000;
  const T = Date.UTC(2026, 11, 1);

  it("is counted from when it was heard of, and a served account's old ones go", () => {
    const store = withAlice();
    hear(store, "old", "cid-old", ALICE, T);
    hear(store, "new", "cid-new", ALICE, T + 3 * DAY);

    expect(store.dropStaleUnprovenWrites(T)).toBe(0);
    expect(store.dropStaleUnprovenWrites(T + DAY)).toBe(1);

    expect(listed(store)).toEqual(["new cid-new 0"]);
    store.db.close();
  });

  it("is not counted again when the same hint is heard again, and is when another is", () => {
    const store = withAlice();
    hear(store, "f1", "cid-a", ALICE, T);
    hear(store, "f2", "cid-a", ALICE, T);
    // A replay of the same hint, and a new write of the other record.
    hear(store, "f1", "cid-a", ALICE, T + 5 * DAY);
    hear(store, "f2", "cid-b", ALICE, T + 5 * DAY);

    expect(store.dropStaleUnprovenWrites(T + DAY)).toBe(1);

    expect(listed(store)).toEqual(["f2 cid-b 0"]);
    store.db.close();
  });

  it("does not run out for an account whose rows are set aside, and starts when they return", () => {
    const store = withAlice();
    put(store, BOB, PROFILE, "self");
    hear(store, "f1", "cid-f1", ALICE, T);
    hear(store, "f1", "cid-f1", BOB, T);
    store.markRepoInactive(ALICE, "deactivated");
    while (store.setAsideRows(ALICE, 100) > 0);

    // A year on. BOB's is long stale. ALICE's has waited for her return.
    expect(store.dropStaleUnprovenWrites(T + 365 * DAY)).toBe(1);
    expect(listed(store)).toEqual(["f1 cid-f1 0"]);
    expect(listed(store, BOB)).toEqual([]);

    // She is back, and her PDS can be asked from now.
    while (store.restoreRows(ALICE, 100) > 0);
    store.clearRepoInactive(ALICE, true);
    store.unprovenWritesAskableFrom(ALICE, T + 365 * DAY);
    expect(store.dropStaleUnprovenWrites(T + 365 * DAY)).toBe(0);
    expect(store.dropStaleUnprovenWrites(T + 366 * DAY)).toBe(1);
    store.db.close();
  });
});
