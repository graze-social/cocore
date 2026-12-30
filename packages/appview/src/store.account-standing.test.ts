// Store-level tests for account standing: rows that are set aside are in no
// read, come back intact, and a purge removes one account's rows and nobody
// else's.

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { Store } from "./store.ts";

const ALICE = "did:plc:alice000000000000000000";
const BOB = "did:plc:bob00000000000000000000";
const RECEIPT = "dev.cocore.compute.receipt";
const PROFILE = "dev.cocore.account.profile";
const PROVIDER = "dev.cocore.compute.provider";
const JOB = "dev.cocore.compute.job";
const CAROL = "did:plc:carol0000000000000000000";

function dbPath(): string {
  return join(mkdtempSync(join(tmpdir(), "cocore-standing-")), "appview.db");
}

function put(store: Store, repo: string, collection: string, rkey: string, body: object = {}) {
  const uri = `at://${repo}/${collection}/${rkey}`;
  store.upsert({ uri, cid: `cid-${rkey}`, collection, repo, rkey, body });
  return uri;
}

function countIn(store: Store, table: "records" | "records_set_aside", repo: string): number {
  const row = store.db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE repo = ?`).get(repo) as {
    n: number;
  };
  return row.n;
}

/** Run a limited step to the end, the way the follower does. */
function drain(step: (limit: number) => number, limit = 1_000): number {
  let total = 0;
  for (;;) {
    const n = step(limit);
    if (n === 0) return total;
    total += n;
  }
}

describe("setting an account's rows aside", () => {
  it("takes them out of every read and leaves other accounts alone", () => {
    const store = new Store(dbPath());
    const aliceProfile = put(store, ALICE, PROFILE, "self", { handle: "alice.test" });
    put(store, ALICE, PROVIDER, "m1", { machineLabel: "alice-mac" });
    const aliceReceipt = put(store, ALICE, RECEIPT, "r1", { requester: BOB });
    const bobProfile = put(store, BOB, PROFILE, "self", { handle: "bob.test" });
    const bobReceipt = put(store, BOB, RECEIPT, "r1", { requester: ALICE });

    store.markRepoInactive(ALICE, "deactivated");
    expect(drain((n) => store.setAsideRows(ALICE, n))).toBe(3);

    expect(store.get(aliceProfile)).toBeNull();
    expect(store.get(aliceReceipt)).toBeNull();
    expect(store.listByCollection(RECEIPT).map((r) => r.uri)).toEqual([bobReceipt]);
    expect(store.listByCollection(PROVIDER)).toEqual([]);
    expect(store.getProfile(ALICE)).toBeNull();
    expect(store.listAccounts().accounts.map((a) => a.did)).toEqual([BOB]);
    expect(countIn(store, "records_set_aside", ALICE)).toBe(3);

    // Bob's rows are untouched, including his receipt that names Alice.
    expect(store.get(bobProfile)).not.toBeNull();
    expect(store.get(bobReceipt)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBe("deactivated");
    expect(store.inactiveStatus(BOB)).toBeNull();
    expect(store.inactiveRepos()).toEqual([ALICE]);
    store.db.close();
  });

  it("brings them back exactly as they were, indexed_at included", () => {
    const store = new Store(dbPath());
    const uri = put(store, ALICE, RECEIPT, "r1", { model: "m" });
    store.db
      .prepare(`UPDATE records SET indexed_at = '2026-01-02 03:04:05' WHERE uri = ?`)
      .run(uri);
    const before = store.get(uri);

    store.markRepoInactive(ALICE, "takendown");
    drain((n) => store.setAsideRows(ALICE, n));
    expect(store.get(uri)).toBeNull();

    expect(drain((n) => store.restoreRows(ALICE, n))).toBe(1);
    store.clearRepoInactive(ALICE);

    expect(store.get(uri)).toEqual(before);
    expect(store.get(uri)?.indexedAt).toBe("2026-01-02 03:04:05");
    expect(countIn(store, "records_set_aside", ALICE)).toBe(0);
    expect(store.inactiveStatus(ALICE)).toBeNull();
    store.db.close();
  });

  it("moves no more than the limit per call, so a large account is done in steps", () => {
    const store = new Store(dbPath());
    for (let i = 0; i < 7; i++) put(store, ALICE, RECEIPT, `r${i}`);
    put(store, BOB, RECEIPT, "r0");
    store.markRepoInactive(ALICE, "suspended");

    expect(store.setAsideRows(ALICE, 3)).toBe(3);
    expect(countIn(store, "records", ALICE)).toBe(4);
    expect(store.setAsideRows(ALICE, 3)).toBe(3);
    expect(store.setAsideRows(ALICE, 3)).toBe(1);
    expect(store.setAsideRows(ALICE, 3)).toBe(0);
    expect(countIn(store, "records_set_aside", ALICE)).toBe(7);

    expect(store.restoreRows(ALICE, 5)).toBe(5);
    expect(store.restoreRows(ALICE, 5)).toBe(2);
    expect(store.restoreRows(ALICE, 5)).toBe(0);
    expect(countIn(store, "records", ALICE)).toBe(7);
    expect(countIn(store, "records", BOB)).toBe(1);
    store.db.close();
  });

  it("finds an account's rows through the repo index, without sorting them", () => {
    const store = new Store(dbPath());
    for (const table of ["records", "records_set_aside"]) {
      const plan = store.db
        .prepare(
          `EXPLAIN QUERY PLAN SELECT rowid FROM ${table} WHERE repo = ? ORDER BY rowid LIMIT ?`,
        )
        .all(ALICE, 10) as Array<{ detail: string }>;
      const detail = plan.map((p) => p.detail).join(" | ");
      expect(detail, table).toContain("repo_idx");
      expect(detail, table).not.toContain("TEMP B-TREE");
    }
    store.db.close();
  });
});

describe("writes for an account that is set aside", () => {
  it("join its other rows instead of being served, and return with them", () => {
    const store = new Store(dbPath());
    put(store, ALICE, RECEIPT, "r1");
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));

    // A replayed old commit, or a new one before the PDS has been asked.
    const late = put(store, ALICE, RECEIPT, "r2");
    // A versioned record takes the guarded path.
    const versioned = put(store, ALICE, PROVIDER, "m1", { createdAt: "2026-06-01T00:00:00Z" });
    expect(store.get(late)).toBeNull();
    expect(store.get(versioned)).toBeNull();
    expect(countIn(store, "records", ALICE)).toBe(0);
    expect(countIn(store, "records_set_aside", ALICE)).toBe(3);

    // The version guard still holds inside the set-aside table.
    put(store, ALICE, PROVIDER, "m1", { createdAt: "2026-05-01T00:00:00Z", stale: true });
    drain((n) => store.restoreRows(ALICE, n));
    store.clearRepoInactive(ALICE);

    expect(store.get(late)).not.toBeNull();
    expect(store.get(versioned)?.body).toEqual({ createdAt: "2026-06-01T00:00:00Z" });
    store.db.close();
  });

  it("are served as usual for everyone else", () => {
    const store = new Store(dbPath());
    store.markRepoInactive(ALICE, "deactivated");
    const uri = put(store, BOB, RECEIPT, "r1");
    expect(store.get(uri)).not.toBeNull();
    store.db.close();
  });

  it("a deleted record does not come back with the account", () => {
    const store = new Store(dbPath());
    const kept = put(store, ALICE, RECEIPT, "r1");
    const deleted = put(store, ALICE, RECEIPT, "r2");
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));

    expect(store.delete(deleted)).toBe(true);
    expect(store.delete(deleted)).toBe(false);
    drain((n) => store.restoreRows(ALICE, n));
    store.clearRepoInactive(ALICE);

    expect(store.get(kept)).not.toBeNull();
    expect(store.get(deleted)).toBeNull();
    store.db.close();
  });

  it("a newer version that arrives before its row has been moved is not overwritten by the move", () => {
    const store = new Store(dbPath());
    const uri = put(store, ALICE, PROVIDER, "m1", { createdAt: "2026-06-01T00:00:00Z", v: 1 });
    put(store, ALICE, RECEIPT, "r1");
    store.markRepoInactive(ALICE, "deactivated");

    // Marked, nothing moved yet: the row this replaces is still served.
    put(store, ALICE, PROVIDER, "m1", { createdAt: "2026-06-02T00:00:00Z", v: 2 });
    expect(store.get(uri)).toBeNull();
    expect(countIn(store, "records", ALICE)).toBe(1);

    drain((n) => store.setAsideRows(ALICE, n));
    drain((n) => store.restoreRows(ALICE, n));
    store.clearRepoInactive(ALICE);
    expect(store.get(uri)?.body).toEqual({ createdAt: "2026-06-02T00:00:00Z", v: 2 });
    store.db.close();
  });

  it("an older replay that arrives before its row has been moved does not replace it", () => {
    const store = new Store(dbPath());
    const uri = put(store, ALICE, PROVIDER, "m1", { createdAt: "2026-06-02T00:00:00Z", v: 2 });
    store.markRepoInactive(ALICE, "deactivated");
    put(store, ALICE, PROVIDER, "m1", { createdAt: "2026-06-01T00:00:00Z", v: 1 });

    drain((n) => store.setAsideRows(ALICE, n));
    drain((n) => store.restoreRows(ALICE, n));
    store.clearRepoInactive(ALICE);
    expect(store.get(uri)?.body).toEqual({ createdAt: "2026-06-02T00:00:00Z", v: 2 });
    store.db.close();
  });

  it("a write that arrives while the rows are on their way back is not lost", () => {
    const store = new Store(dbPath());
    const uri = put(store, ALICE, RECEIPT, "r1", { v: 1 });
    put(store, ALICE, RECEIPT, "r2");
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));

    // The first batch brings r1 back. The account is still marked, so the
    // update that follows is set aside.
    expect(store.restoreRows(ALICE, 1)).toBe(1);
    expect(store.get(uri)?.body).toEqual({ v: 1 });
    put(store, ALICE, RECEIPT, "r1", { v: 2 });
    expect(store.get(uri)).toBeNull();

    drain((n) => store.restoreRows(ALICE, n));
    store.clearRepoInactive(ALICE);
    expect(store.get(uri)?.body).toEqual({ v: 2 });
    expect(countIn(store, "records_set_aside", ALICE)).toBe(0);
    store.db.close();
  });

  it("a row already served for the same URI wins over the set-aside copy", () => {
    const store = new Store(dbPath());
    const uri = put(store, ALICE, RECEIPT, "r1", { v: "old" });
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));
    // A served row can only appear here if the mark was cleared first.
    store.clearRepoInactive(ALICE);
    put(store, ALICE, RECEIPT, "r1", { v: "new" });

    expect(drain((n) => store.restoreRows(ALICE, n))).toBe(1);
    expect(store.get(uri)?.body).toEqual({ v: "new" });
    expect(countIn(store, "records_set_aside", ALICE)).toBe(0);
    store.db.close();
  });
});

describe("purging a deleted account", () => {
  it("removes every row it owns, served or set aside, and nobody else's", () => {
    const store = new Store(dbPath());
    put(store, ALICE, PROFILE, "self");
    put(store, ALICE, RECEIPT, "r1");
    put(store, ALICE, RECEIPT, "r2");
    // Bob served Alice: the receipt is in BOB's repo and names her.
    const bobReceipt = put(store, BOB, RECEIPT, "r9", { requester: ALICE, provider: BOB });
    const bobProfile = put(store, BOB, PROFILE, "self");

    // One of Alice's rows is already set aside when the deletion lands.
    store.markRepoInactive(ALICE, "deactivated");
    store.setAsideRows(ALICE, 1);

    expect(drain((n) => store.purgeRepoRows(ALICE, n), 2)).toBe(3);
    store.clearRepoInactive(ALICE);

    expect(countIn(store, "records", ALICE)).toBe(0);
    expect(countIn(store, "records_set_aside", ALICE)).toBe(0);
    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(store.get(bobReceipt)).not.toBeNull();
    expect(store.get(bobProfile)).not.toBeNull();
    store.db.close();
  });

  it("differs from purgeForDid, which also removes other people's records naming the DID", () => {
    const store = new Store(dbPath());
    put(store, ALICE, PROFILE, "self");
    const bobReceipt = put(store, BOB, RECEIPT, "r9", { requester: ALICE });
    const copy = new Store(dbPath());
    put(copy, ALICE, PROFILE, "self");
    const copyReceipt = put(copy, BOB, RECEIPT, "r9", { requester: ALICE });

    drain((n) => store.purgeRepoRows(ALICE, n));
    copy.purgeForDid(ALICE);

    expect(store.get(bobReceipt)).not.toBeNull();
    expect(copy.get(copyReceipt)).toBeNull();
    store.db.close();
    copy.db.close();
  });

  it("purgeForDid also wipes the DID's rows that are set aside", () => {
    const store = new Store(dbPath());
    put(store, ALICE, RECEIPT, "r1");
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));

    expect(store.purgeForDid(ALICE)).toBe(1);
    expect(countIn(store, "records_set_aside", ALICE)).toBe(0);
    store.db.close();
  });

  it("purgeForDid removes set-aside rows that name the DID, so they do not return with their owner", () => {
    const store = new Store(dbPath());
    // Bob is a provider. Two of his receipts name Alice, one names Carol.
    const forAlice = put(store, BOB, RECEIPT, "r1", { requester: ALICE, provider: BOB });
    const byAlice = put(store, BOB, RECEIPT, "r2", { requester: CAROL, provider: ALICE });
    const forCarol = put(store, BOB, RECEIPT, "r3", { requester: CAROL, provider: BOB });
    // Bob deactivates, so all three are set aside.
    store.markRepoInactive(BOB, "deactivated");
    drain((n) => store.setAsideRows(BOB, n));

    // Alice wipes her data while Bob is away.
    expect(store.purgeForDid(ALICE)).toBe(2);

    // Bob returns. What named Alice does not come back with him.
    drain((n) => store.restoreRows(BOB, n));
    store.clearRepoInactive(BOB);
    expect(store.get(forAlice)).toBeNull();
    expect(store.get(byAlice)).toBeNull();
    expect(store.get(forCarol)).not.toBeNull();
    store.db.close();
  });

  it("purgeForDid leaves nothing about the DID in the standing tables", () => {
    const store = new Store(dbPath());
    put(store, ALICE, RECEIPT, "r1");
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));
    store.queueAccountCheck(ALICE);
    store.clearRepoInactive(BOB, true);
    store.markRepoInactive(BOB, "suspended");
    store.queueAccountCheck(BOB);

    store.purgeForDid(ALICE);

    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(store.tracksRepo(ALICE)).toBe(false);
    // Bob's marks are his own.
    expect(store.inactiveRepos()).toEqual([BOB]);
    expect(store.pendingAccountChecks()).toEqual([BOB]);
    expect(store.restoredRepos()).toEqual([BOB]);

    store.clearRepoInactive(ALICE, true);
    store.purgeForDid(ALICE);
    expect(store.restoredRepos()).toEqual([BOB]);
    store.db.close();
  });
});

describe("reading a set-aside row for settlement", () => {
  it("getEvenIfSetAside finds it; get and the lists do not", () => {
    const store = new Store(dbPath());
    const job = put(store, ALICE, JOB, "j1", { model: "m" });
    const served = store.get(job);
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));

    expect(store.get(job)).toBeNull();
    expect(store.listByCollection(JOB, 10)).toEqual([]);
    expect(store.getEvenIfSetAside(job)).toEqual(served);
    store.db.close();
  });

  it("prefers the served row, and finds nothing for a URI in neither table", () => {
    const store = new Store(dbPath());
    const job = put(store, ALICE, JOB, "j1", { v: "served" });
    // A stale copy left in the set-aside table by some earlier fault.
    store.db
      .prepare(
        `INSERT INTO records_set_aside (uri, cid, collection, repo, rkey, body)
           VALUES (?, 'old', ?, ?, 'j1', '{"v":"aside"}')`,
      )
      .run(job, JOB, ALICE);

    expect(store.getEvenIfSetAside(job)?.body).toEqual({ v: "served" });
    expect(store.getEvenIfSetAside(`at://${ALICE}/${JOB}/none`)).toBeNull();
    store.db.close();
  });
});

describe("accounts whose rows came back", () => {
  it("are listed once for the settlement pipeline, across a reopen, until it has looked", () => {
    const path = dbPath();
    const store = new Store(path);
    store.markRepoInactive(ALICE, "deactivated");
    store.markRepoInactive(BOB, "deactivated");
    store.clearRepoInactive(ALICE, true);
    store.clearRepoInactive(ALICE, true);
    // Purged, not restored: nothing to look at.
    store.clearRepoInactive(BOB);
    expect(store.inactiveRepos()).toEqual([]);
    store.db.close();

    const reopened = new Store(path);
    expect(reopened.restoredRepos()).toEqual([ALICE]);
    reopened.clearRestoredRepo(ALICE);
    expect(reopened.restoredRepos()).toEqual([]);
    reopened.db.close();
  });

  it("listRepoRecords pages through one account's served records of one collection", () => {
    const store = new Store(dbPath());
    const mine = [1, 2, 3, 4, 5].map((n) => put(store, ALICE, RECEIPT, `r${n}`, { n }));
    put(store, ALICE, PROFILE, "self");
    put(store, BOB, RECEIPT, "r1");

    const seen: string[] = [];
    let after: number | null = 0;
    let pages = 0;
    while (after !== null) {
      const page = store.listRepoRecords(ALICE, RECEIPT, after, 2);
      seen.push(...page.records.map((r) => r.uri));
      after = page.next;
      pages += 1;
    }
    expect(seen).toEqual(mine);
    expect(pages).toBe(3);
    expect(store.listRepoRecords(ALICE, RECEIPT, 0, 10).records[0]?.body).toEqual({ n: 1 });

    // Rows that are set aside are not served, so they are not listed.
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));
    expect(store.listRepoRecords(ALICE, RECEIPT, 0, 10)).toEqual({ records: [], next: null });
    store.db.close();
  });

  it("listRepoRecords reads through the repo index, without sorting", () => {
    const store = new Store(dbPath());
    const plan = store.db
      .prepare(
        `EXPLAIN QUERY PLAN
           SELECT uri FROM records WHERE repo = ? AND rowid > ? AND collection = ?
           ORDER BY rowid LIMIT ?`,
      )
      .all(ALICE, 0, RECEIPT, 10) as Array<{ detail: string }>;
    const detail = plan.map((r) => r.detail).join(" | ");
    expect(detail).toContain("records_repo");
    expect(detail).not.toContain("TEMP B-TREE");
    store.db.close();
  });
});

describe("tracking and queued checks", () => {
  it("tracks an account with served rows or set-aside rows, and no other", () => {
    const store = new Store(dbPath());
    expect(store.tracksRepo(ALICE)).toBe(false);
    put(store, ALICE, RECEIPT, "r1");
    // Bob is only named in Alice's record: the index holds nothing he owns.
    put(store, ALICE, RECEIPT, "r2", { requester: BOB });
    expect(store.tracksRepo(ALICE)).toBe(true);
    expect(store.tracksRepo(BOB)).toBe(false);

    store.markRepoInactive(ALICE, "takendown");
    drain((n) => store.setAsideRows(ALICE, n));
    expect(store.tracksRepo(ALICE)).toBe(true);
    store.db.close();
  });

  it("remembers when a status was first seen, and starts again when the status changes", () => {
    const store = new Store(dbPath());
    const t0 = Date.UTC(2026, 11, 1);
    const day = 24 * 60 * 60 * 1000;
    expect(store.inactiveStanding(ALICE)).toBeNull();

    store.markRepoInactive(ALICE, "deleted", t0);
    // Marked again with the same status, as every later check does.
    store.markRepoInactive(ALICE, "deleted", t0 + 3 * day);
    expect(store.inactiveStanding(ALICE)).toEqual({ status: "deleted", sinceMs: t0 });

    store.markRepoInactive(ALICE, "deactivated", t0 + 4 * day);
    expect(store.inactiveStanding(ALICE)).toEqual({
      status: "deactivated",
      sinceMs: t0 + 4 * day,
    });
    store.markRepoInactive(ALICE, "deleted", t0 + 5 * day);
    expect(store.inactiveStanding(ALICE)).toEqual({ status: "deleted", sinceMs: t0 + 5 * day });
    expect(store.inactiveRepos("deleted")).toEqual([ALICE]);
    expect(store.inactiveRepos("deactivated")).toEqual([]);
    store.db.close();
  });

  it("reads a time SQLite wrote, and counts one it cannot read as no time at all", () => {
    const store = new Store(dbPath());
    store.markRepoInactive(ALICE, "deleted");
    const set = (since: string) =>
      store.db.prepare(`UPDATE inactive_repos SET since = ? WHERE did = ?`).run(since, ALICE);

    set("2026-12-01 00:00:00");
    expect(store.inactiveStanding(ALICE)?.sinceMs).toBe(Date.UTC(2026, 11, 1));
    set("not a time");
    expect(store.inactiveStanding(ALICE)?.sinceMs).toBe(0);
    store.db.close();
  });

  it("queued checks are kept once per account and survive a reopen", () => {
    const path = dbPath();
    const store = new Store(path);
    store.queueAccountCheck(ALICE);
    store.queueAccountCheck(ALICE);
    store.queueAccountCheck(BOB);
    store.db.close();

    const reopened = new Store(path);
    expect(reopened.pendingAccountChecks().sort()).toEqual([ALICE, BOB].sort());
    reopened.clearAccountCheck(ALICE);
    expect(reopened.pendingAccountChecks()).toEqual([BOB]);
    reopened.db.close();
  });

  it("opens a database written before these tables existed", () => {
    const path = dbPath();
    const old = new Store(path);
    const uri = put(old, ALICE, RECEIPT, "r1");
    old.db.exec(
      `DROP TABLE records_set_aside; DROP TABLE inactive_repos; DROP TABLE account_checks;
       DROP TABLE restored_repos;`,
    );
    old.db.close();

    const store = new Store(path);
    expect(store.get(uri)).not.toBeNull();
    expect(store.tracksRepo(ALICE)).toBe(true);
    expect(store.inactiveRepos()).toEqual([]);
    expect(store.restoredRepos()).toEqual([]);
    store.db.close();
  });
});

describe("walking the accounts the index serves", () => {
  function walk(store: Store): string[] {
    const out: string[] = [];
    for (let did = store.nextServedRepo(""); did !== null; did = store.nextServedRepo(did)) {
      out.push(did);
    }
    return out;
  }

  it("gives each account once, in DID order, however many rows it has", () => {
    const store = new Store(dbPath());
    expect(store.nextServedRepo("")).toBeNull();
    put(store, BOB, RECEIPT, "r1");
    for (let i = 0; i < 40; i++) put(store, ALICE, RECEIPT, `r${i}`);
    put(store, ALICE, PROFILE, "self");

    expect(walk(store)).toEqual([ALICE, BOB]);
    store.db.close();
  });

  it("leaves out an account whose rows are set aside", () => {
    const store = new Store(dbPath());
    put(store, ALICE, RECEIPT, "r1");
    put(store, BOB, RECEIPT, "r1");
    store.markRepoInactive(ALICE, "deactivated");
    drain((n) => store.setAsideRows(ALICE, n));

    expect(walk(store)).toEqual([BOB]);
    store.db.close();
  });

  it("reaches the next account with one index seek, not a walk over the rows", () => {
    const store = new Store(dbPath());
    const plan = store.db
      .prepare(`EXPLAIN QUERY PLAN SELECT repo FROM records WHERE repo > ? ORDER BY repo LIMIT 1`)
      .all(ALICE) as Array<{ detail: string }>;
    const detail = plan.map((p) => p.detail).join(" | ");
    expect(detail).toMatch(/SEARCH records USING COVERING INDEX records_repo\w*idx \(repo>\?\)/);
    expect(detail).not.toContain("TEMP B-TREE");
    store.db.close();
  });
});
