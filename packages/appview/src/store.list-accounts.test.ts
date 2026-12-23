// `Store.listAccounts` (the member directory) against a plain-JS statement of
// what it is meant to return, and against the one property that matters for
// the service around it: it must never read the whole `records` table.
//
// `better-sqlite3` is synchronous and the AppView is one process, so a
// directory read that scans `records` stops every other request for as long
// as it runs. `records` grows with every job on the network; the directory
// grows with members. These tests hold the query to the second.

import { test, vi } from "vitest";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Store } from "./store.ts";

type ListOptions = NonNullable<Parameters<Store["listAccounts"]>[0]>;

function tempDbPath(): string {
  return join(mkdtempSync(join(tmpdir(), "cocore-list-accounts-")), "appview.db");
}

/** Index one record with a chosen `indexed_at` (the column defaults to "now",
 *  which would put every record of a test in the same second). */
function put(
  store: Store,
  repo: string,
  collection: string,
  rkey: string,
  indexedAt: string,
  body: Record<string, unknown> = {},
): void {
  const uri = `at://${repo}/${collection}/${rkey}`;
  store.upsert({ uri, cid: `cid-${repo}-${collection}-${rkey}`, collection, repo, rkey, body });
  store.db.prepare(`UPDATE records SET indexed_at = ? WHERE uri = ?`).run(indexedAt, uri);
}

const PROFILE = "dev.cocore.account.profile";
const GRANT = "dev.cocore.account.tokenGrant";
const FRIEND = "dev.cocore.account.friend";
const PROVIDER = "dev.cocore.compute.provider";
const JOB = "dev.cocore.compute.job";
const RECEIPT = "dev.cocore.compute.receipt";

/** A small directory with every shape the query has to get right. */
function seededStore(): Store {
  const store = new Store(tempDbPath());

  // alice: profile first, then jobs. Friends with bob and carol.
  put(store, "did:plc:alice", PROFILE, "self", "2026-05-01 10:00:00", { handle: "alice.test" });
  put(store, "did:plc:alice", JOB, "j1", "2026-05-03 08:00:00");
  put(store, "did:plc:alice", JOB, "j2", "2026-05-09 08:00:00");
  put(store, "did:plc:alice", FRIEND, "f1", "2026-05-03 09:00:00", { subject: "did:plc:bob" });
  put(store, "did:plc:alice", FRIEND, "f2", "2026-05-03 09:00:01", { subject: "did:plc:carol" });

  // bob: a provider with two machines and a mixed-case handle. His friend
  // record names dave; it must not affect what ALICE sees.
  put(store, "did:plc:bob", GRANT, "self", "2026-05-02 09:00:00");
  put(store, "did:plc:bob", PROFILE, "self", "2026-05-02 09:00:05", {
    handle: "Bob99.test",
    displayName: "Bob",
    avatarUrl: "https://example.test/bob.png",
  });
  put(store, "did:plc:bob", PROVIDER, "m1", "2026-05-04 00:00:00", { machineLabel: "one" });
  put(store, "did:plc:bob", PROVIDER, "m2", "2026-05-04 00:00:01", { machineLabel: "two" });
  put(store, "did:plc:bob", RECEIPT, "r1", "2026-05-08 00:00:00");
  put(store, "did:plc:bob", FRIEND, "f1", "2026-05-08 00:00:01", { subject: "did:plc:dave" });

  // carol: jobs only, never published a profile.
  put(store, "did:plc:carol", JOB, "j1", "2026-05-05 00:00:00");
  put(store, "did:plc:carol", JOB, "j2", "2026-05-07 00:00:00");

  // dave: a profile and nothing else.
  put(store, "did:plc:dave", PROFILE, "self", "2026-05-06 12:00:00", { handle: "dave.test" });

  // erin and frank: indexed in the same second, so they tie on both orders.
  put(store, "did:plc:frank", GRANT, "self", "2026-05-07 00:00:00");
  put(store, "did:plc:erin", GRANT, "self", "2026-05-07 00:00:00");

  // ghost: only a record outside dev.cocore.*, and the newest row in the
  // table. Not a member.
  put(store, "did:plc:ghost", "app.bsky.feed.post", "p1", "2026-05-12 00:00:00");

  // heidi: her earliest and latest records are outside dev.cocore.*. She
  // joined when her first cocore record was indexed, and her last activity
  // is her latest record of ANY collection.
  put(store, "did:plc:heidi", "app.bsky.actor.profile", "self", "2026-04-01 00:00:00");
  put(store, "did:plc:heidi", GRANT, "self", "2026-05-02 08:00:00");
  put(store, "did:plc:heidi", PROVIDER, "m1", "2026-05-02 08:00:01", { machineLabel: "h" });
  put(store, "did:plc:heidi", "app.bsky.feed.post", "p1", "2026-05-11 00:00:00");

  return store;
}

interface ExpectedRow {
  did: string;
  joinedAt: string;
  lastActivityAt: string;
  providerCount: number;
  handle: string | null;
}

/** What the directory is DEFINED to return, worked out in JS from the raw
 *  rows: no SQL shared with the implementation. */
function expectedDirectory(
  store: Store,
  opts: ListOptions,
): { total: number; rows: ExpectedRow[] } {
  const raw = store.db
    .prepare(`SELECT repo, collection, indexed_at AS at, body FROM records`)
    .all() as Array<{ repo: string; collection: string; at: string; body: string }>;

  const byRepo = new Map<string, typeof raw>();
  for (const r of raw) byRepo.set(r.repo, [...(byRepo.get(r.repo) ?? []), r]);

  let rows: ExpectedRow[] = [];
  for (const [did, recs] of byRepo) {
    const cocore = recs.filter((r) => r.collection.toLowerCase().startsWith("dev.cocore."));
    if (cocore.length === 0) continue; // not a member
    const profile = recs.find((r) => r.collection === PROFILE);
    const handle = profile ? (JSON.parse(profile.body) as { handle?: unknown }).handle : null;
    rows.push({
      did,
      joinedAt: cocore.map((r) => r.at).reduce((a, b) => (a < b ? a : b)),
      lastActivityAt: recs.map((r) => r.at).reduce((a, b) => (a > b ? a : b)),
      providerCount: recs.filter((r) => r.collection === PROVIDER).length,
      handle: typeof handle === "string" && handle.length > 0 ? handle : null,
    });
  }

  const viewer = opts.viewerDid ?? "";
  if (viewer) rows = rows.filter((r) => r.did !== viewer);
  if (opts.excludeViewerFriends && viewer) {
    const friends = new Set(
      (byRepo.get(viewer) ?? [])
        .filter((r) => r.collection === FRIEND)
        .map((r) => (JSON.parse(r.body) as { subject?: unknown }).subject),
    );
    rows = rows.filter((r) => !friends.has(r.did));
  }
  if (opts.providersOnly) rows = rows.filter((r) => r.providerCount > 0);
  const needle = opts.query?.trim().replace(/^@/, "").toLowerCase() ?? "";
  if (needle.length > 0) {
    rows = rows.filter(
      (r) =>
        (r.handle ?? "").toLowerCase().includes(needle) || r.did.toLowerCase().includes(needle),
    );
  }

  const key = (r: ExpectedRow) => (opts.sortBy === "newest" ? r.joinedAt : r.lastActivityAt);
  rows.sort((a, b) => {
    if (key(a) !== key(b)) return key(a) > key(b) ? -1 : 1; // newest first
    return a.did < b.did ? -1 : a.did > b.did ? 1 : 0; // ties: by DID
  });

  const limit = Math.min(Math.max(opts.limit ?? 24, 1), 100);
  const offset = Math.max(opts.offset ?? 0, 0);
  return { total: rows.length, rows: rows.slice(offset, offset + limit) };
}

test("listAccounts matches the directory's definition for every option", () => {
  const store = seededStore();
  const viewers: Array<Pick<ListOptions, "viewerDid" | "excludeViewerFriends">> = [
    {},
    { viewerDid: "did:plc:alice" },
    { viewerDid: "did:plc:alice", excludeViewerFriends: true },
    { viewerDid: "did:plc:dave", excludeViewerFriends: true }, // no friend records
    { excludeViewerFriends: true }, // no viewer: the flag means nothing
  ];
  const queries = [undefined, "ali", "@BOB", "did:plc:c", "  .test ", "zzz"];
  const pages = [
    { limit: 100, offset: 0 },
    { limit: 2, offset: 0 },
    { limit: 2, offset: 2 },
    { limit: 3, offset: 5 },
    {}, // the defaults
  ];

  let checked = 0;
  for (const sortBy of ["recent", "newest"] as const) {
    for (const providersOnly of [false, true]) {
      for (const viewer of viewers) {
        for (const query of queries) {
          for (const page of pages) {
            const opts: ListOptions = { sortBy, providersOnly, query, ...viewer, ...page };
            const want = expectedDirectory(store, opts);
            const got = store.listAccounts(opts);
            assert.deepEqual(
              {
                total: got.total,
                rows: got.accounts.map((a) => ({
                  did: a.did,
                  joinedAt: a.joinedAt,
                  lastActivityAt: a.lastActivityAt,
                  providerCount: a.providerCount,
                  handle: a.handle,
                })),
              },
              want,
              `options ${JSON.stringify(opts)}`,
            );
            for (const a of got.accounts) assert.equal(a.isProvider, a.providerCount > 0);
            checked += 1;
          }
        }
      }
    }
  }
  assert.equal(checked, 2 * 2 * viewers.length * queries.length * pages.length);
  store.db.close();
});

test("listAccounts: membership and both timestamps", () => {
  const store = seededStore();
  const { accounts, total } = store.listAccounts({ limit: 100 });
  const by = new Map(accounts.map((a) => [a.did, a]));

  // A repo with no dev.cocore.* record is not a member, however recent.
  assert.equal(by.has("did:plc:ghost"), false);
  assert.equal(total, 7);

  // joinedAt is the earliest COCORE record; lastActivityAt is the latest
  // record of any collection.
  assert.equal(by.get("did:plc:heidi")?.joinedAt, "2026-05-02 08:00:00");
  assert.equal(by.get("did:plc:heidi")?.lastActivityAt, "2026-05-11 00:00:00");
  assert.equal(accounts[0]?.did, "did:plc:heidi");

  // A member with a single record joined and was last active at that moment.
  assert.equal(by.get("did:plc:dave")?.joinedAt, "2026-05-06 12:00:00");
  assert.equal(by.get("did:plc:dave")?.lastActivityAt, "2026-05-06 12:00:00");

  // Profile fields come through; a member without a profile has none.
  assert.equal(by.get("did:plc:bob")?.handle, "Bob99.test");
  assert.equal(by.get("did:plc:bob")?.displayName, "Bob");
  assert.equal(by.get("did:plc:bob")?.avatarUrl, "https://example.test/bob.png");
  assert.equal(by.get("did:plc:bob")?.providerCount, 2);
  assert.equal(by.get("did:plc:carol")?.handle, null);
  store.db.close();
});

test("listAccounts on an empty index returns an empty directory", () => {
  const store = new Store(tempDbPath());
  assert.deepEqual(store.listAccounts(), { accounts: [], total: 0 });
  assert.deepEqual(store.listAccounts({ providersOnly: true, query: "a" }), {
    accounts: [],
    total: 0,
  });
  store.db.close();
});

test("listAccounts pages through members that tie without repeating or skipping one", () => {
  const store = new Store(tempDbPath());
  // Thirteen members indexed in the same second, as a backfill produces.
  const dids = Array.from({ length: 13 }, (_, i) => `did:plc:tie${String(i).padStart(2, "0")}`);
  for (const did of [...dids].reverse()) put(store, did, GRANT, "self", "2026-05-01 00:00:00");

  for (const sortBy of ["recent", "newest"] as const) {
    const seen: string[] = [];
    for (let offset = 0; offset < dids.length; offset += 5) {
      const page = store.listAccounts({ sortBy, limit: 5, offset });
      assert.equal(page.total, dids.length);
      seen.push(...page.accounts.map((a) => a.did));
    }
    assert.deepEqual(seen, dids, `sortBy=${sortBy}: pages cover every member once, in DID order`);
  }
  store.db.close();
});

test("listAccounts never scans the records table, nor all of one repo", () => {
  const store = seededStore();
  const prepare = vi.spyOn(store.db, "prepare");
  const optionSets: ListOptions[] = [
    {},
    { sortBy: "newest", limit: 60 },
    { providersOnly: true },
    { query: "ali" },
    { viewerDid: "did:plc:alice", excludeViewerFriends: true },
    { viewerDid: "did:plc:alice", excludeViewerFriends: true, providersOnly: true, query: "b" },
  ];
  for (const opts of optionSets) store.listAccounts(opts);
  const statements = [...new Set(prepare.mock.calls.map((c) => String(c[0])))];
  prepare.mockRestore();
  // Count + page for each distinct WHERE, plus the friend lookup.
  assert.ok(statements.length >= 2 * 4, `captured ${statements.length} statements`);

  let readsOfRecords = 0;
  let usesRepoIndexedIdx = 0;
  for (const sql of statements) {
    const placeholders = Array.from({ length: (sql.match(/\?/g) ?? []).length }, () => "");
    const plan = (
      store.db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...placeholders) as Array<{
        detail: string;
      }>
    ).map((r) => r.detail);
    for (const step of plan) {
      if (!/\brecords\b/.test(step.replace(/records_\w+/g, ""))) continue;
      readsOfRecords += 1;
      // "SCAN records" is a pass over the table (or over a whole index of
      // it); every read here must instead be a SEARCH: an index seek.
      assert.match(
        step,
        /^SEARCH records USING (COVERING )?INDEX /,
        `plan step "${step}" of:\n${sql}`,
      );
      // A search on `repo` alone is not a seek either: it reads every row of
      // that repo, and one provider's repo can be a large share of the table.
      assert.doesNotMatch(
        step,
        /\(repo=\?\)$/,
        `plan step "${step}" reads every record of one repo, in:\n${sql}`,
      );
      if (step.includes("records_repo_indexed_idx")) usesRepoIndexedIdx += 1;
    }
  }
  assert.ok(readsOfRecords > 0, "the plans read records at all");
  assert.ok(usesRepoIndexedIdx > 0, "the timestamps come from records_repo_indexed_idx");
  store.db.close();
});

test("the friend lookup returns the viewer's own subjects, read through the collection", () => {
  const store = seededStore();
  // Malformed friend records are skipped, not passed into the filter.
  put(store, "did:plc:alice", FRIEND, "f3", "2026-05-03 09:00:02", { subject: "" });
  put(store, "did:plc:alice", FRIEND, "f4", "2026-05-03 09:00:03", { subject: 7 });
  put(store, "did:plc:alice", FRIEND, "f5", "2026-05-03 09:00:04", {});

  assert.deepEqual(store.listViewerFriendSubjects("did:plc:alice").sort(), [
    "did:plc:bob",
    "did:plc:carol",
  ]);
  assert.deepEqual(store.listViewerFriendSubjects("did:plc:bob"), ["did:plc:dave"]);
  assert.deepEqual(store.listViewerFriendSubjects("did:plc:carol"), []);
  assert.deepEqual(store.listViewerFriendSubjects("did:plc:nobody"), []);
  assert.deepEqual(store.listViewerFriendSubjects(""), []);

  const prepare = vi.spyOn(store.db, "prepare");
  store.listViewerFriendSubjects("did:plc:alice");
  const sql = String(prepare.mock.calls[0]?.[0]);
  prepare.mockRestore();
  const plan = (
    store.db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all("") as Array<{ detail: string }>
  ).map((r) => r.detail);
  assert.deepEqual(plan, [
    "SEARCH records USING INDEX records_collection_indexed_idx (collection=?)",
  ]);
  store.db.close();
});

test("the directory's index holds every row and is used by nothing but listAccounts", () => {
  const store = seededStore();

  // Partial on a condition every row meets: nothing is left out of it.
  const inIndex = store.db
    .prepare(
      `SELECT COUNT(*) AS n FROM records INDEXED BY records_repo_indexed_idx
       WHERE indexed_at >= ''`,
    )
    .get() as { n: number };
  const inTable = store.db.prepare(`SELECT COUNT(*) AS n FROM records`).get() as { n: number };
  assert.equal(inIndex.n, inTable.n);
  assert.ok(inTable.n > 0);

  // Every other read keeps the plan it had before the index existed. A plain
  // (repo, indexed_at) index fails this: SQLite then routes the
  // `repo = ? AND collection = ?` lookups through it and reads all of a
  // repo's rows to find the few of one collection.
  const prepare = vi.spyOn(store.db, "prepare");
  store.listViewerFriendSubjects("did:plc:alice");
  store.get("at://did:plc:alice/dev.cocore.account.profile/self");
  store.listByCollection(PROVIDER);
  store.getProfile("did:plc:bob");
  store.getProviderLatency("did:plc:bob");
  store.latencyOverview();
  store.listIncomingFriends("did:plc:bob");
  store.listFriendEdges();
  const statements = [...new Set(prepare.mock.calls.map((c) => String(c[0])))];
  prepare.mockRestore();
  assert.ok(statements.length >= 5, `captured ${statements.length} statements`);

  const planOf = (sql: string): string[] => {
    const placeholders = Array.from({ length: (sql.match(/\?/g) ?? []).length }, () => "");
    return (
      store.db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all(...placeholders) as Array<{
        detail: string;
      }>
    ).map((r) => r.detail);
  };
  const withIndex = statements.map(planOf);
  for (const plan of withIndex) {
    assert.ok(
      !plan.some((step) => step.includes("records_repo_indexed_idx")),
      `another statement uses the directory's index: ${plan.join(" | ")}`,
    );
  }
  store.db.exec(`DROP INDEX records_repo_indexed_idx`);
  assert.deepEqual(statements.map(planOf), withIndex, "plans with and without the index");
  store.db.close();
});

test("listAccounts: an index written by an earlier build gains the new index on open", () => {
  const path = tempDbPath();
  const before = new Store(path);
  put(before, "did:plc:alice", PROFILE, "self", "2026-05-01 10:00:00", { handle: "alice.test" });
  put(before, "did:plc:alice", JOB, "j1", "2026-05-03 08:00:00");
  // What a database created before this index existed looks like.
  before.db.exec(`DROP INDEX records_repo_indexed_idx`);
  assert.throws(() => before.listAccounts(), /no such index: records_repo_indexed_idx/);
  before.db.close();

  const after = new Store(path);
  const index = after.db
    .prepare(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?`)
    .get("records_repo_indexed_idx") as { sql: string } | undefined;
  assert.match(
    index?.sql ?? "",
    /ON records\s*\(\s*repo\s*,\s*indexed_at\s*\)\s*WHERE indexed_at >= ''/,
  );
  const { accounts, total } = after.listAccounts();
  assert.equal(total, 1);
  assert.equal(accounts[0]?.did, "did:plc:alice");
  assert.equal(accounts[0]?.joinedAt, "2026-05-01 10:00:00");
  assert.equal(accounts[0]?.lastActivityAt, "2026-05-03 08:00:00");
  after.db.close();
});
