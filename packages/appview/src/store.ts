// SQLite store for indexed cocore records.
//
// We index a flattened view of provider/attestation/receipt/settlement
// records keyed by their AT URI + CID. Original record bodies are kept
// as a JSON column so verifyReceipt can re-canonicalize them on demand.
//
// Postgres parity is not done here — the `Store` interface is the seam
// for swapping. M3 ships a Postgres adapter for production deployments.

import Database from "better-sqlite3";
import type { Database as DB } from "better-sqlite3";

/** Pull a record body's `createdAt` (RFC3339 string) if present. Provider
 *  and job records carry one; the provider agent stamps a fresh value on
 *  every (re-)publish, and the console stamps one on every owner edit, so
 *  for those collections `createdAt` is a monotonic "last-published-at"
 *  version we can order conflicting writes by. Records without it (e.g.
 *  receipts, attestations) return null and fall back to last-writer-wins. */
function bodyCreatedAt(body: unknown): string | null {
  if (!body || typeof body !== "object") return null;
  const v = (body as Record<string, unknown>)["createdAt"];
  return typeof v === "string" && v.length > 0 ? v : null;
}

/** Whether an incoming record version is STRICTLY older than the one we
 *  already hold. Compared as parsed instants (not lexicographically) so
 *  producers that serialize `createdAt` at different sub-second precisions
 *  still order correctly. Unparseable timestamps compare as "not older" so
 *  we never silently drop a write we can't reason about. Equal instants are
 *  NOT older — the later arrival still wins, preserving idempotent replay. */
function isStaleVersion(incoming: string, existing: string): boolean {
  const a = Date.parse(incoming);
  const b = Date.parse(existing);
  if (Number.isNaN(a) || Number.isNaN(b)) return false;
  return a < b;
}

export interface IndexedRecord {
  uri: string;
  cid: string;
  collection: string;
  repo: string; // owning DID
  rkey: string;
  body: unknown; // record body (for re-canonicalization)
  indexedAt: string;
}

/** Joined-record shape returned by `Store.listAccounts`. One row per
 *  signed-up DID, with profile fields denormalized so the UI can
 *  render a card without a per-row profile lookup. */
export interface AccountSummary {
  did: string;
  /** Profile-record handle, if the user has published a profile. May
   *  be stale relative to PLC; consumers should treat it as a display
   *  hint, not authoritative. */
  handle: string | null;
  displayName: string | null;
  /** Display URL — either the legacy `avatarUrl` string or null. Blob
   *  refs are NOT resolved here because they need the owning PDS's
   *  base URL; the console resolves them. */
  avatarUrl: string | null;
  /** When the DID's first `dev.cocore.account.tokenGrant` was indexed
   *  — effectively, signup time. */
  joinedAt: string;
  /** Most recent indexed activity of any kind by this DID — profile
   *  edit, job submission, receipt, provider record. Used as the
   *  default sort. */
  lastActivityAt: string;
  /** Number of `dev.cocore.compute.provider` records this DID owns.
   *  Non-zero means they're running an agent; the UI tags those with
   *  a "provider" badge. */
  providerCount: number;
  isProvider: boolean;
}

/** Per-machine row included in `ProfilePagePayload.machines`. Lifts
 *  the fields a profile-page UI cares about out of the provider
 *  record body so the page can render without a per-row decode. */
interface ProfileMachineSummary {
  rkey: string;
  machineLabel: string | null;
  chip: string | null;
  ramGB: number | null;
  supportedModels: string[];
  active: boolean | null;
  createdAt: string | null;
  trustLevel: string | null;
}

/** Last 52 ISO weeks (UTC Monday → Sunday), oldest bucket first.
 *  All counts are derived from AppView `indexed_at` (ingestion time),
 *  not on-chain claim timestamps, unless otherwise noted. */
export interface ProfileWeekSeries {
  /** UTC calendar date (YYYY-MM-DD) of the Monday starting bucket 0. */
  oldestWeekStart: string;
  /** Jobs in this DID's repo (`dev.cocore.compute.job`). */
  jobsDispatched: number[];
  /** Receipts in this DID's repo (provider-published receipts). */
  receiptsServed: number[];
  /** Cumulative count of provider rows indexed through each week end. */
  machinesIndexedCumulative: number[];
  /** Sum of receipt token in+out for receipts indexed that week. */
  tokensIndexed: number[];
  /** New inbound friend records (subject = this DID) indexed that week. */
  trustedByNew: number[];
}

/** Latency summary computed from the most-recent receipts in a group
 *  (a provider's repo, a single model, or the whole network). The
 *  per-receipt latency is `completedAt − startedAt` in milliseconds —
 *  the provider's own signed claim of how long the work took, so the
 *  figure is derived from the source-of-truth records, not a side
 *  metrics store that could drift from them. `null` fields mean "no
 *  usable samples yet". */
export interface LatencyStats {
  /** Number of receipts that contributed a usable latency sample
   *  (capped at the group's sample window, e.g. the last 100). */
  sampleCount: number;
  /** Median (p50) latency in ms over the sampled receipts. */
  p50Ms: number | null;
  /** 95th-percentile latency in ms. */
  p95Ms: number | null;
  /** Mean latency in ms. */
  avgMs: number | null;
  /** The freshest sample's latency in ms (most-recently indexed receipt). */
  lastMs: number | null;
}

/** Network-wide latency rollup returned by `Store.latencyOverview`.
 *  `overall` is computed over the last N receipts across every
 *  provider; `byProvider` / `byModel` keep an independent last-N
 *  window per group so a high-volume machine doesn't crowd out a
 *  low-volume one's samples. */
export interface LatencyOverview {
  generatedAt: string;
  overall: LatencyStats;
  byProvider: Array<{ did: string; stats: LatencyStats }>;
  byModel: Array<{ modelId: string; stats: LatencyStats }>;
}

/** Empty latency stats (no samples). */
function emptyLatencyStats(): LatencyStats {
  return { sampleCount: 0, p50Ms: null, p95Ms: null, avgMs: null, lastMs: null };
}

/** Summarize a list of latency samples ordered newest-first (so
 *  `samples[0]` is the freshest). Percentiles use the
 *  nearest-rank method on a sorted copy; `lastMs` is the freshest. */
function summarizeLatencies(samplesNewestFirst: number[]): LatencyStats {
  const n = samplesNewestFirst.length;
  if (n === 0) return emptyLatencyStats();
  const sorted = [...samplesNewestFirst].sort((a, b) => a - b);
  const pct = (p: number): number => {
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
    return sorted[idx]!;
  };
  const sum = samplesNewestFirst.reduce((a, b) => a + b, 0);
  return {
    sampleCount: n,
    p50Ms: pct(50),
    p95Ms: pct(95),
    avgMs: Math.round(sum / n),
    lastMs: samplesNewestFirst[0]!,
  };
}

/** Parse a receipt body (JSON text) into its latency in ms plus its
 *  model id. Returns null when the receipt lacks a usable
 *  startedAt/completedAt pair (malformed, missing, or negative). */
function parseReceiptLatency(body: string): { ms: number; model: string | null } | null {
  let parsed: { startedAt?: unknown; completedAt?: unknown; model?: unknown };
  try {
    parsed = JSON.parse(body) as typeof parsed;
  } catch {
    return null;
  }
  if (typeof parsed.startedAt !== "string" || typeof parsed.completedAt !== "string") return null;
  const start = Date.parse(parsed.startedAt);
  const end = Date.parse(parsed.completedAt);
  if (!Number.isFinite(start) || !Number.isFinite(end)) return null;
  const ms = end - start;
  if (!Number.isFinite(ms) || ms < 0) return null;
  const model = typeof parsed.model === "string" && parsed.model.length > 0 ? parsed.model : null;
  return { ms, model };
}

/** Full payload for the profile page at `/u/$identifier`. One round-
 *  trip carries everything the page needs: account fields, machines,
 *  activity counts, and the inbound-friends count + sample. */
export interface ProfilePagePayload {
  did: string;
  handle: string | null;
  displayName: string | null;
  bio: string | null;
  avatarUrl: string | null;
  joinedAt: string | null;
  lastActivityAt: string | null;
  /** Machines this DID owns (their `dev.cocore.compute.provider`
   *  records). Empty when the DID isn't running any agents. */
  machines: ProfileMachineSummary[];
  /** Number of `dev.cocore.compute.job` + `dev.cocore.compute.receipt`
   *  records on this DID's repo (requester's jobs; provider's receipts). */
  jobCount: number;
  receiptCount: number;
  /** Number of OTHER DIDs that have published a friend record with
   *  this DID as the `subject`. The "X people have trusted you with
   *  work" surface. */
  incomingFriendsCount: number;
  /** Weekly buckets for profile sparklines / heatmap (52 entries). */
  weekSeries: ProfileWeekSeries;
  /** Inference latency over this DID's last (≤100) receipts, derived
   *  from each receipt's `completedAt − startedAt`. */
  latency: LatencyStats;
}

/** Returned by `Store.listIncomingFriends(did)`. One row per friend
 *  record whose `subject` is the queried DID — i.e. people who have
 *  trusted this DID with their work. */
export interface IncomingFriend {
  /** DID of the person who friended me. */
  friender: string;
  /** Denormalized handle from the friend record (display hint). */
  frienderHandle: string | null;
  createdAt: string;
}

/** A single directed trust edge in the friend graph: `friender`
 *  (the repo that holds the `dev.cocore.account.friend` record)
 *  trusts `subject` to run its private jobs. Returned by
 *  `Store.listFriendEdges()` for the network explorer. */
export interface FriendEdge {
  friender: string;
  subject: string;
  createdAt: string;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS records (
  uri TEXT PRIMARY KEY,
  cid TEXT NOT NULL,
  collection TEXT NOT NULL,
  repo TEXT NOT NULL,
  rkey TEXT NOT NULL,
  body TEXT NOT NULL,
  indexed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS records_collection_idx ON records(collection);
CREATE INDEX IF NOT EXISTS records_repo_idx ON records(repo);
-- The hot read is "newest N of a collection": WHERE collection = ?
-- ORDER BY indexed_at DESC LIMIT ? (listByCollection, getReceipts, etc.).
-- With only the collection index SQLite filters then filesorts the whole
-- matching set every request; this composite lets it walk the index in
-- order and stop at LIMIT. Superset of records_collection_idx, but that one
-- is left in place to avoid churn on existing deployments.
CREATE INDEX IF NOT EXISTS records_collection_indexed_idx ON records(collection, indexed_at);
-- "Earliest / latest record of one repo" (listAccounts' joinedAt and
-- lastActivityAt). records_repo_idx does not carry indexed_at, so with only
-- that index a per-repo MIN/MAX has to fetch every row of the repo from the
-- table, bodies and all. This one answers either end with a single seek.
--
-- It is a PARTIAL index on a condition every row meets (indexed_at is TEXT
-- NOT NULL, and every text is >= ''), so it holds every row, but SQLite only
-- considers it for a query that states that same condition. That is on
-- purpose. A plain index on (repo, indexed_at) is offered to every lookup
-- by repo in this file, and SQLite, which has no statistics table to go on
-- here, took it for one that also names a collection: the profile page's
-- machine list (collection = ? AND repo = ? ORDER BY indexed_at) then
-- walked all of a busy provider's rows where it used to walk one
-- collection's. Measured on a copy of a live index with the plain form,
-- for the busiest provider: 0.04ms before, 93ms after. With the partial
-- form no other statement's plan changes.
CREATE INDEX IF NOT EXISTS records_repo_indexed_idx
  ON records(repo, indexed_at) WHERE indexed_at >= '';

CREATE TABLE IF NOT EXISTS cursor (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

-- A requester's job or payment authorization that was deleted from the repo
-- while the authorization could still be charged. Nothing reads this table
-- but getHeldForSettlement: no list, page or lookup serves a row from it.
-- A copy is kept the same way when the deleted row was set aside (see
-- records_set_aside), and an account's copies go with its rows when those
-- are removed for good.
CREATE TABLE IF NOT EXISTS settlement_holds (
  uri TEXT PRIMARY KEY,
  cid TEXT NOT NULL,
  collection TEXT NOT NULL,
  repo TEXT NOT NULL,
  rkey TEXT NOT NULL,
  body TEXT NOT NULL,
  indexed_at TEXT NOT NULL,
  hold_until_ms INTEGER NOT NULL
);

-- Rows of accounts that are inactive at their PDS (deactivated, suspended,
-- taken down, or deleted and still inside the grace period). No read that
-- serves the index looks here, so nothing of such an account is served; the
-- one read that does is getEvenIfSetAside, for settling work that was
-- already done. The rows move back when the account's PDS says it is active
-- again, and are deleted once its PDS has said "deleted" for the whole
-- grace period. Same columns as records, and indexed_at travels with the
-- row.
CREATE TABLE IF NOT EXISTS records_set_aside (
  uri TEXT PRIMARY KEY,
  cid TEXT NOT NULL,
  collection TEXT NOT NULL,
  repo TEXT NOT NULL,
  rkey TEXT NOT NULL,
  body TEXT NOT NULL,
  indexed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS records_set_aside_repo_idx ON records_set_aside(repo);

-- One row per account whose rows are set aside, with the status its PDS
-- gave and when that status was first seen (an ISO time; it starts again
-- when the status changes). While an account is listed here, upsert writes
-- its rows to records_set_aside. One status is not a PDS's: "returning" is
-- written by indexer/account-status.ts for an account whose PDS says it is
-- active while its rows still wait, for a bounded time, for the proof of a
-- delete (see unproven_deletes).
CREATE TABLE IF NOT EXISTS inactive_repos (
  did TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  since TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Accounts whose status still has to be asked of their PDS. Kept on disk so
-- a check that is waiting on an unreachable PDS survives a restart.
CREATE TABLE IF NOT EXISTS account_checks (
  did TEXT PRIMARY KEY,
  queued_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Accounts whose rows came back to the served table and whose receipts the
-- settlement pipeline has not looked at since. A restored row keeps its
-- indexed_at, so a receipt that was never settled can sit outside the window
-- the reconcile loop reads; the loop works through this list as well. Kept
-- on disk so a restart between the restore and that look loses nothing.
CREATE TABLE IF NOT EXISTS restored_repos (
  did TEXT PRIMARY KEY,
  restored_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Deletes the index heard of and could not prove. A delete reaches the index
-- as a hint (a Jetstream event, or a PDS's answer to a write route), and the
-- row is removed only on a signed proof that its path is empty. When the
-- author's PDS serves no such proof the row stays, and its path is listed
-- here so the proof is asked for again once the PDS says the account is
-- active (see indexer/account-status.ts). Without the list a record deleted
-- just before its account went inactive is set aside with the account's
-- other rows and served again when the account returns.
--
-- A path is listed only while the index holds a row for it, served or set
-- aside: the entry goes when the row is removed, when the record is written
-- again, and when the account's rows are removed or wiped. The asked column
-- counts the times the proof was asked for again and still not served.
CREATE TABLE IF NOT EXISTS unproven_deletes (
  uri TEXT PRIMARY KEY,
  repo TEXT NOT NULL,
  collection TEXT NOT NULL,
  rkey TEXT NOT NULL,
  asked INTEGER NOT NULL DEFAULT 0,
  noted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS unproven_deletes_repo_idx ON unproven_deletes(repo);

-- Writes the index heard of and could not prove: the other half of
-- unproven_deletes. A create or an update reaches the index as a hint too,
-- and the record is indexed only when a signed proof shows that CID at that
-- path. When the author's PDS serves no such proof nothing is indexed, and
-- the path is listed here so that what it holds is asked for again once the
-- PDS says the account is active (see indexer/account-status.ts). Without
-- the list a record written just before its account went inactive is never
-- indexed: its PDS serves no record proof while the account is inactive, and
-- nothing announces the record a second time when the account returns.
--
-- One entry per path. An entry says "this path was written and the index
-- could not see what it holds", and nothing more: when it is asked about,
-- the index takes whatever record the signed repo shows at the path. So the
-- order hints were heard in cannot lose a write. The cid column is the CID
-- the last hint named. It is only how the store tells that a write it has
-- just applied is the one in question, and that a hint is a new one. The
-- heard column goes up with every hint for the path, the same one heard
-- again included: an answer about the path that was asked for before the
-- last of them settles nothing (see forgetUnprovenWrite).
--
-- There is no row to tie an entry to, so the list is bounded another way: a
-- path is listed only for an account the index already holds rows for, only
-- up to UNPROVEN_WRITES_PER_REPO of them per account, and for an account
-- whose rows are served only for so long (noted_ms; see
-- dropStaleUnprovenWrites). An entry also goes when the write it names is
-- proven and applied by anything, when asking again settles it or is given
-- up on, and when the account's rows are removed or wiped. The asked column
-- counts as it does for a delete.
CREATE TABLE IF NOT EXISTS unproven_writes (
  uri TEXT PRIMARY KEY,
  cid TEXT NOT NULL,
  repo TEXT NOT NULL,
  collection TEXT NOT NULL,
  rkey TEXT NOT NULL,
  asked INTEGER NOT NULL DEFAULT 0,
  heard INTEGER NOT NULL DEFAULT 0,
  noted_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS unproven_writes_repo_idx ON unproven_writes(repo);
`;

const RECORD_COLUMNS = "uri, cid, collection, repo, rkey, body, indexed_at";

const JOB_COLLECTION = "dev.cocore.compute.job";
const PAYMENT_AUTHORIZATION_COLLECTION = "dev.cocore.compute.paymentAuthorization";

/** The longest a deleted job or payment authorization is kept for the
 *  exchange, whatever expiry the authorization states. */
export const SETTLEMENT_HOLD_MAX_MS = 7 * 24 * 60 * 60 * 1000;

interface StoredRow {
  uri: string;
  cid: string;
  collection: string;
  repo: string;
  rkey: string;
  body: string;
  indexedAt: string;
}

/** Where a record sits in its author's repo. */
interface RepoPath {
  did: string;
  collection: string;
  rkey: string;
}

/** A delete the index heard of and could not prove: see unproven_deletes. */
interface UnprovenDelete extends RepoPath {
  uri: string;
  /** How many times the proof was asked for again and still not served. */
  asked: number;
}

/** A write the index heard of and could not prove: see unproven_writes. */
interface UnprovenWrite extends RepoPath {
  uri: string;
  /** The CID the last hint heard for this path named. */
  cid: string;
  /** How many more hints for this path were heard after the first. */
  heard: number;
  /** How many times the proof was asked for again and still not served. */
  asked: number;
}

/** The most writes remembered for one account. A real account leaves a
 *  handful: the writes of its last moments before it went inactive. Each is
 *  a DID lookup and a request to the account's PDS when it is asked about
 *  again, and the account follower gives one look at an account only so
 *  long for them (see account-status.ts). */
export const UNPROVEN_WRITES_PER_REPO = 200;

/** `expiresAt` of a record body as epoch ms, or null when there is none to
 *  read. */
function expiresAtMs(body: unknown): number | null {
  if (!body || typeof body !== "object") return null;
  const v = (body as Record<string, unknown>)["expiresAt"];
  if (typeof v !== "string") return null;
  const ms = Date.parse(v);
  return Number.isNaN(ms) ? null : ms;
}

function parseBody(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

/** A watch on one row, for a caller that reads a repo over the network and
 *  then writes what it read: see {@link Store.watchRow}. */
export interface RowWatch {
  /** Whether anything wrote to or removed the row since the watch began. */
  changed(): boolean;
  close(): void;
}

/** The two statements an upsert needs, for one of the two record tables.
 *  `backInRepo` runs for every write that is applied: the record is in its
 *  repo again, in whichever table its account's rows are. It drops the copy
 *  of a deleted record that is kept for the exchange (settlement_holds), the
 *  note of a delete at that path that could not be proven
 *  (unproven_deletes), and the note of a write that could not be proven when
 *  this is that write (unproven_writes). */
function prepareWriter(
  db: DB,
  table: "records" | "records_set_aside",
  backInRepo: (uri: unknown, cid: unknown) => void,
) {
  const upsert = db.prepare(
    `INSERT INTO ${table} (uri, cid, collection, repo, rkey, body)
       VALUES (@uri, @cid, @collection, @repo, @rkey, @body)
       ON CONFLICT(uri) DO UPDATE SET
         cid = excluded.cid,
         body = excluded.body,
         indexed_at = CURRENT_TIMESTAMP`,
  );
  const existingVersion = db.prepare(
    `SELECT json_extract(body, '$.createdAt') AS createdAt FROM ${table} WHERE uri = ?`,
  );
  // Version-guarded write as ONE atomic step. We compare timestamps in JS
  // (see isStaleVersion) rather than in the SQL `ON CONFLICT … WHERE` clause
  // because the provider agent serializes `createdAt` at sub-millisecond
  // (µs/ns) RFC3339 precision, which SQLite's date functions can't compare
  // reliably (julianday/strftime cap at ms and return NULL on extra digits).
  // Keeping the compare in JS means the read + conditional write straddle two
  // statements, so wrap them in an IMMEDIATE transaction: it takes the write
  // lock up front, so a second writer (a future multi-process AppView sharing
  // this WAL database) can't land between the check and the write and defeat
  // the guard.
  const guardedUpsert = db.transaction((incoming: string, params: Record<string, unknown>) => {
    const row = existingVersion.get(params["uri"]) as { createdAt: string | null } | undefined;
    const existing = row?.createdAt ?? null;
    if (existing !== null && isStaleVersion(incoming, existing)) return;
    upsert.run(params);
    backInRepo(params["uri"], params["cid"]);
  });
  return { upsert, guardedUpsert };
}

/** Moves up to a limit of one repo's rows from one record table to the
 *  other, in one transaction, and returns how many left `from`. */
function prepareMover(
  db: DB,
  from: "records" | "records_set_aside",
  to: "records" | "records_set_aside",
  onConflict: "REPLACE" | "IGNORE",
): (did: string, limit: number) => number {
  // `WHERE repo = ? ORDER BY rowid` walks the repo index in order, so both
  // statements pick the same rows, and neither sorts the repo to find them.
  const copy = db.prepare(
    `INSERT OR ${onConflict} INTO ${to} (${RECORD_COLUMNS})
       SELECT ${RECORD_COLUMNS} FROM ${from} WHERE repo = ? ORDER BY rowid LIMIT ?`,
  );
  const remove = db.prepare(
    `DELETE FROM ${from} WHERE rowid IN
       (SELECT rowid FROM ${from} WHERE repo = ? ORDER BY rowid LIMIT ?)`,
  );
  const move = db.transaction((did: string, limit: number) => {
    copy.run(did, limit);
    return remove.run(did, limit).changes;
  });
  return (did, limit) => move.immediate(did, limit);
}

/** Read a stored time: an ISO string, or SQLite's `YYYY-MM-DD HH:MM:SS`
 *  (UTC). 0 when it is neither. */
function storedTimeMs(value: string): number {
  const ms = Date.parse(value.includes("T") ? value : `${value.replace(" ", "T")}Z`);
  return Number.isNaN(ms) ? 0 : ms;
}

export class Store {
  readonly db: DB;
  /** Writes for an account in good standing: the table every read uses. */
  private served;
  /** Writes for an account that is inactive at its PDS. */
  private setAside;
  private inactiveStatusStmt;
  private markInactiveStmt;
  private hasServedRowStmt;
  private nextServedRepoStmt;
  private moveAside;
  private moveBack;
  private writeAside;
  private deleteStmt;
  private deleteSetAsideStmt;
  private getStmt;
  private getSetAsideStmt;
  private repoRecordsStmt;
  private clearInactive;
  private getByCollectionStmt;
  private holdStmt;
  private heldStmt;
  private unholdStmt;
  private dropExpiredHoldsStmt;
  private dropRepoHoldsStmt;
  private deleteHoldingTxn;
  private backInRepo: (uri: unknown, cid: unknown) => void;
  private noteUnprovenStmt;
  private forgetUnprovenStmt;
  private dropRepoUnprovenStmt;
  private unprovenForRepoStmt;
  private unprovenAskedStmt;
  private noteUnprovenWriteStmt;
  private forgetUnprovenWriteStmt;
  private forgetUnprovenWriteCidStmt;
  private forgetUnprovenWriteHeardStmt;
  private dropRepoUnprovenWritesStmt;
  private hasUnprovenWriteStmt;
  private rowWatches = new Map<string, Set<{ changed: boolean }>>();

  constructor(path: string) {
    this.db = new Database(path);
    this.db.pragma("journal_mode = WAL");
    this.db.exec(SCHEMA);
    this.unholdStmt = this.db.prepare(`DELETE FROM settlement_holds WHERE uri = ?`);
    this.forgetUnprovenStmt = this.db.prepare(`DELETE FROM unproven_deletes WHERE uri = ?`);
    this.forgetUnprovenWriteStmt = this.db.prepare(`DELETE FROM unproven_writes WHERE uri = ?`);
    this.forgetUnprovenWriteCidStmt = this.db.prepare(
      `DELETE FROM unproven_writes WHERE uri = ? AND cid = ?`,
    );
    this.forgetUnprovenWriteHeardStmt = this.db.prepare(
      `DELETE FROM unproven_writes WHERE uri = ? AND heard = ?`,
    );
    this.backInRepo = (uri, cid) => {
      this.unholdStmt.run(uri);
      this.forgetUnprovenStmt.run(uri);
      // The write that could not be proven earlier has just been proven and
      // applied: that question is settled. A write of any other CID leaves
      // it open. The proof applied here may be older than the write that is
      // remembered, so the path is still read again later.
      this.forgetUnprovenWriteCidStmt.run(uri, cid);
    };
    this.served = prepareWriter(this.db, "records", this.backInRepo);
    this.setAside = prepareWriter(this.db, "records_set_aside", this.backInRepo);
    // Listed only when the index holds a row at that URI, in either table. A
    // hint for a path the index has nothing at leaves nothing behind, so the
    // list cannot outgrow the index. An entry that is there already keeps
    // its count.
    this.noteUnprovenStmt = this.db.prepare(
      `INSERT OR IGNORE INTO unproven_deletes (uri, repo, collection, rkey)
         SELECT @uri, @did, @collection, @rkey
          WHERE EXISTS (SELECT 1 FROM records WHERE uri = @uri)
             OR EXISTS (SELECT 1 FROM records_set_aside WHERE uri = @uri)`,
    );
    this.dropRepoUnprovenStmt = this.db.prepare(`DELETE FROM unproven_deletes WHERE repo = ?`);
    this.unprovenForRepoStmt = this.db.prepare(
      `SELECT uri, repo AS did, collection, rkey, asked FROM unproven_deletes
        WHERE repo = ? AND uri > ? ORDER BY uri LIMIT ?`,
    );
    this.unprovenAskedStmt = this.db.prepare(
      `UPDATE unproven_deletes SET asked = asked + 1 WHERE uri = ? RETURNING asked`,
    );
    // A new path is listed only for an account the index holds rows for (the
    // same test as holdsRowsOf), and only while the account has fewer than
    // the cap. A path that is listed already is always brought up to date:
    // another hint for it starts its asking and its time again. The same
    // hint heard twice changes neither, and is still counted as heard.
    this.noteUnprovenWriteStmt = this.db.prepare(
      `INSERT INTO unproven_writes (uri, cid, repo, collection, rkey, noted_ms)
         SELECT @uri, @cid, @did, @collection, @rkey, @now
          WHERE EXISTS (SELECT 1 FROM unproven_writes WHERE uri = @uri)
             OR ((EXISTS (SELECT 1 FROM inactive_repos WHERE did = @did)
                  OR EXISTS (SELECT 1 FROM records WHERE repo = @did))
                 AND (SELECT COUNT(*) FROM unproven_writes WHERE repo = @did) < @cap)
       ON CONFLICT(uri) DO UPDATE SET
         asked = CASE WHEN unproven_writes.cid = excluded.cid
                      THEN unproven_writes.asked ELSE 0 END,
         noted_ms = CASE WHEN unproven_writes.cid = excluded.cid
                         THEN unproven_writes.noted_ms ELSE excluded.noted_ms END,
         heard = unproven_writes.heard + 1,
         cid = excluded.cid`,
    );
    this.dropRepoUnprovenWritesStmt = this.db.prepare(`DELETE FROM unproven_writes WHERE repo = ?`);
    this.hasUnprovenWriteStmt = this.db.prepare(
      `SELECT 1 FROM unproven_writes WHERE repo = ? LIMIT 1`,
    );
    this.inactiveStatusStmt = this.db.prepare(
      `SELECT status, since FROM inactive_repos WHERE did = ?`,
    );
    this.markInactiveStmt = this.db.prepare(
      `INSERT INTO inactive_repos (did, status, since) VALUES (@did, @status, @since)
         ON CONFLICT(did) DO UPDATE SET
           since = CASE WHEN inactive_repos.status = excluded.status
                        THEN inactive_repos.since ELSE excluded.since END,
           status = excluded.status`,
    );
    this.hasServedRowStmt = this.db.prepare(`SELECT 1 FROM records WHERE repo = ? LIMIT 1`);
    this.nextServedRepoStmt = this.db.prepare(
      `SELECT repo FROM records WHERE repo > ? ORDER BY repo LIMIT 1`,
    );
    // A URI is in one of the two tables at a time (see writeAside below), so
    // a move meets no copy of a row at the other end. The conflict clauses
    // only decide what happens to a row some earlier fault left behind, and
    // in both directions the copy in the served table is the later write.
    this.moveAside = prepareMover(this.db, "records", "records_set_aside", "REPLACE");
    this.moveBack = prepareMover(this.db, "records_set_aside", "records", "IGNORE");
    this.deleteStmt = this.db.prepare(`DELETE FROM records WHERE uri = ?`);
    this.deleteSetAsideStmt = this.db.prepare(`DELETE FROM records_set_aside WHERE uri = ?`);
    // A write for an inactive account. Its rows may still be on their way to
    // the set-aside table, or on their way back, a batch at a time. The
    // served copy of this one URI is brought over first, so the version
    // guard compares against it and a later batch cannot put an older copy
    // on top of what is written here.
    const takeAside = this.db.prepare(
      `INSERT OR IGNORE INTO records_set_aside (${RECORD_COLUMNS})
         SELECT ${RECORD_COLUMNS} FROM records WHERE uri = ?`,
    );
    this.writeAside = this.db.transaction(
      (incoming: string | null, params: Record<string, unknown>) => {
        takeAside.run(params["uri"]);
        this.deleteStmt.run(params["uri"]);
        if (incoming === null) {
          this.setAside.upsert.run(params);
          this.backInRepo(params["uri"], params["cid"]);
        } else this.setAside.guardedUpsert(incoming, params);
      },
    );
    this.getStmt = this.db.prepare(
      `SELECT uri, cid, collection, repo, rkey, body, indexed_at as indexedAt
       FROM records WHERE uri = ?`,
    );
    this.getSetAsideStmt = this.db.prepare(
      `SELECT uri, cid, collection, repo, rkey, body, indexed_at as indexedAt
       FROM records_set_aside WHERE uri = ?`,
    );
    // `repo = ? AND rowid > ?` is one range of records_repo_idx, in rowid
    // order, so a page costs the rows it passes and no sort.
    this.repoRecordsStmt = this.db.prepare(
      `SELECT rowid AS rowid, uri, cid, collection, repo, rkey, body, indexed_at as indexedAt
       FROM records WHERE repo = ? AND rowid > ? AND collection = ?
       ORDER BY rowid LIMIT ?`,
    );
    const dropInactive = this.db.prepare(`DELETE FROM inactive_repos WHERE did = ?`);
    const noteRestored = this.db.prepare(
      `INSERT INTO restored_repos (did) VALUES (?)
         ON CONFLICT(did) DO UPDATE SET restored_at = CURRENT_TIMESTAMP`,
    );
    this.clearInactive = this.db.transaction((did: string, restored: boolean) => {
      dropInactive.run(did);
      if (restored) noteRestored.run(did);
    });
    this.getByCollectionStmt = this.db.prepare(
      `SELECT uri, cid, collection, repo, rkey, body, indexed_at as indexedAt
       FROM records WHERE collection = ?
       ORDER BY indexed_at DESC LIMIT ?`,
    );
    this.holdStmt = this.db.prepare(
      `INSERT INTO settlement_holds (uri, cid, collection, repo, rkey, body, indexed_at, hold_until_ms)
       VALUES (@uri, @cid, @collection, @repo, @rkey, @body, @indexedAt, @holdUntilMs)
       ON CONFLICT(uri) DO UPDATE SET
         cid = excluded.cid,
         body = excluded.body,
         indexed_at = excluded.indexed_at,
         hold_until_ms = excluded.hold_until_ms`,
    );
    this.heldStmt = this.db.prepare(
      `SELECT uri, cid, collection, repo, rkey, body, indexed_at as indexedAt
       FROM settlement_holds WHERE uri = ? AND hold_until_ms > ?`,
    );
    this.dropExpiredHoldsStmt = this.db.prepare(
      `DELETE FROM settlement_holds WHERE hold_until_ms <= ?`,
    );
    this.dropRepoHoldsStmt = this.db.prepare(`DELETE FROM settlement_holds WHERE repo = ?`);
    // Read the row, keep a copy if settlement may still need it, drop the
    // row: one step, so the copy is exactly the row that was removed. A URI
    // is in one of the two record tables at a time, and a row that is set
    // aside is treated like a served one: the requester's half of a job in
    // flight is kept for the exchange whichever table it was in.
    this.deleteHoldingTxn = this.db.transaction((uri: string, nowMs: number) => {
      // The row goes on proof, so no delete of this path is unproven now. A
      // write remembered for the path is left: the proof of absence may be
      // older than that write, and the path is read again in any case.
      this.forgetUnprovenStmt.run(uri);
      const row = (this.getStmt.get(uri) ?? this.getSetAsideStmt.get(uri)) as StoredRow | undefined;
      if (!row) return false;
      if (
        row.collection === JOB_COLLECTION ||
        row.collection === PAYMENT_AUTHORIZATION_COLLECTION
      ) {
        const holdUntilMs = this.settlementHoldUntilMs(row, nowMs);
        if (holdUntilMs > nowMs) this.holdStmt.run({ ...row, holdUntilMs });
      }
      this.deleteStmt.run(uri);
      this.deleteSetAsideStmt.run(uri);
      return true;
    });
  }

  /** Drop the indexed copy of a record. Mirrors a PDS deleteRecord
   *  call so the AppView's dashboards stop showing a record the
   *  user just removed from their repo. Returns true if a row was
   *  deleted. A copy that is set aside goes too, so it cannot come back
   *  when its account does.
   *
   *  A job or a payment authorization is the requester's half of a job in
   *  flight: the exchange reads both when the provider's receipt arrives,
   *  which can be after the requester removed them. So the row leaves the
   *  index like any other, and a copy is kept where only
   *  {@link getHeldForSettlement} reads it, until the authorization can no
   *  longer be charged. */
  delete(uri: string, nowMs: number = Date.now()): boolean {
    const removed = this.deleteHoldingTxn.immediate(uri, nowMs);
    this.markRowChanged(uri);
    return removed;
  }

  /** When a deleted job or payment authorization stops being of use to the
   *  exchange: when the authorization expires (a settlement attempted after
   *  that is refused whatever else is true), and never later than
   *  SETTLEMENT_HOLD_MAX_MS from now. A job is charged under the
   *  authorization it names, so it is kept as long as that one. With no
   *  expiry to read, the cap alone applies. */
  private settlementHoldUntilMs(row: StoredRow, nowMs: number): number {
    const cap = nowMs + SETTLEMENT_HOLD_MAX_MS;
    const body = parseBody(row.body);
    let expiry: number | null;
    if (row.collection === PAYMENT_AUTHORIZATION_COLLECTION) {
      expiry = expiresAtMs(body);
    } else {
      const ref = (body as { paymentAuthorization?: { uri?: unknown } } | null)
        ?.paymentAuthorization;
      const authUri = typeof ref?.uri === "string" ? ref.uri : null;
      // The authorization is served, or set aside with its account, or was
      // deleted itself and is held.
      const auth = authUri
        ? ((this.getStmt.get(authUri) ??
            this.getSetAsideStmt.get(authUri) ??
            this.heldStmt.get(authUri, nowMs)) as StoredRow | undefined)
        : undefined;
      expiry = auth ? expiresAtMs(parseBody(auth.body)) : null;
    }
    return expiry === null ? cap : Math.min(expiry, cap);
  }

  /** The copy of a deleted job or payment authorization that is being kept
   *  for the exchange, or null. For the settlement resolver and nothing
   *  else: a record its author deleted is not served to anyone. A copy past
   *  its time is dropped here, on the way. */
  getHeldForSettlement(uri: string, nowMs: number = Date.now()): IndexedRecord | null {
    this.dropExpiredHoldsStmt.run(nowMs);
    const row = this.heldStmt.get(uri, nowMs) as StoredRow | undefined;
    if (!row) return null;
    return { ...row, body: parseBody(row.body) };
  }

  /** Watch one row while a proof of what its repo holds is fetched. A fetch
   *  takes time, and what it brings back is the repo as it was when the PDS
   *  answered. If the row was written or removed in the meantime, by the
   *  wire intake or anything else, that change is at least as likely to be
   *  the newer one, and applying the fetched answer over it could leave the
   *  index on an old state with nothing left to correct it. The caller
   *  checks `changed()` before it writes and closes the watch when done. */
  watchRow(uri: string): RowWatch {
    const watch = { changed: false };
    let set = this.rowWatches.get(uri);
    if (!set) {
      set = new Set();
      this.rowWatches.set(uri, set);
    }
    set.add(watch);
    return {
      changed: () => watch.changed,
      close: () => {
        const current = this.rowWatches.get(uri);
        if (!current) return;
        current.delete(watch);
        if (current.size === 0) this.rowWatches.delete(uri);
      },
    };
  }

  private markRowChanged(uri: string): void {
    const set = this.rowWatches.get(uri);
    if (!set) return;
    for (const watch of set) watch.changed = true;
  }

  /** The same for every watched row of one repo. Only as many entries as
   *  there are proofs in flight, so walking them all costs nothing.
   *
   *  Setting an account's rows aside and bringing them back do NOT call
   *  this, on purpose. Neither changes what the repo holds, and a proof that
   *  lands afterwards goes where it should without help: `upsert` and
   *  `delete` pick the table from the account's standing at the moment they
   *  run, not from anything read earlier. */
  private markRepoRowsChanged(did: string): void {
    const prefix = `at://${did}/`;
    for (const [uri, set] of this.rowWatches) {
      if (!uri.startsWith(prefix)) continue;
      for (const watch of set) watch.changed = true;
    }
  }

  /** Hard-delete every row tied to a single DID. "Tied" means:
   *  - the DID owns the record (repo = did), OR
   *  - the record's body references the DID as requester or provider
   *    (e.g. autoresponder receipts referencing the user's job).
   *
   *  Used by the "Wipe my data" affordance on /api-keys. Returns
   *  the number of rows removed.
   *
   *  The set-aside table gets the same three-way condition: a receipt that
   *  names this DID in the repo of a provider that is inactive right now
   *  would otherwise be served again when that provider returns. The DID's
   *  own standing marks go too, so nothing about it is left behind. If its
   *  account is inactive at its PDS, the next sweep or account event finds
   *  that again. */
  purgeForDid(did: string): number {
    const wipe = this.db.transaction(() => {
      let removed = 0;
      for (const table of ["records", "records_set_aside"] as const) {
        removed += this.db
          .prepare(
            `DELETE FROM ${table}
               WHERE repo = ?
                  OR json_extract(body, '$.requester') = ?
                  OR json_extract(body, '$.provider') = ?`,
          )
          .run(did, did, did).changes;
      }
      for (const table of ["inactive_repos", "account_checks", "restored_repos"] as const) {
        this.db.prepare(`DELETE FROM ${table} WHERE did = ?`).run(did);
      }
      // A wipe is the account owner asking for everything to go, copies kept
      // for the exchange included.
      this.dropRepoHoldsStmt.run(did);
      // And what is remembered about deletes that could not be proven: the
      // DID's own, and any whose row this wipe took out of another repo.
      this.db
        .prepare(
          `DELETE FROM unproven_deletes
            WHERE repo = ?
               OR (NOT EXISTS (SELECT 1 FROM records r WHERE r.uri = unproven_deletes.uri)
                   AND NOT EXISTS
                     (SELECT 1 FROM records_set_aside s WHERE s.uri = unproven_deletes.uri))`,
        )
        .run(did);
      // The same for its writes that could not be proven. These are tied to
      // no row, so only the DID's own go.
      this.dropRepoUnprovenWritesStmt.run(did);
      return removed;
    });
    const removed = wipe.immediate();
    // Rows in other repos went too, so any proof in flight may now be older
    // than the index.
    for (const set of this.rowWatches.values()) for (const watch of set) watch.changed = true;
    return removed;
  }

  // ---- account standing ---------------------------------------------------
  //
  // The index follows an account's hosting status at its own PDS (see
  // indexer/account-status.ts, which is the only caller). Moving or deleting
  // a busy provider's rows in one statement holds the event loop for about a
  // second (measured: 150k rows), so each step below takes a row limit and
  // the caller repeats it, yielding in between, until it returns 0.

  /** True when the index holds anything for this account: rows that are
   *  served, rows that are set aside, or a write of its that could not be
   *  proven and is still to be asked about. Account events arrive for every
   *  repo on the network; this is how the rest are ignored. */
  tracksRepo(did: string): boolean {
    if (this.holdsRowsOf(did)) return true;
    return this.hasUnprovenWriteStmt.get(did) !== undefined;
  }

  /** True when the index holds rows for this account, served or set aside. */
  private holdsRowsOf(did: string): boolean {
    if (this.inactiveStatusStmt.get(did) !== undefined) return true;
    return this.hasServedRowStmt.get(did) !== undefined;
  }

  /** The status the account's PDS gave when its rows were set aside, or
   *  null for an account that is served normally. */
  inactiveStatus(did: string): string | null {
    return this.inactiveStanding(did)?.status ?? null;
  }

  /** The same, with when that status was first seen (unix ms). The time
   *  starts again whenever the status changes. */
  inactiveStanding(did: string): { status: string; sinceMs: number } | null {
    const row = this.inactiveStatusStmt.get(did) as { status: string; since: string } | undefined;
    return row ? { status: row.status, sinceMs: storedTimeMs(row.since) } : null;
  }

  /** Every account whose rows are set aside, or only those with one status. */
  inactiveRepos(status?: string): string[] {
    const rows = (
      status === undefined
        ? this.db.prepare(`SELECT did FROM inactive_repos ORDER BY did`).all()
        : this.db
            .prepare(`SELECT did FROM inactive_repos WHERE status = ? ORDER BY did`)
            .all(status)
    ) as Array<{ did: string }>;
    return rows.map((r) => r.did);
  }

  /** The next account with served rows, in DID order, after `after` ("" for
   *  the first), or null at the end. One index seek, however many rows the
   *  accounts have: `SELECT DISTINCT repo` would walk every row of a busy
   *  provider to reach the next account. */
  nextServedRepo(after: string): string | null {
    const row = this.nextServedRepoStmt.get(after) as { repo: string } | undefined;
    return row?.repo ?? null;
  }

  /** Start setting an account's rows aside. From here on `upsert` writes
   *  this account's rows to the set-aside table. `atMs` is recorded as when
   *  this status was first seen; marking again with the same status keeps
   *  the earlier time, and a different status starts it again. That time is
   *  what a deleted account's grace period is counted from. */
  markRepoInactive(did: string, status: string, atMs: number = Date.now()): void {
    this.markInactiveStmt.run({ did, status, since: new Date(atMs).toISOString() });
  }

  /** The account is served normally again (or is gone). Call it in the same
   *  synchronous step as the `restoreRows` / `purgeRepoRows` that returned
   *  0: a write that lands between the two would be set aside with nothing
   *  left to bring it back. With `restored`, the account is also listed for
   *  the settlement pipeline to look at its receipts (see restored_repos),
   *  in the same transaction. */
  clearRepoInactive(did: string, restored = false): void {
    this.clearInactive.immediate(did, restored);
  }

  /** Accounts whose rows were restored and whose receipts the settlement
   *  pipeline has not looked at since, oldest first. */
  restoredRepos(): string[] {
    const rows = this.db
      .prepare(`SELECT did FROM restored_repos ORDER BY restored_at, did`)
      .all() as Array<{ did: string }>;
    return rows.map((r) => r.did);
  }

  /** The pipeline has looked at this restored account's receipts. */
  clearRestoredRepo(did: string): void {
    this.db.prepare(`DELETE FROM restored_repos WHERE did = ?`).run(did);
  }

  /** One page of the records an account has in one collection, in the order
   *  they were stored. Pass the previous page's `next` as `after` (0 for
   *  the first page); `next` is null once there is no further page. */
  listRepoRecords(
    did: string,
    collection: string,
    after: number,
    limit: number,
  ): { records: IndexedRecord[]; next: number | null } {
    const rows = this.repoRecordsStmt.all(did, after, collection, limit) as Array<
      StoredRow & { rowid: number }
    >;
    const records = rows.map(({ rowid: _rowid, ...r }) => ({ ...r, body: JSON.parse(r.body) }));
    const last = rows.at(-1);
    return { records, next: last && rows.length === limit ? last.rowid : null };
  }

  /** Move up to `limit` of an account's served rows to the set-aside table.
   *  Returns how many moved. */
  setAsideRows(did: string, limit: number): number {
    return this.moveAside(did, limit);
  }

  /** Move up to `limit` of an account's set-aside rows back to the served
   *  table. Returns how many left the set-aside table. */
  restoreRows(did: string, limit: number): number {
    return this.moveBack(did, limit);
  }

  /** Delete up to `limit` rows this account owns: served rows first, then
   *  rows set aside. Unlike `purgeForDid` this touches nobody else's
   *  records: a receipt in a provider's repo that names a deleted requester
   *  still exists at that provider's PDS, so it stays. Returns how many
   *  rows were deleted. */
  purgeRepoRows(did: string, limit: number): number {
    // The copies kept for the exchange go as well: the account's rows were
    // readable for settlement for the whole grace period, and that ends
    // here. On every call, so a copy made by a delete that landed between
    // two batches does not outlive the last one.
    this.dropRepoHoldsStmt.run(did);
    // So does what is remembered about deletes and writes that could not be
    // proven: the rows are going, and if the account ever exists again its
    // records are indexed like anyone's.
    this.dropRepoUnprovenStmt.run(did);
    this.dropRepoUnprovenWritesStmt.run(did);
    // A proof fetched before now is of a repo this index has just dropped.
    this.markRepoRowsChanged(did);
    for (const table of ["records", "records_set_aside"] as const) {
      const r = this.db
        .prepare(
          `DELETE FROM ${table} WHERE rowid IN
             (SELECT rowid FROM ${table} WHERE repo = ? ORDER BY rowid LIMIT ?)`,
        )
        .run(did, limit);
      if (r.changes > 0) return r.changes;
    }
    return 0;
  }

  // ---- deletes that could not be proven ------------------------------------
  //
  // See unproven_deletes in the schema. The intake and the write routes add
  // to the list (through the Indexer); indexer/account-status.ts works it
  // off, and is the only reader.

  /** The index heard that the record at `path` was deleted, and its author's
   *  PDS did not prove it. The row stays. The path is remembered if the
   *  index holds a row for it, so the proof can be asked for again. */
  noteUnprovenDelete(path: RepoPath): void {
    const uri = `at://${path.did}/${path.collection}/${path.rkey}`;
    // Something tried to remove this row. A proof of what the path holds
    // that was fetched before now may be older than that delete, and must
    // not be applied over it (see watchRow).
    this.markRowChanged(uri);
    this.noteUnprovenStmt.run({ uri, ...path });
  }

  /** One page of the deletes remembered for an account, in URI order. Pass
   *  the last URI of the previous page as `after` ("" for the first). */
  unprovenDeletes(did: string, after = "", limit = 200): UnprovenDelete[] {
    return this.unprovenForRepoStmt.all(did, after, limit) as UnprovenDelete[];
  }

  /** The proof for a remembered delete was asked for again and still not
   *  served. Returns how many times that has happened now, or 0 when the
   *  path is no longer remembered. */
  unprovenDeleteAskedAgain(uri: string): number {
    const row = this.unprovenAskedStmt.get(uri) as { asked: number } | undefined;
    return row?.asked ?? 0;
  }

  /** Stop remembering a delete: its repo holds a record at that path, or
   *  asking again is not going to settle it. */
  forgetUnprovenDelete(uri: string): void {
    this.forgetUnprovenStmt.run(uri);
  }

  /** How many deletes are remembered right now, across all accounts. */
  unprovenDeleteCount(): number {
    const row = this.db.prepare(`SELECT COUNT(*) AS n FROM unproven_deletes`).get() as {
      n: number;
    };
    return row.n;
  }

  // ---- writes that could not be proven --------------------------------------
  //
  // See unproven_writes in the schema. Added to and worked off by the same
  // callers as the deletes above.

  /** The index heard that `write.cid` was written at this path, and its
   *  author's PDS did not prove it. Nothing is indexed. The path is
   *  remembered, so what it holds can be asked for again, unless the index
   *  holds no rows for the account ("unknown account") or already remembers
   *  as many of its paths as it will ("full"). A path that is remembered
   *  already is always brought up to date. */
  noteUnprovenWrite(
    write: RepoPath & { cid: string },
    nowMs: number = Date.now(),
  ): "noted" | "unknown account" | "full" {
    const noted = this.noteUnprovenWriteStmt.run({
      uri: `at://${write.did}/${write.collection}/${write.rkey}`,
      cid: write.cid,
      did: write.did,
      collection: write.collection,
      rkey: write.rkey,
      now: nowMs,
      cap: UNPROVEN_WRITES_PER_REPO,
    });
    if (noted.changes > 0) return "noted";
    return this.holdsRowsOf(write.did) ? "full" : "unknown account";
  }

  /** One page of the writes remembered for an account, in URI order. Pass
   *  the last URI of the previous page as `after` ("" for the first). */
  unprovenWrites(did: string, after = "", limit = 200): UnprovenWrite[] {
    return this.db
      .prepare(
        `SELECT uri, cid, repo AS did, collection, rkey, asked, heard FROM unproven_writes
          WHERE repo = ? AND uri > ? ORDER BY uri LIMIT ?`,
      )
      .all(did, after, limit) as UnprovenWrite[];
  }

  /** What is remembered for one path right now, or null. A newer hint for
   *  the path replaces the CID, so a caller that has been away reads it
   *  again. */
  unprovenWrite(uri: string): UnprovenWrite | null {
    const row = this.db
      .prepare(
        `SELECT uri, cid, repo AS did, collection, rkey, asked, heard FROM unproven_writes
          WHERE uri = ?`,
      )
      .get(uri) as UnprovenWrite | undefined;
    return row ?? null;
  }

  /** The proof for a remembered write was asked for again and still not
   *  served. Returns how many times that has happened now, or 0 when the
   *  path is no longer remembered. */
  unprovenWriteAskedAgain(uri: string): number {
    const row = this.db
      .prepare(`UPDATE unproven_writes SET asked = asked + 1 WHERE uri = ? RETURNING asked`)
      .get(uri) as { asked: number } | undefined;
    return row?.asked ?? 0;
  }

  /** Stop remembering a write: what its path holds has been read from the
   *  repo, or asking again is not going to settle it. With `heard`, the
   *  count the entry had when it was read, only if no hint for the path has
   *  been heard since. An answer that was asked for before a hint is older
   *  than the write the hint is about, even when that write is of the same
   *  bytes, so it leaves the entry for the next look. */
  forgetUnprovenWrite(uri: string, heard?: number): void {
    if (heard === undefined) this.forgetUnprovenWriteStmt.run(uri);
    else this.forgetUnprovenWriteHeardStmt.run(uri, heard);
  }

  /** Stop remembering the writes of accounts whose rows are served that
   *  have been remembered since before `notedBeforeMs`, and return how many
   *  went. Such an account is asked about on every sweep. A write still
   *  unsettled after that long is one whose PDS gave no usable answer all
   *  that time, and it is dropped, as every such write once was. An account
   *  whose rows are set aside keeps its entries: they wait for its return
   *  and cost nothing until then. */
  dropStaleUnprovenWrites(notedBeforeMs: number): number {
    return this.db
      .prepare(
        `DELETE FROM unproven_writes
          WHERE noted_ms < ?
            AND NOT EXISTS (SELECT 1 FROM inactive_repos i WHERE i.did = unproven_writes.repo)`,
      )
      .run(notedBeforeMs).changes;
  }

  /** The account's rows are served again from now, so its PDS can be asked
   *  about its remembered writes from now: the time they may stay
   *  remembered starts here, not when they were heard of. */
  unprovenWritesAskableFrom(did: string, nowMs: number): void {
    this.db.prepare(`UPDATE unproven_writes SET noted_ms = ? WHERE repo = ?`).run(nowMs, did);
  }

  /** How many writes are remembered right now, across all accounts. */
  unprovenWriteCount(): number {
    const row = this.db.prepare(`SELECT COUNT(*) AS n FROM unproven_writes`).get() as {
      n: number;
    };
    return row.n;
  }

  /** Accounts with a remembered write and no served row, in DID order. An
   *  account with served rows is asked about by the sweep; one whose rows
   *  are set aside, by the look at set-aside accounts. These are the ones
   *  neither reaches when their rows have all gone since. */
  unservedReposWithUnprovenWrites(): string[] {
    const rows = this.db
      .prepare(
        `SELECT DISTINCT repo FROM unproven_writes
          WHERE NOT EXISTS (SELECT 1 FROM records r WHERE r.repo = unproven_writes.repo)
          ORDER BY repo`,
      )
      .all() as Array<{ repo: string }>;
    return rows.map((r) => r.repo);
  }

  /** Remember that this account's status has to be asked of its PDS. */
  queueAccountCheck(did: string): void {
    this.db.prepare(`INSERT OR IGNORE INTO account_checks (did) VALUES (?)`).run(did);
  }

  /** The check finished, whatever it found. */
  clearAccountCheck(did: string): void {
    this.db.prepare(`DELETE FROM account_checks WHERE did = ?`).run(did);
  }

  /** Accounts with a status check still owed, oldest first. */
  pendingAccountChecks(): string[] {
    const rows = this.db
      .prepare(`SELECT did FROM account_checks ORDER BY queued_at, did`)
      .all() as Array<{ did: string }>;
    return rows.map((r) => r.did);
  }

  /** DIDs the viewer has friended — the `subject` of every
   *  `dev.cocore.account.friend` record in their own repo.
   *
   *  Pulled out so {@link listAccounts} can exclude them with a literal set
   *  instead of a correlated subquery that JSON-parses the viewer's friend
   *  records once per candidate row. Rows with a malformed or missing
   *  `subject` are skipped rather than yielding nulls into the filter.
   *
   *  Both `repo` and `collection` are indexed, each on its own, and SQLite
   *  must pick one. Left to itself (there is no statistics table) it picks
   *  the repo index, which reads every record the viewer has ever written to
   *  find the handful that are friend records: about 75ms, on a copy of a
   *  live index, for a provider with 158k records. `INDEXED BY` sends it
   *  through the collection instead. Friend records are few across the whole
   *  network (329 in that copy, read in 0.05ms) and, unlike a provider's
   *  records, do not grow with every job served. */
  listViewerFriendSubjects(viewerDid: string): string[] {
    if (!viewerDid) return [];
    const rows = this.db
      .prepare(
        `SELECT json_extract(body, '$.subject') AS subject
           FROM records INDEXED BY records_collection_indexed_idx
          WHERE collection = 'dev.cocore.account.friend'
            AND repo = ?`,
      )
      .all(viewerDid) as Array<{ subject: unknown }>;
    const out: string[] = [];
    for (const r of rows) {
      if (typeof r.subject === "string" && r.subject.length > 0) out.push(r.subject);
    }
    return out;
  }

  upsert(rec: Omit<IndexedRecord, "indexedAt">): void {
    // Version guard: never let a stale, out-of-order, or replayed ingest
    // clobber a newer record body. The AppView is a cache the dashboard
    // reads, fed by two independent, unordered writers — the console's
    // best-effort bridge mirror (fired the instant an owner edits a setting)
    // and the firehose (which lags and can re-deliver older commits on
    // reconnect/backfill). A blind `INSERT OR REPLACE` here makes the LAST
    // ARRIVAL win regardless of which write is actually newer, so a lagging
    // firehose replay of a pre-edit provider commit silently reverts an
    // owner's just-saved `shareLocation` / `proBono` (and every other
    // owner-set field) in the dashboard even though their PDS — the real
    // source of truth — is correct. Drop the write when the incoming body
    // is strictly older than what we hold; equal/newer still applies, so
    // idempotent replay and legitimate updates are unaffected. Records with
    // no comparable `createdAt` keep the prior last-writer-wins behavior.
    const params = {
      uri: rec.uri,
      cid: rec.cid,
      collection: rec.collection,
      repo: rec.repo,
      rkey: rec.rkey,
      body: JSON.stringify(rec.body),
    };
    // Whatever happens below, something tried to write this row: a proof
    // fetched before now may be older than what the writer had.
    this.markRowChanged(rec.uri);
    const incoming = bodyCreatedAt(rec.body);
    // An account that is inactive at its PDS is not served. Whatever arrives
    // for it meanwhile (a replayed commit, or a new one whose reactivation
    // has not been confirmed yet) joins its other rows in the set-aside
    // table and comes back with them.
    if (this.inactiveStatusStmt.get(rec.repo) !== undefined) {
      this.writeAside.immediate(incoming, params);
      return;
    }
    if (incoming === null) {
      // No version to compare — plain last-writer-wins, no read needed.
      this.served.upsert.run(params);
      // The record is in its repo again: the index serves it, the copy that
      // was kept for the exchange is not needed, and an earlier delete of it
      // that could not be proven no longer says anything.
      this.backInRepo(rec.uri, rec.cid);
      return;
    }
    // Versioned record — guard the write atomically (see prepareWriter).
    this.served.guardedUpsert.immediate(incoming, params);
  }

  get(uri: string): IndexedRecord | null {
    const row = this.getStmt.get(uri) as StoredRow | undefined;
    if (!row) return null;
    return { ...row, body: JSON.parse(row.body) };
  }

  /** `get`, and failing that the copy that is set aside because its account
   *  is inactive at its PDS. For the settlement resolver ONLY: a provider
   *  that did the work is still owed for it when the requester's account
   *  went inactive afterwards, and the requester's PDS no longer hands out
   *  the job and payment authorization that prove it. Nothing that serves
   *  the index may call this. */
  getEvenIfSetAside(uri: string): IndexedRecord | null {
    const row = (this.getStmt.get(uri) ?? this.getSetAsideStmt.get(uri)) as StoredRow | undefined;
    if (!row) return null;
    return { ...row, body: JSON.parse(row.body) };
  }

  listByCollection(collection: string, limit = 50): IndexedRecord[] {
    const rows = this.getByCollectionStmt.all(collection, limit) as Array<
      Omit<IndexedRecord, "body"> & { body: string }
    >;
    return rows.map((r) => ({ ...r, body: JSON.parse(r.body) }));
  }

  /** Discovery directory used by /friends.
   *
   *  Returns every DID that's left ANY footprint under
   *  `dev.cocore.*` on the AppView — i.e. anyone who has OAuth'd
   *  into the console (the first sign-in callback publishes a
   *  profile record), dispatched a job, run a provider, or
   *  friended someone. Joined with their profile + provider
   *  counts so the UI can render a card without further fan-out.
   *
   *  Why not just tokenGrant: token-grant records are published to
   *  the EXCHANGE's repo (with the recipient DID in body.recipient),
   *  not the recipient's own repo — so grouping by `repo` over
   *  tokenGrants surfaces only the exchange. The right primary
   *  signal is profile records (auto-provisioned on every OAuth
   *  callback via `ensureMyProfile`), unioned with any other
   *  cocore namespace activity to catch power users who use the
   *  API directly without ever loading the console.
   *
   *  Sortable by `recent` (most recent indexed activity of any
   *  kind) or `newest` (first time we saw any cocore record from
   *  this DID — effectively signup time when the profile path
   *  fires).
   *
   *  Pagination: OFFSET-based. The directory turns over slowly and
   *  the page size is small (≤100); a sliding cursor would add
   *  complexity without changing the access pattern. Limit caps at
   *  100 to keep a hot page-load bounded.
   *
   *  Excludes the signed-in viewer's own DID when `viewerDid` is
   *  supplied — there's no value in offering "friend yourself" in
   *  the directory.
   *
   *  `excludeViewerFriends` (with `viewerDid`) omits DIDs the viewer
   *  has already friended (`dev.cocore.account.friend` subject).
   *
   *  `providersOnly` filters down to DIDs that own at least one
   *  `dev.cocore.compute.provider` record — useful for users
   *  who want to friend hardware operators rather than fellow
   *  requesters. */
  listAccounts(
    opts: {
      limit?: number;
      offset?: number;
      sortBy?: "recent" | "newest";
      providersOnly?: boolean;
      viewerDid?: string;
      /** When true with `viewerDid`, omit directory rows whose DID appears as
       *  `subject` on any `dev.cocore.account.friend` record in the viewer's repo
       *  (people you've already friended). */
      excludeViewerFriends?: boolean;
      /** Case-insensitive substring match on profile handle and/or DID (for
       *  directory search / typeahead). Leading `@` is ignored. */
      query?: string;
    } = {},
  ): { accounts: AccountSummary[]; total: number } {
    const limit = Math.min(Math.max(opts.limit ?? 24, 1), 100);
    const offset = Math.max(opts.offset ?? 0, 0);
    const sortBy = opts.sortBy ?? "recent";
    const providersOnly = opts.providersOnly === true;
    const viewerDid = opts.viewerDid ?? "";
    const excludeViewerFriends = opts.excludeViewerFriends === true && viewerDid.length > 0;
    const queryNeedle = opts.query?.trim().replace(/^@/, "").toLowerCase() ?? "";
    const useQueryFilter = queryNeedle.length > 0;

    // We compute the candidate set + ordering in SQL with a CTE so
    // the database does the sort + slice. Profile fields are joined
    // in but `body` is left as a JSON text column — we parse only
    // the fields we need (displayName, avatarUrl, handle) per row,
    // not the whole record.
    //
    // The "recent activity" timestamp considers ALL collections,
    // not just tokenGrant — so a member who hasn't published a
    // profile but has been dispatching jobs is surfaced near the
    // top, while a member who signed up months ago and has been
    // dormant sinks. (We could narrow this to compute records if
    // pure-touch activity proves noisy; flatlining the dormant set
    // by ANY indexed record is the right v1 signal.)
    //
    // Ties (two members indexed in the same second, which a backfill
    // produces by the hundred) break on the DID, so that LIMIT/OFFSET
    // pages neither repeat nor skip a member.
    const orderColumn = sortBy === "newest" ? "m.joinedAt" : "m.lastActivityAt";

    const filterClauses: string[] = [];
    const params: Array<string | number> = [];
    if (viewerDid) {
      filterClauses.push("m.repo != ?");
      params.push(viewerDid);
    }
    if (excludeViewerFriends) {
      // Read the viewer's friend DIDs ONCE, then filter with a literal set.
      //
      // This used to be a correlated `NOT EXISTS` subquery running
      // `json_extract(fr.body, '$.subject')` per candidate row. There is no
      // index on the extracted field, so SQLite re-scanned the viewer's friend
      // records and JSON-parsed each one for every member in the directory —
      // O(members x friends) with a parse per pair. `better-sqlite3` is
      // synchronous, so that pinned the AppView's single event loop for the
      // whole query, and every other request (down to the trivial
      // `session-info` read) queued behind it. Measured on production:
      // listAccounts went from 0.64s to 19.5s purely by adding
      // `excludeViewerFriends=true&viewerDid=...`, and /friends issues four of
      // these concurrently.
      //
      // A viewer's friend list is small and bounded, so one query up front is
      // strictly cheaper than a per-row subquery, and the JSON parsing happens
      // once per friend instead of once per (member, friend) pair.
      const friendDids = this.listViewerFriendSubjects(viewerDid);
      if (friendDids.length > 0) {
        filterClauses.push(`m.repo NOT IN (${friendDids.map(() => "?").join(",")})`);
        params.push(...friendDids);
      }
      // No friends → nothing to exclude, so no clause at all.
    }
    if (providersOnly) {
      filterClauses.push("pc.providerCount > 0");
    }
    if (useQueryFilter) {
      filterClauses.push(
        "(instr(lower(coalesce(json_extract(p.profileBody, '$.handle'), '')), ?) > 0 OR instr(lower(m.repo), ?) > 0)",
      );
      params.push(queryNeedle, queryNeedle);
    }
    const where = filterClauses.length === 0 ? "" : `WHERE ${filterClauses.join(" AND ")}`;

    // The candidate set, built by SEEKING, never by scanning.
    //
    // `members` is every repo that has published ANY dev.cocore.* record.
    // `joinedAt` is their earliest such record, which is signup-time when
    // their first record is a profile (the common case for users who hit
    // the console) or first-activity-time for power users who came in via
    // the API. `lastActivityAt` is their latest record of any collection.
    //
    // This used to be two `GROUP BY repo` passes over `records`
    // (MIN(indexed_at) and MAX(indexed_at)), run once for the count and
    // once more for the page. `records` holds every job, payment
    // authorization, attestation and receipt on the network, so those
    // passes read the whole table to answer a question about a few hundred
    // members — and `better-sqlite3` is synchronous, so the AppView's single
    // event loop answered nothing else meanwhile (the same failure as the
    // `excludeViewerFriends` subquery above). Measured on a copy of a live
    // index, 367k records for 361 members: 1.3s per call, every call,
    // whatever the `limit`, with `/healthz` waiting behind each one.
    //
    // Now the cost follows the number of MEMBERS, not of records:
    //   - `repos` walks the distinct repos with one index seek each (the
    //     recursive step asks for "the next repo after this one") instead
    //     of reading every record to find them;
    //   - each member's two timestamps are the two ends of its range in
    //     `records_repo_indexed_idx (repo, indexed_at)`: one seek each. The
    //     `LIKE` on the joinedAt side is checked against the first row and
    //     passes at once, because nothing but dev.cocore.* is indexed
    //     today; it stays so the meaning does not change if that ever does.
    // The same copy answers in under 10ms.
    //
    // `indexed_at >= ''` is true of every row. It is there because the index
    // is partial on exactly that condition (see SCHEMA for why), and a
    // partial index is only usable by a query that states its condition.
    //
    // `INDEXED BY` and `MATERIALIZED` pin the plan. Without them SQLite is
    // free to walk a repo's rows through `records_repo_idx` and sort them,
    // or to probe `profiles` once per member through the repo index — each
    // of which is the full read again. `INDEXED BY` also turns a missing or
    // unusable index into an error at the first call rather than a silent
    // return to the slow plan.
    const directoryCtes = `
      WITH RECURSIVE repos(repo) AS (
        SELECT MIN(repo) FROM records
        UNION ALL
        SELECT (SELECT MIN(repo) FROM records WHERE repo > repos.repo)
        FROM repos WHERE repos.repo IS NOT NULL
      ),
      members AS MATERIALIZED (
        SELECT repo, joinedAt, lastActivityAt FROM (
          SELECT
            r.repo AS repo,
            (SELECT indexed_at FROM records INDEXED BY records_repo_indexed_idx
              WHERE repo = r.repo AND indexed_at >= ''
                AND collection LIKE 'dev.cocore.%'
              ORDER BY indexed_at ASC LIMIT 1) AS joinedAt,
            (SELECT indexed_at FROM records INDEXED BY records_repo_indexed_idx
              WHERE repo = r.repo AND indexed_at >= ''
              ORDER BY indexed_at DESC LIMIT 1) AS lastActivityAt
          FROM repos r WHERE r.repo IS NOT NULL
        ) WHERE joinedAt IS NOT NULL
      ),
      profiles AS MATERIALIZED (
        SELECT repo, body AS profileBody
        FROM records WHERE collection = 'dev.cocore.account.profile'
      ),
      provider_counts AS MATERIALIZED (
        SELECT repo, COUNT(*) AS providerCount
        FROM records WHERE collection = 'dev.cocore.compute.provider'
        GROUP BY repo
      )
    `;

    // Count first — we need the total for "page N of M" UI.
    const countSql = `
      ${directoryCtes}
      SELECT COUNT(*) AS n FROM members m
      LEFT JOIN provider_counts pc USING (repo)
      LEFT JOIN profiles p USING (repo)
      ${where}
    `;
    const total = (this.db.prepare(countSql).get(...params) as { n: number }).n;

    const sql = `
      ${directoryCtes}
      SELECT
        m.repo AS did,
        m.joinedAt,
        m.lastActivityAt,
        p.profileBody,
        COALESCE(pc.providerCount, 0) AS providerCount
      FROM members m
      LEFT JOIN profiles p USING (repo)
      LEFT JOIN provider_counts pc USING (repo)
      ${where}
      ORDER BY ${orderColumn} DESC, m.repo ASC
      LIMIT ? OFFSET ?
    `;
    const rows = this.db.prepare(sql).all(...params, limit, offset) as Array<{
      did: string;
      joinedAt: string;
      lastActivityAt: string | null;
      profileBody: string | null;
      providerCount: number;
    }>;

    const accounts: AccountSummary[] = rows.map((r) => {
      let handle: string | null = null;
      let displayName: string | null = null;
      let avatarUrl: string | null = null;
      if (r.profileBody) {
        try {
          const profile = JSON.parse(r.profileBody) as {
            handle?: unknown;
            displayName?: unknown;
            avatarUrl?: unknown;
          };
          if (typeof profile.handle === "string" && profile.handle.length > 0) {
            handle = profile.handle;
          }
          if (typeof profile.displayName === "string" && profile.displayName.length > 0) {
            displayName = profile.displayName;
          }
          if (typeof profile.avatarUrl === "string" && profile.avatarUrl.length > 0) {
            avatarUrl = profile.avatarUrl;
          }
        } catch {
          // malformed profile body — fall through with null fields
        }
      }
      return {
        did: r.did,
        handle,
        displayName,
        avatarUrl,
        joinedAt: r.joinedAt,
        lastActivityAt: r.lastActivityAt ?? r.joinedAt,
        providerCount: r.providerCount,
        isProvider: r.providerCount > 0,
      };
    });

    return { accounts, total };
  }

  /** Build the full profile-page payload for a DID. Returns null when
   *  the DID has no cocore footprint at all (no record under their
   *  repo in any `dev.cocore.*` collection). The page route treats
   *  null as a 404. "Joined at" is the earliest indexed record on
   *  the DID's repo — when a user OAuth's into the console for the
   *  first time, `ensureMyProfile` publishes a profile record, and
   *  that record's indexedAt becomes their effective signup time. */
  getProfile(did: string): ProfilePagePayload | null {
    const headRows = this.db
      .prepare(
        `WITH
           membership AS (
             SELECT repo, MIN(indexed_at) AS joinedAt
             FROM records WHERE collection LIKE 'dev.cocore.%' AND repo = ?
             GROUP BY repo
           ),
           activity AS (
             SELECT repo, MAX(indexed_at) AS lastActivityAt
             FROM records WHERE repo = ?
             GROUP BY repo
           ),
           profile AS (
             SELECT repo, body AS profileBody
             FROM records WHERE collection = 'dev.cocore.account.profile' AND repo = ?
             LIMIT 1
           )
         SELECT
           ? AS did,
           g.joinedAt AS joinedAt,
           a.lastActivityAt AS lastActivityAt,
           p.profileBody AS profileBody
         FROM (SELECT 1) one
         LEFT JOIN membership g ON 1=1
         LEFT JOIN activity a ON 1=1
         LEFT JOIN profile p ON 1=1`,
      )
      .all(did, did, did, did) as Array<{
      did: string;
      joinedAt: string | null;
      lastActivityAt: string | null;
      profileBody: string | null;
    }>;

    const head = headRows[0];
    if (!head || (!head.joinedAt && !head.lastActivityAt && !head.profileBody)) {
      return null;
    }

    let handle: string | null = null;
    let displayName: string | null = null;
    let avatarUrl: string | null = null;
    let bio: string | null = null;
    if (head.profileBody) {
      try {
        const profile = JSON.parse(head.profileBody) as {
          handle?: unknown;
          displayName?: unknown;
          avatarUrl?: unknown;
          bio?: unknown;
        };
        if (typeof profile.handle === "string" && profile.handle.length > 0) {
          handle = profile.handle;
        }
        if (typeof profile.displayName === "string" && profile.displayName.length > 0) {
          displayName = profile.displayName;
        }
        if (typeof profile.avatarUrl === "string" && profile.avatarUrl.length > 0) {
          avatarUrl = profile.avatarUrl;
        }
        if (typeof profile.bio === "string" && profile.bio.length > 0) {
          bio = profile.bio;
        }
      } catch {
        // malformed body — fall through with null fields
      }
    }

    const machineRows = this.db
      .prepare(
        `SELECT rkey, body FROM records
         WHERE collection = 'dev.cocore.compute.provider' AND repo = ?
         ORDER BY indexed_at DESC`,
      )
      .all(did) as Array<{ rkey: string; body: string }>;
    const machines: ProfileMachineSummary[] = machineRows.map((row) => {
      let parsed: {
        machineLabel?: unknown;
        chip?: unknown;
        ramGB?: unknown;
        supportedModels?: unknown;
        active?: unknown;
        createdAt?: unknown;
        trustLevel?: unknown;
      } = {};
      try {
        parsed = JSON.parse(row.body) as typeof parsed;
      } catch {
        /* leave defaults */
      }
      return {
        rkey: row.rkey,
        machineLabel:
          typeof parsed.machineLabel === "string" && parsed.machineLabel.length > 0
            ? parsed.machineLabel
            : null,
        chip: typeof parsed.chip === "string" && parsed.chip.length > 0 ? parsed.chip : null,
        ramGB: typeof parsed.ramGB === "number" ? parsed.ramGB : null,
        supportedModels: Array.isArray(parsed.supportedModels)
          ? parsed.supportedModels.filter((m): m is string => typeof m === "string")
          : [],
        active: typeof parsed.active === "boolean" ? parsed.active : null,
        createdAt:
          typeof parsed.createdAt === "string" && parsed.createdAt.length > 0
            ? parsed.createdAt
            : null,
        trustLevel:
          typeof parsed.trustLevel === "string" && parsed.trustLevel.length > 0
            ? parsed.trustLevel
            : null,
      };
    });

    const counts = this.db
      .prepare(
        `SELECT
           SUM(CASE WHEN collection = 'dev.cocore.compute.job' THEN 1 ELSE 0 END) AS jobCount,
           SUM(CASE WHEN collection = 'dev.cocore.compute.receipt' THEN 1 ELSE 0 END) AS receiptCount
         FROM records WHERE repo = ?`,
      )
      .get(did) as { jobCount: number | null; receiptCount: number | null };

    // Count DISTINCT frienders, not raw friend records. Without this,
    // a friender who accidentally published the same friend record N
    // times (race between concurrent "Friend" clicks before the
    // post-write dedup in addFriend landed) would inflate the
    // "Trusted by N" headline. We treat one friender = one trust
    // declaration regardless of how many records they emitted.
    const inbound = this.db
      .prepare(
        `SELECT COUNT(DISTINCT repo) AS n FROM records
         WHERE collection = 'dev.cocore.account.friend'
           AND json_extract(body, '$.subject') = ?`,
      )
      .get(did) as { n: number };

    return {
      did,
      handle,
      displayName,
      bio,
      avatarUrl,
      joinedAt: head.joinedAt,
      lastActivityAt: head.lastActivityAt,
      machines,
      jobCount: counts.jobCount ?? 0,
      receiptCount: counts.receiptCount ?? 0,
      incomingFriendsCount: inbound.n,
      weekSeries: this.buildProfileWeekSeries(did),
      latency: this.getProviderLatency(did),
    };
  }

  /** Latency summary over a single provider's most-recent receipts.
   *  Walks at most `limit` (default 100) of the DID's receipts,
   *  newest-first, and folds each one's `completedAt − startedAt`
   *  into the summary. */
  getProviderLatency(did: string, limit = 100): LatencyStats {
    const cap = Math.max(1, Math.min(limit, 1000));
    const rows = this.db
      .prepare(
        `SELECT body FROM records
         WHERE repo = ? AND collection = 'dev.cocore.compute.receipt'
         ORDER BY indexed_at DESC LIMIT ?`,
      )
      .all(did, cap) as Array<{ body: string }>;
    const samples: number[] = [];
    for (const row of rows) {
      const l = parseReceiptLatency(row.body);
      if (l) samples.push(l.ms);
    }
    return summarizeLatencies(samples);
  }

  /** Network latency rollup for the `latency` AppView endpoint and the
   *  marketing snapshot. `overall` is the last `perGroupLimit` receipts
   *  across the whole network; `byProvider` / `byModel` each keep an
   *  independent last-`perGroupLimit` window so the figures answer
   *  "what's the typical recent latency for this machine / model?"
   *  without one heavy hitter swamping the sample. We scan a bounded
   *  slice of recent receipts (same 5000 cap as `modelActivity`) so a
   *  large index doesn't turn this into a full-table walk. */
  latencyOverview(perGroupLimit = 100): LatencyOverview {
    const rows = this.db
      .prepare(
        `SELECT repo, body FROM records
         WHERE collection = 'dev.cocore.compute.receipt'
         ORDER BY indexed_at DESC LIMIT 5000`,
      )
      .all() as Array<{ repo: string; body: string }>;
    const overall: number[] = [];
    const byProvider = new Map<string, number[]>();
    const byModel = new Map<string, number[]>();
    for (const row of rows) {
      const l = parseReceiptLatency(row.body);
      if (!l) continue;
      if (overall.length < perGroupLimit) overall.push(l.ms);
      let ps = byProvider.get(row.repo);
      if (!ps) {
        ps = [];
        byProvider.set(row.repo, ps);
      }
      if (ps.length < perGroupLimit) ps.push(l.ms);
      if (l.model) {
        let ms = byModel.get(l.model);
        if (!ms) {
          ms = [];
          byModel.set(l.model, ms);
        }
        if (ms.length < perGroupLimit) ms.push(l.ms);
      }
    }
    return {
      generatedAt: new Date().toISOString(),
      overall: summarizeLatencies(overall),
      byProvider: Array.from(byProvider.entries()).map(([did, s]) => ({
        did,
        stats: summarizeLatencies(s),
      })),
      byModel: Array.from(byModel.entries()).map(([modelId, s]) => ({
        modelId,
        stats: summarizeLatencies(s),
      })),
    };
  }

  /** 52 weekly buckets (UTC Monday boundaries) for profile sparklines. */
  private buildProfileWeekSeries(did: string): ProfileWeekSeries {
    const MS_DAY = 86_400_000;
    const MS_WEEK = 7 * MS_DAY;
    const now = Date.now();
    const clock = new Date(now);
    const utcMidnight = Date.UTC(clock.getUTCFullYear(), clock.getUTCMonth(), clock.getUTCDate());
    const dow = clock.getUTCDay();
    const daysFromMonday = (dow + 6) % 7;
    const newestMonday = utcMidnight - daysFromMonday * MS_DAY;
    const oldestMonday = newestMonday - 51 * MS_WEEK;
    const starts = Array.from({ length: 53 }, (_, i) => oldestMonday + i * MS_WEEK);
    const oldestDate = new Date(oldestMonday);
    const pad2 = (n: number) => String(n).padStart(2, "0");
    const oldestWeekStart = `${oldestDate.getUTCFullYear()}-${pad2(oldestDate.getUTCMonth() + 1)}-${pad2(oldestDate.getUTCDate())}`;

    const weekIndex = (iso: string | null | undefined): number => {
      if (!iso) return 0;
      const ts = Date.parse(iso);
      if (!Number.isFinite(ts)) return 0;
      const start0 = starts[0];
      const start52 = starts[52];
      if (start0 === undefined || start52 === undefined) return 0;
      if (ts < start0) return 0;
      if (ts >= start52) return 51;
      for (let i = 0; i < 52; i++) {
        const a = starts[i];
        const b = starts[i + 1];
        if (a === undefined || b === undefined) continue;
        if (ts >= a && ts < b) return i;
      }
      return 51;
    };

    const jobsDispatched = Array.from({ length: 52 }, () => 0);
    const jobRows = this.db
      .prepare(
        `SELECT indexed_at FROM records
         WHERE repo = ? AND collection = 'dev.cocore.compute.job'`,
      )
      .all(did) as Array<{ indexed_at: string }>;
    for (const row of jobRows) {
      const wi = weekIndex(row.indexed_at);
      jobsDispatched[wi] = (jobsDispatched[wi] ?? 0) + 1;
    }

    const receiptsServed = Array.from({ length: 52 }, () => 0);
    const tokensIndexed = Array.from({ length: 52 }, () => 0);
    const receiptRows = this.db
      .prepare(
        `SELECT indexed_at, body FROM records
         WHERE repo = ? AND collection = 'dev.cocore.compute.receipt'`,
      )
      .all(did) as Array<{ indexed_at: string; body: string }>;
    for (const row of receiptRows) {
      const w = weekIndex(row.indexed_at);
      receiptsServed[w] = (receiptsServed[w] ?? 0) + 1;
      let tok = 0;
      try {
        const body = JSON.parse(row.body) as {
          tokens?: { in?: unknown; out?: unknown };
        };
        const tin = body.tokens?.in;
        const tout = body.tokens?.out;
        const a = typeof tin === "number" && Number.isFinite(tin) ? tin : 0;
        const b = typeof tout === "number" && Number.isFinite(tout) ? tout : 0;
        tok = a + b;
      } catch {
        /* ignore */
      }
      tokensIndexed[w] = (tokensIndexed[w] ?? 0) + tok;
    }

    const trustedByNew = Array.from({ length: 52 }, () => 0);
    const friendRows = this.db
      .prepare(
        `SELECT indexed_at FROM records
         WHERE collection = 'dev.cocore.account.friend'
           AND json_extract(body, '$.subject') = ?`,
      )
      .all(did) as Array<{ indexed_at: string }>;
    for (const row of friendRows) {
      const wi = weekIndex(row.indexed_at);
      trustedByNew[wi] = (trustedByNew[wi] ?? 0) + 1;
    }

    const provRows = this.db
      .prepare(
        `SELECT indexed_at FROM records
         WHERE repo = ? AND collection = 'dev.cocore.compute.provider'
         ORDER BY indexed_at ASC`,
      )
      .all(did) as Array<{ indexed_at: string }>;
    const machinesIndexedCumulative = Array.from({ length: 52 }, () => 0);
    let p = 0;
    for (let w = 0; w < 52; w++) {
      const end = starts[w + 1];
      if (end === undefined) break;
      while (p < provRows.length) {
        const ts = Date.parse(provRows[p]!.indexed_at);
        if (!Number.isFinite(ts) || ts >= end) break;
        p += 1;
      }
      machinesIndexedCumulative[w] = p;
    }

    return {
      oldestWeekStart,
      jobsDispatched,
      receiptsServed,
      machinesIndexedCumulative,
      tokensIndexed,
      trustedByNew,
    };
  }

  /** "Who has trusted me with work?" — every distinct friender whose
   *  PDS has a `dev.cocore.account.friend` record naming `did` as
   *  `body.subject`. Capped at `limit` (defaults to 50 — the UI
   *  surface is a sidebar, not a full directory).
   *
   *  Returns one row per friender, even when a friender's PDS
   *  carries multiple records for the same subject (which happens
   *  if their console rapid-fire-double-published before the
   *  post-write dedup in `addFriend` landed). For each friender we
   *  keep the record with the OLDEST `body.createdAt` — that's the
   *  stable "when did this trust start" timestamp regardless of
   *  later re-publishes.
   *
   *  Implementation: fetch all candidate rows, dedup in JS. We
   *  can't dedup purely in SQL because SQLite's CURRENT_TIMESTAMP
   *  has only second-level precision; three records inserted in
   *  the same second share an `indexed_at`, and the only reliable
   *  ordering signal is the `body.createdAt` we extract per row.
   *  The candidate set is bounded — `limit * 3` covers any
   *  pathologically duplicated friender — so the JS pass is cheap. */
  listIncomingFriends(did: string, limit = 50): IncomingFriend[] {
    const cap = Math.max(1, Math.min(limit, 200));
    // Pull more candidates than we need so the JS dedup has room.
    // Even if every friender has 10 dupes, 3x is enough to deliver
    // `cap` distinct frienders post-dedup. The query plan walks the
    // collection index + a hash on body.subject so this is O(matched
    // rows), not O(table).
    const rows = this.db
      .prepare(
        `SELECT repo, body, indexed_at AS indexedAt FROM records
         WHERE collection = 'dev.cocore.account.friend'
           AND json_extract(body, '$.subject') = ?
         ORDER BY indexed_at DESC
         LIMIT ?`,
      )
      .all(did, cap * 3) as Array<{ repo: string; body: string; indexedAt: string }>;
    if (rows.length === 0) return [];

    // Group by friender and keep the OLDEST record per group (by
    // body.createdAt, falling back to indexed_at if the body's
    // createdAt is missing/malformed). The kept row's createdAt is
    // what the UI shows as "friended you on …".
    interface Candidate {
      repo: string;
      body: string;
      createdAt: string;
      indexedAt: string;
    }
    const oldestPerRepo = new Map<string, Candidate>();
    for (const row of rows) {
      let createdAt = row.indexedAt;
      try {
        const parsed = JSON.parse(row.body) as { createdAt?: unknown };
        if (typeof parsed.createdAt === "string" && parsed.createdAt.length > 0) {
          createdAt = parsed.createdAt;
        }
      } catch {
        /* fall through to indexedAt */
      }
      const candidate: Candidate = {
        repo: row.repo,
        body: row.body,
        createdAt,
        indexedAt: row.indexedAt,
      };
      const existing = oldestPerRepo.get(row.repo);
      if (!existing || candidate.createdAt < existing.createdAt) {
        oldestPerRepo.set(row.repo, candidate);
      }
    }

    // Newest-friender-first ordering for the UI: sort by the
    // surviving createdAt descending, then trim to the requested
    // limit.
    const deduped = [...oldestPerRepo.values()].sort((a, b) =>
      a.createdAt < b.createdAt ? 1 : a.createdAt > b.createdAt ? -1 : 0,
    );
    const ordered = deduped.slice(0, cap);

    const out: IncomingFriend[] = [];
    for (const row of ordered) {
      const createdAt = row.createdAt;
      let frienderHandle: string | null = null;
      try {
        const body = JSON.parse(row.body) as {
          subjectHandle?: unknown;
        };
        // subjectHandle is the friender's denormalization of the
        // SUBJECT's handle (= my handle on their record), not the
        // friender's own handle. We can't recover the friender's
        // handle from their record body — the console resolves it
        // via the AppView profile lookup if needed.
        if (typeof body.subjectHandle === "string" && body.subjectHandle.length > 0) {
          // Intentionally unused here; left in the type for forward
          // compat if we add per-record handle context.
          void body.subjectHandle;
        }
      } catch {
        /* leave defaults */
      }
      out.push({
        friender: row.repo,
        frienderHandle,
        createdAt,
      });
    }
    return out;
  }

  /** Every directed trust edge in the network, for the explorer's
   *  friend graph. One row per `dev.cocore.account.friend` record:
   *  `repo` is the friender, `body.subject` the trusted DID. Deduped
   *  on (friender, subject) keeping the oldest createdAt, mirroring
   *  the console's per-(friender,subject) upsert so a double-click
   *  doesn't draw a doubled edge. `limit` caps raw rows scanned. */
  listFriendEdges(limit = 5000): FriendEdge[] {
    const cap = Math.max(1, Math.min(limit, 20000));
    const rows = this.db
      .prepare(
        `SELECT repo, body, indexed_at AS indexedAt FROM records
         WHERE collection = 'dev.cocore.account.friend'
           AND json_extract(body, '$.subject') IS NOT NULL
         ORDER BY indexed_at DESC
         LIMIT ?`,
      )
      .all(cap) as Array<{ repo: string; body: string; indexedAt: string }>;
    const byPair = new Map<string, FriendEdge>();
    for (const row of rows) {
      let subject: string | null = null;
      let createdAt = row.indexedAt;
      try {
        const body = JSON.parse(row.body) as { subject?: unknown; createdAt?: unknown };
        if (typeof body.subject === "string" && body.subject.startsWith("did:")) {
          subject = body.subject;
        }
        if (typeof body.createdAt === "string" && body.createdAt.length > 0) {
          createdAt = body.createdAt;
        }
      } catch {
        /* skip malformed bodies */
      }
      if (!subject || subject === row.repo) continue; // no self-edges
      const key = `${row.repo} ${subject}`;
      const existing = byPair.get(key);
      if (!existing || createdAt < existing.createdAt) {
        byPair.set(key, { friender: row.repo, subject, createdAt });
      }
    }
    return [...byPair.values()];
  }

  setCursor(k: string, v: string): void {
    this.db
      .prepare(`INSERT INTO cursor (k, v) VALUES (?, ?)
                ON CONFLICT(k) DO UPDATE SET v = excluded.v`)
      .run(k, v);
  }
  getCursor(k: string): string | null {
    const row = this.db.prepare(`SELECT v FROM cursor WHERE k = ?`).get(k) as
      | { v: string }
      | undefined;
    return row?.v ?? null;
  }
}
