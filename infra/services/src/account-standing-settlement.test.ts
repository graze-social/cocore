// Settlement when an account's standing at its PDS changes.
//
// The index stops serving the rows of an account that is inactive at its
// PDS: they are set aside. Two things must keep working across that:
//
//   - a provider is paid for work it did, even when the requester's account
//     went inactive right after dispatching (the job and the payment
//     authorization are set aside, and the requester's PDS refuses them);
//   - a provider that returns has its unsettled receipts attempted, even
//     though they come back with the dates they had.
//
// These run the real pieces together: the AppView Store, the
// AccountFollower, the PDS-backed resolver over the store view main.ts gives
// it, and the receipt pipeline. The exchange is a stand-in that resolves a
// receipt's dependencies in the real one's order (job, the job's payment
// authorization, attestation) through the resolver it is handed, and settles
// when all three resolve. Signatures and amounts are the exchange package's
// own tests.

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AccountFollower } from "@cocore/appview/indexer";
import { Store } from "@cocore/appview/store";
import type { Exchange, SettlementOutcome } from "@cocore/exchange";
import { Firehose, type IndexedRecord } from "@cocore/sdk";
import type { JobRecord, ReceiptRecord } from "@cocore/sdk/types";
import { describe, expect, it, vi } from "vitest";

import { createReceiptPipeline } from "./receipt-pipeline.ts";
import { makePdsBackedResolver, settlementResolverStore } from "./resolve-record.ts";

const REQUESTER = "did:plc:requester0000000000000";
const PROVIDER = "did:plc:provider00000000000000";
const OTHER = "did:plc:other00000000000000000";
const JOB = "dev.cocore.compute.job";
const AUTH = "dev.cocore.compute.paymentAuthorization";
const ATTESTATION = "dev.cocore.compute.attestation";
const RECEIPT = "dev.cocore.compute.receipt";
const SETTLEMENT = "dev.cocore.compute.settlement";
const DAY = 24 * 60 * 60 * 1000;

function dbPath(): string {
  return join(mkdtempSync(join(tmpdir(), "cocore-standing-settle-")), "appview.db");
}

function put(store: Store, repo: string, collection: string, rkey: string, body: object = {}) {
  const uri = `at://${repo}/${collection}/${rkey}`;
  store.upsert({ uri, cid: `cid-${rkey}`, collection, repo, rkey, body });
  return uri;
}

/** A job with its payment authorization in the requester's repo, and the
 *  provider's attestation. Returns a receipt for it, not yet stored. */
function dispatch(store: Store, n: string, provider = PROVIDER): IndexedRecord<ReceiptRecord> {
  const auth = put(store, REQUESTER, AUTH, `a${n}`);
  const job = put(store, REQUESTER, JOB, `j${n}`, { paymentAuthorization: { uri: auth } });
  const attestation = put(store, provider, ATTESTATION, "att");
  return {
    uri: `at://${provider}/${RECEIPT}/r${n}`,
    cid: `cid-r${n}`,
    collection: RECEIPT,
    repo: provider,
    rkey: `r${n}`,
    body: {
      job: { uri: job, cid: "cid-job" },
      requester: REQUESTER,
      attestation: { uri: attestation, cid: "cid-att" },
      tokens: { in: 1, out: 1 },
      price: { amount: 2, currency: "CC" },
    } as unknown as ReceiptRecord,
  };
}

type Answer = { httpStatus: number; body: unknown };
const active = (did: string): Answer => ({ httpStatus: 200, body: { did, active: true } });
const inactive = (did: string, status: string): Answer => ({
  httpStatus: 200,
  body: { did, active: false, status },
});
const repoNotFound: Answer = { httpStatus: 400, body: { error: "RepoNotFound" } };

/** The follower over a PDS whose answer per account the test sets. */
function accounts(store: Store, now: () => number = Date.now) {
  const answers = new Map<string, Answer>();
  const follower = new AccountFollower({
    store,
    deps: {
      resolvePds: async () => "https://pds.example.com",
      fetchRepoStatus: async (_pds: string, did: string) => answers.get(did) ?? active(did),
    },
    retryDelaysMs: [],
    recheckMs: 0,
    now,
    log: () => {},
  });
  return {
    follower,
    async says(did: string, answer: Answer) {
      answers.set(did, answer);
      follower.hint(did);
      await follower.idle();
    },
    async recheck() {
      follower.recheckInactive();
      await follower.idle();
    },
  };
}

function resolvingExchange(resolveRecord: (uri: string) => Promise<IndexedRecord | null>) {
  const settled = new Set<string>();
  const attempted: string[] = [];
  async function onReceipt(rec: IndexedRecord<ReceiptRecord>): Promise<SettlementOutcome> {
    attempted.push(rec.uri);
    const settlement = { uri: `at://exchange/${SETTLEMENT}/${rec.rkey}`, cid: "cid-settlement" };
    if (settled.has(rec.uri)) return { kind: "duplicate", settlement };
    const job = await resolveRecord(rec.body.job.uri);
    if (!job) return { kind: "resolve-failed", missing: rec.body.job.uri };
    const authUri = (job.body as JobRecord).paymentAuthorization.uri;
    if (!(await resolveRecord(authUri))) return { kind: "resolve-failed", missing: authUri };
    const attUri = rec.body.attestation.uri;
    if (!(await resolveRecord(attUri))) return { kind: "resolve-failed", missing: attUri };
    settled.add(rec.uri);
    return { kind: "settled", settlement };
  }
  return {
    settled,
    attempted,
    exchange: {
      onReceipt,
      isReceiptSettled: (uri: string) => settled.has(uri),
    } as unknown as Exchange,
  };
}

const policy = {
  tokenGrant: 1_000_000,
  tokenFloor: 100_000,
  treasuryDid: "did:plc:treasury",
  treasuryFeeBps: 500,
  selfLoopFeeWaived: true,
  weeklyRefreshAmount: 0,
  refreshCadenceMinutes: 10_080,
  patronageFractionBps: 0,
  patronageCadenceDays: 30,
};

/** The resolver and pipeline over a store, wired as main.ts wires them. A
 *  PDS refuses the records of an inactive account, and nothing here is on
 *  any other PDS, so the PDS fallback finds nothing. */
function settlement(store: Store, opts: { reconcileBatchSize?: number } = {}) {
  const pdsAsked: string[] = [];
  const resolveOverPds = async (uri: string) => {
    pdsAsked.push(uri);
    return null;
  };
  const resolveRecord = makePdsBackedResolver({
    store: settlementResolverStore(store),
    held: (uri) => store.getHeldForSettlement(uri),
    resolveOverPds,
    log: () => {},
  });
  const ex = resolvingExchange(resolveRecord);
  const logs: string[] = [];
  const pipeline = createReceiptPipeline({
    exchange: ex.exchange,
    ledger: {
      applyReceipt: () => true,
      applyRefreshIfDue: () => {},
    } as unknown as Parameters<typeof createReceiptPipeline>[0]["ledger"],
    ledgerPolicy: policy,
    firehose: new Firehose(),
    store,
    treasuryDid: "did:plc:treasury",
    feeBps: 500,
    ...(opts.reconcileBatchSize ? { reconcileBatchSize: opts.reconcileBatchSize } : {}),
    log: (l) => logs.push(l),
  });
  return { ...ex, pipeline, pdsAsked, logs, resolveOverPds };
}

describe("a requester whose account goes inactive after dispatching", () => {
  it.each([
    ["deactivated", inactive(REQUESTER, "deactivated")],
    ["taken down", inactive(REQUESTER, "takendown")],
    ["deleted, inside the grace period", repoNotFound],
  ] as const)("is still settled against when it is %s", async (_what, answer) => {
    const store = new Store(dbPath());
    const receipt = dispatch(store, "1");
    const acct = accounts(store);
    await acct.says(REQUESTER, answer);
    // Nothing of the requester is served.
    expect(store.get(receipt.body.job.uri)).toBeNull();
    expect(store.listByCollection(JOB, 10)).toEqual([]);

    // The provider's receipt arrives.
    const s = settlement(store);
    store.upsert(receipt);
    const outcome = await s.pipeline.processReceipt(receipt);

    expect(outcome.kind).toBe("settled");
    // Resolved from the rows that are set aside: the PDS was never asked.
    expect(s.pdsAsked).toEqual([]);
    // And reading them for settlement did not start serving them.
    expect(store.get(receipt.body.job.uri)).toBeNull();
    store.db.close();
  });

  // A job its author deleted is kept for the exchange apart from the index
  // (`Store.getHeldForSettlement`). The two ways a requester's records can
  // leave the index meet here: one record held, the other set aside.
  it.each([
    ["deleted the job and then went inactive", "delete-first"],
    ["went inactive and the job was deleted after that", "inactive-first"],
  ] as const)("is still settled against when it %s", async (_what, order) => {
    const store = new Store(dbPath());
    const receipt = dispatch(store, "1");
    const jobUri = receipt.body.job.uri;
    const acct = accounts(store);
    if (order === "delete-first") expect(store.delete(jobUri)).toBe(true);
    await acct.says(REQUESTER, inactive(REQUESTER, "deactivated"));
    if (order === "inactive-first") expect(store.delete(jobUri)).toBe(true);
    // The job is in neither record table; its authorization is set aside.
    expect(store.getEvenIfSetAside(jobUri)).toBeNull();
    const authUri = `at://${REQUESTER}/${AUTH}/a1`;
    expect(store.get(authUri)).toBeNull();
    expect(store.getEvenIfSetAside(authUri)).not.toBeNull();

    const s = settlement(store);
    store.upsert(receipt);
    const outcome = await s.pipeline.processReceipt(receipt);

    expect(outcome.kind).toBe("settled");
    expect(s.pdsAsked).toEqual([]);
    // Settling served nothing of the requester's.
    expect(store.listByCollection(JOB, 10)).toEqual([]);
    expect(store.listByCollection(AUTH, 10)).toEqual([]);
    store.db.close();
  });

  it("cannot be settled against through a held copy once a deleted account's rows are removed", async () => {
    const store = new Store(dbPath());
    const receipt = dispatch(store, "1");
    const jobUri = receipt.body.job.uri;
    let t = Date.UTC(2026, 11, 1);
    const acct = accounts(store, () => t);
    await acct.says(REQUESTER, repoNotFound);
    // A delete of the job is applied while the rows wait out the grace
    // period, so a copy of it is held.
    expect(store.delete(jobUri)).toBe(true);
    expect(store.getHeldForSettlement(jobUri)).not.toBeNull();

    t += 7 * DAY;
    await acct.recheck();
    expect(store.tracksRepo(REQUESTER)).toBe(false);

    // The grace period is what bounds settlement against a deleted account.
    // A held copy does not extend it.
    const s = settlement(store);
    store.upsert(receipt);
    const outcome = await s.pipeline.processReceipt(receipt);
    expect(outcome).toEqual({ kind: "resolve-failed", missing: jobUri });
    store.db.close();
  });

  it("cannot be settled against by a resolver that reads only what the index serves", async () => {
    // What main.ts passed before: the store itself. Kept as the reason the
    // settlement view exists.
    const store = new Store(dbPath());
    const receipt = dispatch(store, "1");
    await accounts(store).says(REQUESTER, inactive(REQUESTER, "deactivated"));
    const resolve = makePdsBackedResolver({
      store,
      resolveOverPds: async () => null,
      log: () => {},
    });
    expect(await resolve(receipt.body.job.uri)).toBeNull();
    store.db.close();
  });

  it("can no longer be settled against once a deleted account's rows are removed", async () => {
    const store = new Store(dbPath());
    const receipt = dispatch(store, "1");
    let t = Date.UTC(2026, 11, 1);
    const acct = accounts(store, () => t);
    await acct.says(REQUESTER, repoNotFound);
    t += 7 * DAY;
    await acct.recheck();
    expect(store.tracksRepo(REQUESTER)).toBe(false);

    const s = settlement(store);
    store.upsert(receipt);
    const outcome = await s.pipeline.processReceipt(receipt);
    expect(outcome).toEqual({ kind: "resolve-failed", missing: receipt.body.job.uri });
    store.db.close();
  });
});

describe("a provider whose account comes back", () => {
  /** A provider with one receipt that was never attempted, dated a month
   *  ago, behind `newer` receipts of another provider. */
  function staleReceipt(store: Store, newer: number) {
    const old = dispatch(store, "old");
    store.upsert(old);
    store.db
      .prepare(`UPDATE records SET indexed_at = '2026-11-01 00:00:00' WHERE uri = ?`)
      .run(old.uri);
    for (let i = 0; i < newer; i++) store.upsert(dispatch(store, `n${i}`, OTHER));
    return old;
  }

  it("has its unsettled receipts attempted, however old they are", async () => {
    const store = new Store(dbPath());
    const old = staleReceipt(store, 3);
    const acct = accounts(store);
    await acct.says(PROVIDER, inactive(PROVIDER, "deactivated"));
    await acct.says(PROVIDER, active(PROVIDER));
    // Back with the date it had: outside the newest three.
    expect(store.get(old.uri)?.indexedAt).toBe("2026-11-01 00:00:00");
    expect(store.listByCollection(RECEIPT, 3).map((r) => r.uri)).not.toContain(old.uri);

    const s = settlement(store, { reconcileBatchSize: 3 });
    const summary = await s.pipeline.reconcileUnsettledReceipts();

    expect(s.settled.has(old.uri)).toBe(true);
    expect(summary).toMatchObject({ restoredAccounts: 1, attempted: 4, settled: 4 });
    expect(s.logs.join("\n")).toContain(
      `${PROVIDER} is served again; went over its 1 receipts, attempted 1 that had no settlement`,
    );
    // Looked at once. The next pass is an ordinary one.
    expect(store.restoredRepos()).toEqual([]);
    const next = await s.pipeline.reconcileUnsettledReceipts();
    expect(next.restoredAccounts).toBe(0);
    store.db.close();
  });

  it("is not reached by a pass over the newest receipts alone", async () => {
    // The same index with nothing listing the provider as restored: the
    // old receipt is never attempted. This is what the listing is for.
    const store = new Store(dbPath());
    const old = staleReceipt(store, 3);
    const s = settlement(store, { reconcileBatchSize: 3 });
    await s.pipeline.reconcileUnsettledReceipts();
    await s.pipeline.reconcileUnsettledReceipts();
    expect(s.attempted).not.toContain(old.uri);
    store.db.close();
  });

  it("is still looked at when the process restarts between its return and the next pass", async () => {
    const path = dbPath();
    const before = new Store(path);
    const old = staleReceipt(before, 3);
    const acct = accounts(before);
    await acct.says(PROVIDER, inactive(PROVIDER, "suspended"));
    await acct.says(PROVIDER, active(PROVIDER));
    await acct.follower.stop();
    before.db.close();

    const after = new Store(path);
    const s = settlement(after, { reconcileBatchSize: 3 });
    await s.pipeline.reconcileUnsettledReceipts();
    expect(s.settled.has(old.uri)).toBe(true);
    after.db.close();
  });

  it("has only its unsettled receipts attempted, across pages", async () => {
    const store = new Store(dbPath());
    const all = Array.from({ length: 1_201 }, (_, i) => dispatch(store, `p${i}`));
    for (const r of all) store.upsert(r);
    const s = settlement(store);
    // All but three were settled long ago. One of those settlements is
    // known from the index, the rest only to the exchange.
    const unsettled = [all[0]!, all[600]!, all[1_200]!].map((r) => r.uri);
    for (const r of all) if (!unsettled.includes(r.uri)) s.settled.add(r.uri);
    s.settled.delete(all[5]!.uri);
    put(store, "did:plc:exchange", SETTLEMENT, "s5", { receipt: { uri: all[5]!.uri } });

    const acct = accounts(store);
    await acct.says(PROVIDER, inactive(PROVIDER, "deactivated"));
    await acct.says(PROVIDER, active(PROVIDER));
    const yielded = vi.fn();
    setImmediate(yielded);
    // `limit: 0` leaves out the ordinary walk over the newest receipts, so
    // every attempt below is the restored account's.
    const summary = await s.pipeline.reconcileUnsettledReceipts({ limit: 0 });

    expect(s.attempted).toEqual(unsettled);
    expect(summary).toMatchObject({ restoredAccounts: 1, attempted: 3, settled: 3, rejected: 0 });
    expect(s.logs.join("\n")).toContain("went over its 1201 receipts, attempted 3");
    // 1,201 receipts are three pages. Other work ran in between.
    expect(yielded).toHaveBeenCalled();
    store.db.close();
  });

  it("is left for the next ordinary pass by a backfill that targets someone else", async () => {
    const store = new Store(dbPath());
    const old = staleReceipt(store, 3);
    const acct = accounts(store);
    await acct.says(PROVIDER, inactive(PROVIDER, "deactivated"));
    await acct.says(PROVIDER, active(PROVIDER));
    const s = settlement(store, { reconcileBatchSize: 3 });

    const targeted = await s.pipeline.reconcileUnsettledReceipts({
      filter: (r) => r.repo === OTHER,
    });
    expect(targeted.restoredAccounts).toBe(0);
    expect(s.settled.has(old.uri)).toBe(false);
    expect(store.restoredRepos()).toEqual([PROVIDER]);

    await s.pipeline.reconcileUnsettledReceipts();
    expect(s.settled.has(old.uri)).toBe(true);
    store.db.close();
  });

  it("stays listed when the pass fails part-way, and is gone over again", async () => {
    const store = new Store(dbPath());
    const old = staleReceipt(store, 0);
    const acct = accounts(store);
    await acct.says(PROVIDER, inactive(PROVIDER, "deactivated"));
    await acct.says(PROVIDER, active(PROVIDER));
    const s = settlement(store);

    const list = store.listRepoRecords.bind(store);
    store.listRepoRecords = () => {
      throw new Error("database is locked");
    };
    await expect(s.pipeline.reconcileUnsettledReceipts()).rejects.toThrow("database is locked");
    expect(store.restoredRepos()).toEqual([PROVIDER]);

    store.listRepoRecords = list;
    await s.pipeline.reconcileUnsettledReceipts();
    expect(s.settled.has(old.uri)).toBe(true);
    expect(store.restoredRepos()).toEqual([]);
    store.db.close();
  });
});
