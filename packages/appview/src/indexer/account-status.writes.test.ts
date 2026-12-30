// The write routes' WriteConfirmer and the AccountFollower act on the same
// rows, each after a request of its own to the account's PDS. These tests
// run the real pair over one Store, with a REAL signed repo behind the
// confirmer (as write-confirm.test.ts does), and hold the confirmer's proof
// in flight while the follower changes the account's standing.
//
// What has to hold: a proof that lands after the account's rows moved goes
// where the account's standing says, and a proof that lands after a deleted
// account's rows were removed for good does not bring a row back.

import { Secp256k1Keypair } from "@atproto/crypto";
import { MemoryBlockstore, Repo, WriteOpAction, getRecords } from "@atproto/repo";
import { describe, expect, it, vi } from "vitest";

import { Store } from "../store.ts";
import {
  AccountFollower,
  type AccountStatusDeps,
  type RepoStatusAnswer,
} from "./account-status.ts";
import { Indexer } from "./index.ts";
import type { IntakeDeps, RecordPath } from "./jetstream-intake.ts";
import { WriteConfirmer } from "./write-confirm.ts";

const ALICE = "did:plc:alice0000000000000000000";
const BOB = "did:plc:bob000000000000000000000";
const PROFILE = "dev.cocore.account.profile";
const JOB = "dev.cocore.compute.job";
const PDS = "https://pds.example.com";
const SELF: RecordPath = { did: ALICE, collection: PROFILE, rkey: "self" };
const SELF_URI = `at://${ALICE}/${PROFILE}/self`;
const DAY = 24 * 60 * 60 * 1000;

async function collect(chunks: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for await (const chunk of chunks) parts.push(chunk);
  const out = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/** A real signed repo for ALICE, empty to begin with. */
async function makeRepo() {
  const keypair = await Secp256k1Keypair.create();
  const storage = new MemoryBlockstore();
  let repo = await Repo.create(storage, ALICE, keypair, []);
  const cidAt = async (collection: string, rkey: string) =>
    (await repo.data.get(`${collection}/${rkey}`))?.toString() ?? null;
  return {
    signingKey: keypair.did(),
    async put(collection: string, rkey: string, record: Record<string, unknown>): Promise<string> {
      const action = (await cidAt(collection, rkey)) ? WriteOpAction.Update : WriteOpAction.Create;
      repo = await repo.applyWrites({ action, collection, rkey, record }, keypair);
      return (await cidAt(collection, rkey))!;
    },
    async remove(collection: string, rkey: string): Promise<void> {
      repo = await repo.applyWrites({ action: WriteOpAction.Delete, collection, rkey }, keypair);
    },
    proof: (path: RecordPath) =>
      collect(getRecords(storage, repo.cid, [{ collection: path.collection, rkey: path.rkey }])),
  };
}

/** Proofs from the repo as an honest PDS serves them, each held back until
 *  the test lets it through: the PDS has answered, and the answer is still
 *  on its way. */
function heldProofs(repo: Awaited<ReturnType<typeof makeRepo>>) {
  let release = () => {};
  const released = new Promise<void>((resolve) => {
    release = resolve;
  });
  let inFlight = 0;
  const deps: IntakeDeps = {
    resolveIdentity: async () => ({ pds: PDS, signingKey: repo.signingKey }),
    fetchRecordProof: async (_pds, path) => {
      const car = await repo.proof(path);
      inFlight += 1;
      await released;
      return car;
    },
  };
  return { deps, release, inFlight: () => inFlight };
}

const says = (did: string, status?: string): RepoStatusAnswer => ({
  httpStatus: 200,
  body: { did, active: status === undefined, ...(status ? { status } : {}) },
});
const repoNotFound: RepoStatusAnswer = {
  httpStatus: 400,
  body: { error: "RepoNotFound", message: "RepoNotFound: test" },
};

function setup(repo: Awaited<ReturnType<typeof makeRepo>>) {
  const store = new Store(":memory:");
  const proofs = heldProofs(repo);
  const confirmer = new WriteConfirmer(new Indexer(store), store, proofs.deps, {
    retryDelaysMs: [],
  });
  let t = Date.UTC(2026, 11, 1);
  const answers = new Map<string, RepoStatusAnswer>();
  const deps: AccountStatusDeps = {
    resolvePds: async () => PDS,
    fetchRepoStatus: async (_pds, did) => answers.get(did) ?? says(did),
  };
  const follower = new AccountFollower({
    store,
    deps,
    retryDelaysMs: [],
    recheckMs: 0,
    now: () => t,
    log: () => {},
  });
  return {
    store,
    proofs,
    confirmer,
    advance: (ms: number) => {
      t += ms;
    },
    /** The account's PDS now gives this answer, and the follower has acted
     *  on it. */
    async pdsSays(did: string, answer: RepoStatusAnswer) {
      answers.set(did, answer);
      follower.hint(did);
      await follower.idle();
    },
  };
}

function put(store: Store, uri: string, body: Record<string, unknown> = {}): void {
  const [repo, collection, rkey] = uri.slice("at://".length).split("/") as [string, string, string];
  store.upsert({ uri, cid: `cid-${rkey}`, collection, repo, rkey, body });
}

function setAsideCount(store: Store, repo: string): number {
  const row = store.db
    .prepare(`SELECT COUNT(*) AS n FROM records_set_aside WHERE repo = ?`)
    .get(repo) as { n: number };
  return row.n;
}

describe("a write route's proof that is in flight while the account's standing changes", () => {
  it("does not bring a row back after a deleted account's rows were removed", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const h = setup(repo);
    put(h.store, SELF_URI, { displayName: "before" });
    put(h.store, `at://${BOB}/${PROFILE}/self`);
    // Deleted at its PDS, and the grace period has run.
    await h.pdsSays(ALICE, repoNotFound);
    expect(setAsideCount(h.store, ALICE)).toBe(1);
    h.advance(7 * DAY);

    // A write route asks ALICE's repo for a proof. It is answered, and the
    // answer has not arrived yet.
    const confirmed = h.confirmer.written(SELF, cid);
    await vi.waitFor(() => expect(h.proofs.inFlight()).toBe(1));
    // Meanwhile the follower looks again and removes the account's rows.
    await h.pdsSays(ALICE, repoNotFound);
    expect(h.store.tracksRepo(ALICE)).toBe(false);

    h.proofs.release();
    expect(await confirmed).toBe("unchanged");

    expect(h.store.get(SELF_URI)).toBeNull();
    expect(h.store.getEvenIfSetAside(SELF_URI)).toBeNull();
    expect(h.store.tracksRepo(ALICE)).toBe(false);
    expect(h.store.get(`at://${BOB}/${PROFILE}/self`)).not.toBeNull();
  });

  it("lands with the account's other rows when they were set aside meanwhile, and comes back with them", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const h = setup(repo);
    put(h.store, SELF_URI, { displayName: "before" });
    put(h.store, `at://${ALICE}/${JOB}/j1`);

    const confirmed = h.confirmer.written(SELF, cid);
    await vi.waitFor(() => expect(h.proofs.inFlight()).toBe(1));
    await h.pdsSays(ALICE, says(ALICE, "deactivated"));
    expect(setAsideCount(h.store, ALICE)).toBe(2);

    h.proofs.release();
    await confirmed;

    // Proven by the repo, so the index has it. Not served: the account is
    // inactive, and nothing of it is.
    expect(h.store.get(SELF_URI)).toBeNull();
    expect(h.store.getEvenIfSetAside(SELF_URI)).toMatchObject({
      cid,
      body: { displayName: "Alice" },
    });
    expect(setAsideCount(h.store, ALICE)).toBe(2);

    await h.pdsSays(ALICE, says(ALICE));
    expect(h.store.get(SELF_URI)).toMatchObject({ cid, body: { displayName: "Alice" } });
    expect(setAsideCount(h.store, ALICE)).toBe(0);
  });

  it("is served when the account's rows were brought back meanwhile", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const h = setup(repo);
    put(h.store, SELF_URI, { displayName: "before" });
    await h.pdsSays(ALICE, says(ALICE, "deactivated"));

    const confirmed = h.confirmer.written(SELF, cid);
    await vi.waitFor(() => expect(h.proofs.inFlight()).toBe(1));
    await h.pdsSays(ALICE, says(ALICE));

    h.proofs.release();
    expect(await confirmed).toBe("indexed");

    expect(h.store.get(SELF_URI)).toMatchObject({ cid, body: { displayName: "Alice" } });
    expect(setAsideCount(h.store, ALICE)).toBe(0);
  });

  it("removes a set-aside row when the repo proves the record gone, and keeps a job for the exchange", async () => {
    const repo = await makeRepo();
    await repo.put(JOB, "j1", { $type: JOB, model: "m" });
    await repo.remove(JOB, "j1");
    const h = setup(repo);
    const jobUri = `at://${ALICE}/${JOB}/j1`;
    put(h.store, jobUri, { model: "m" });
    put(h.store, SELF_URI);

    const confirmed = h.confirmer.deleted({ did: ALICE, collection: JOB, rkey: "j1" });
    await vi.waitFor(() => expect(h.proofs.inFlight()).toBe(1));
    await h.pdsSays(ALICE, says(ALICE, "deactivated"));
    expect(setAsideCount(h.store, ALICE)).toBe(2);

    h.proofs.release();
    expect(await confirmed).toBe("removed");

    // Gone from the set-aside rows, so it cannot come back with the account.
    expect(h.store.getEvenIfSetAside(jobUri)).toBeNull();
    expect(setAsideCount(h.store, ALICE)).toBe(1);
    expect(h.store.getHeldForSettlement(jobUri)).toMatchObject({ uri: jobUri });
    await h.pdsSays(ALICE, says(ALICE));
    expect(h.store.get(jobUri)).toBeNull();
    expect(h.store.get(SELF_URI)).not.toBeNull();
  });
});
