// A record deleted just before its account goes inactive.
//
// On the Jetstream intake a delete event is a hint: the row is removed only
// when the author's PDS serves a signed proof that the path is empty. A PDS
// serves no record proof for an account that is deactivated, suspended,
// taken down or deleted. So a delete whose proof is asked for after the
// account went inactive cannot be proven, and the row stays. The account
// follower then sets that row aside with the rest, and brings it back with
// the rest when the account is active again.
//
// What has to hold: the deleted record does not come back with the account,
// and nothing is removed without the proof. These tests run the real
// JetstreamIntake, WriteConfirmer, AccountFollower, Indexer and Store over a
// REAL signed repo, so "proven" means what it means in production.

import { Secp256k1Keypair } from "@atproto/crypto";
import {
  MemoryBlockstore,
  Repo,
  WriteOpAction,
  getRecords,
  type RecordCreateOp,
} from "@atproto/repo";
import { Firehose } from "@cocore/sdk";
import { describe, expect, it, vi } from "vitest";

import { Store } from "../store.ts";
import {
  AccountFollower,
  type AccountStatusDeps,
  type RepoStatusAnswer,
} from "./account-status.ts";
import { Indexer } from "./index.ts";
import {
  JetstreamIntake,
  type IntakeDeps,
  type RecordPath,
  type SocketFactory,
  type SocketHandlers,
} from "./jetstream-intake.ts";
import { WriteConfirmer } from "./write-confirm.ts";

const ALICE = "did:plc:alice000000000000000000";
const BOB = "did:plc:bob00000000000000000000";
const FRIEND = "dev.cocore.account.friend";
const JOB = "dev.cocore.compute.job";
const PDS = "https://pds.example.com";
const T0 = 1_800_000_000_000_000;
const DAY = 24 * 60 * 60 * 1000;

/** A collection's name, as the repo library types one. */
type Nsid = `${string}.${string}.${string}`;

const uriOf = (rkey: string, collection: string = FRIEND) => `at://${ALICE}/${collection}/${rkey}`;

async function collect(chunks: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for await (const chunk of chunks) parts.push(chunk);
  return Buffer.concat(parts);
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
    cidAt,
    /** Create or replace a record; answers its CID. */
    async put(collection: Nsid, rkey: string, record: RecordCreateOp["record"]): Promise<string> {
      const action = (await cidAt(collection, rkey)) ? WriteOpAction.Update : WriteOpAction.Create;
      repo = await repo.applyWrites({ action, collection, rkey, record }, keypair);
      return (await cidAt(collection, rkey))!;
    },
    async remove(collection: Nsid, ...rkeys: string[]): Promise<void> {
      repo = await repo.applyWrites(
        rkeys.map((rkey) => ({ action: WriteOpAction.Delete as const, collection, rkey })),
        keypair,
      );
    },
    /** What `com.atproto.sync.getRecord` serves for the path right now. */
    proof: (path: RecordPath) =>
      collect(getRecords(storage, repo.cid, [{ collection: path.collection, rkey: path.rkey }])),
  };
}

type SignedRepo = Awaited<ReturnType<typeof makeRepo>>;

const friend = (n: number) => ({
  $type: FRIEND,
  subject: BOB,
  note: `friend ${n}`,
  createdAt: "2026-12-01T00:00:00Z",
});

const job = () => ({
  $type: JOB,
  model: "m",
  inputCommitment: "a".repeat(64),
  maxTokensOut: 16,
  priceCeiling: { amount: 50, currency: "USD" },
  acceptedTrustLevel: "best-effort",
  paymentAuthorization: { uri: uriOf("a1", "dev.cocore.compute.paymentAuthorization"), cid: "c" },
  nonce: "n1",
  expiresAt: "2026-12-01T01:00:00Z",
  createdAt: "2026-12-01T00:00:00Z",
});

const says = (did: string, status?: string): RepoStatusAnswer => ({
  httpStatus: 200,
  body: { did, active: status === undefined, ...(status ? { status } : {}) },
});
const repoNotFound: RepoStatusAnswer = {
  httpStatus: 400,
  body: { error: "RepoNotFound", message: "RepoNotFound: test" },
};

/** A promise and the function that resolves it. */
function gate(): { opened: Promise<void>; open: () => void } {
  let open = () => {};
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { opened, open };
}

/** ALICE's PDS, the intake, the write routes' confirmer, the follower and
 *  the index, wired as the services process wires them in `jetstream` mode. */
interface HarnessOpts {
  retryDelaysMs?: number[];
  /** The service's own accounts. */
  exempt?: string[];
}

async function harness(repo: SignedRepo, opts: HarnessOpts = {}) {
  const store = new Store(":memory:");
  const indexer = new Indexer(store);
  const firehose = new Firehose();
  indexer.subscribe(firehose);

  // The PDS as the test sets it.
  const pds = {
    /** The account's standing: undefined is active, "gone" is no such repo. */
    status: undefined as string | undefined,
    /** What becomes of a request for a record proof while the account is
     *  active. An inactive account's is always refused. "refused if absent"
     *  is a PDS that answers a missing record with an error where the
     *  reference PDS serves a proof of absence. */
    proofs: "served" as "served" | "refused" | "refused if absent" | "unreachable",
    /** Record keys whose proof cannot be asked for, whatever `proofs` is. */
    unreachableFor: new Set<string>(),
    /** Record keys whose proof is not served, whatever `proofs` is. */
    refusedFor: new Set<string>(),
    /** The key its DID document names. */
    signingKey: repo.signingKey,
    /** Holds back the proofs the follower asks for, once set. */
    followerGate: undefined as Promise<void> | undefined,
    /** The same for the proofs the write routes ask for. */
    confirmerGate: undefined as Promise<void> | undefined,
  };
  const asked = { intake: 0, follower: 0, confirmer: 0 };
  const proofDeps = (who: "intake" | "follower" | "confirmer"): IntakeDeps => ({
    resolveIdentity: async () => ({ pds: PDS, signingKey: pds.signingKey }),
    fetchRecordProof: async (_pds, path) => {
      asked[who] += 1;
      if (pds.proofs === "unreachable" || pds.unreachableFor.has(path.rkey)) {
        throw new Error("getRecord 503 from pds.example.com");
      }
      if (pds.status !== undefined || pds.proofs === "refused") return null;
      if (pds.refusedFor.has(path.rkey)) return null;
      if (pds.proofs === "refused if absent" && !(await repo.cidAt(path.collection, path.rkey))) {
        return null;
      }
      // The PDS answers now. The answer may take its time to arrive.
      const car = await repo.proof(path);
      if (who === "follower") await pds.followerGate;
      if (who === "confirmer") await pds.confirmerGate;
      return car;
    },
  });
  const statusDeps: AccountStatusDeps = {
    resolvePds: async () => PDS,
    fetchRepoStatus: async (_pds, did) => {
      if (did !== ALICE) return says(did);
      return pds.status === "gone" ? repoNotFound : says(did, pds.status);
    },
  };

  let now = Date.UTC(2026, 11, 1);
  const lines: string[] = [];
  const follower = new AccountFollower({
    store,
    deps: statusDeps,
    proofDeps: proofDeps("follower"),
    retryDelaysMs: opts.retryDelaysMs ?? [],
    exempt: opts.exempt ?? [],
    recheckMs: 0,
    sweepGapMs: 0,
    now: () => now,
    log: (line) => lines.push(line),
  });
  follower.subscribe(firehose);

  const conns: SocketHandlers[] = [];
  const connect: SocketFactory = (_url, handlers) => {
    conns.push(handlers);
    return { close: () => {} };
  };
  const intake = new JetstreamIntake({
    services: ["wss://jetstream.test/subscribe"],
    connect,
    deps: proofDeps("intake"),
    retryDelaysMs: [],
    initialCursor: T0,
    out: firehose,
    onAccount: (did: string) => follower.hint(did),
    onUnprovenDelete: (del) => indexer.noteUnprovenDelete(del),
  });
  intake.start();
  await vi.waitFor(() => expect(conns).toHaveLength(1));

  const confirmer = new WriteConfirmer(indexer, store, proofDeps("confirmer"), {
    retryDelaysMs: [],
  });

  let timeUs = T0;
  const send = (event: Record<string, unknown>) => {
    timeUs += 1;
    conns[0]?.onMessage(JSON.stringify({ did: ALICE, time_us: timeUs, ...event }));
  };

  return {
    store,
    intake,
    follower,
    confirmer,
    pds,
    lines,
    asked,
    /** Deletes remembered for ALICE right now. */
    remembered: () => store.unprovenDeletes(ALICE).map((d) => d.uri),
    advance(ms: number) {
      now += ms;
    },
    /** The intake hears that a record was written, and has acted on it. */
    async written(rkey: string, collection = FRIEND) {
      const cid = await repo.cidAt(collection, rkey);
      send({ kind: "commit", commit: { rev: "3k", operation: "create", collection, rkey, cid } });
      await intake.idle();
    },
    /** The intake hears that a record was deleted, and has acted on it. */
    async deleted(rkey: string, collection = FRIEND) {
      send({ kind: "commit", commit: { rev: "3k", operation: "delete", collection, rkey } });
      await intake.idle();
    },
    /** The intake hears an account event. What the event says is the PDS's
     *  standing at this moment; the follower asks the PDS all the same, and
     *  has acted on the answer when this returns. */
    async accountEvent() {
      const active = pds.status === undefined;
      send({
        kind: "account",
        account: { active, did: ALICE, ...(active ? {} : { status: pds.status }) },
      });
      await follower.idle();
    },
    async close() {
      await intake.stop();
      await follower.stop();
      store.db.close();
    },
  };
}

/** ALICE with friend records f1..fN in her repo and in the index. */
async function withFriends(n: number, opts: HarnessOpts = {}) {
  const repo = await makeRepo();
  for (let i = 1; i <= n; i++) await repo.put(FRIEND, `f${i}`, friend(i));
  const h = await harness(repo, opts);
  for (let i = 1; i <= n; i++) await h.written(`f${i}`);
  return { repo, h };
}

// The intake and the indexer say what they leave alone on stderr. That is
// expected in every test here.
vi.spyOn(console, "error").mockImplementation(() => {});

describe("a record deleted just before its account goes inactive", () => {
  it("does not come back with the account, and the records that were not deleted do", async () => {
    const { repo, h } = await withFriends(2);
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();

    // ALICE deletes f1 and deactivates her account before the intake has
    // asked for the proof. Her PDS serves no proof now, so nothing says the
    // record is gone and the row stays.
    await repo.remove(FRIEND, "f1");
    h.pds.status = "deactivated";
    await h.deleted("f1");
    expect(h.intake.getStats()).toMatchObject({ unproven: 1, deleted: 0 });
    expect(h.store.get(uriOf("f1"))).not.toBeNull();

    // The follower hears of the deactivation: nothing of hers is served.
    await h.accountEvent();
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.store.getEvenIfSetAside(uriOf("f2"))).not.toBeNull();

    // She comes back. What she still holds is served again. What she
    // deleted is not: her PDS serves the proof now, and it shows nothing at
    // that path.
    h.pds.status = undefined;
    await h.accountEvent();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.getEvenIfSetAside(uriOf("f1"))).toBeNull();
    expect(h.store.listByCollection(FRIEND).map((r) => r.uri)).toEqual([uriOf("f2")]);
    // One proof was asked for, for the one path that was in question.
    expect(h.asked.follower).toBe(1);
    expect(h.follower.getStats()).toMatchObject({
      restored: 1,
      deletesProven: 1,
      unprovenDeletes: 0,
    });
    expect(h.lines.join("\n")).toContain(`${uriOf("f1")} was reported deleted`);
    await h.close();
  });

  it("does not come back when the account's rows were set aside before the intake asked", async () => {
    const { repo, h } = await withFriends(2);

    await repo.remove(FRIEND, "f1");
    h.pds.status = "suspended";
    // The account event is acted on first: the row is set aside already
    // when the delete is heard of.
    await h.accountEvent();
    expect(h.store.getEvenIfSetAside(uriOf("f1"))).not.toBeNull();
    await h.deleted("f1");
    expect(h.store.getEvenIfSetAside(uriOf("f1"))).not.toBeNull();
    expect(h.remembered()).toEqual([uriOf("f1")]);

    h.pds.status = undefined;
    await h.accountEvent();

    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.remembered()).toEqual([]);
    await h.close();
  });

  it("is never served between the account's return and the proof: the proof is asked for first", async () => {
    const { repo, h } = await withFriends(2);
    await repo.remove(FRIEND, "f1");
    h.pds.status = "deactivated";
    await h.deleted("f1");
    await h.accountEvent();

    // She is back, and the proof is on its way.
    const proof = gate();
    h.pds.followerGate = proof.opened;
    h.pds.status = undefined;
    const back = h.accountEvent();
    await vi.waitFor(() => expect(h.asked.follower).toBe(1));
    await new Promise((resolve) => setImmediate(resolve));

    // Nothing of hers is served yet: not the deleted record, and not the
    // rest either.
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.store.inactiveStatus(ALICE)).toBe("deactivated");

    proof.open();
    await back;
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    await h.close();
  });

  it("waits with the account's rows when its PDS cannot be asked for the proof, and asks again", async () => {
    const { repo, h } = await withFriends(2, { retryDelaysMs: [5, 5] });
    await repo.remove(FRIEND, "f1");
    h.pds.status = "deactivated";
    await h.deleted("f1");
    await h.accountEvent();

    // She is back, and her PDS answers for the account but not for the
    // record: nothing is restored on half an answer.
    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.store.getEvenIfSetAside(uriOf("f1"))).not.toBeNull();
    expect(h.follower.getStats()).toMatchObject({ restored: 0, retried: 1, pending: 1 });

    // The retry finds the PDS answering.
    h.pds.proofs = "served";
    await vi.waitFor(() => expect(h.store.get(uriOf("f2"))).not.toBeNull());
    await h.follower.idle();
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.getEvenIfSetAside(uriOf("f1"))).toBeNull();
    expect(h.follower.getStats()).toMatchObject({ restored: 1, deletesProven: 1, pending: 0 });
    await h.close();
  });

  it("a job deleted that way is kept for the exchange, like any deleted job", async () => {
    const repo = await makeRepo();
    await repo.put(JOB, "j1", job());
    await repo.put(FRIEND, "f1", friend(1));
    const h = await harness(repo);
    await h.written("j1", JOB);
    await h.written("f1");

    await repo.remove(JOB, "j1");
    h.pds.status = "deactivated";
    await h.deleted("j1", JOB);
    await h.accountEvent();
    h.pds.status = undefined;
    await h.accountEvent();

    expect(h.store.get(uriOf("j1", JOB))).toBeNull();
    expect(h.store.getEvenIfSetAside(uriOf("j1", JOB))).toBeNull();
    expect(h.store.getHeldForSettlement(uriOf("j1", JOB), Date.UTC(2026, 11, 1))).toMatchObject({
      uri: uriOf("j1", JOB),
    });
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    await h.close();
  });

  it("works through many of them, and removes only the ones the repo proves gone", async () => {
    // More than one page of remembered deletes. The rows are put in the
    // index directly: the intake has tests of its own.
    const keypair = await Secp256k1Keypair.create();
    const storage = new MemoryBlockstore();
    const rkeys = Array.from({ length: 230 }, (_, i) => `f${String(i).padStart(3, "0")}`);
    let signed = await Repo.create(
      storage,
      ALICE,
      keypair,
      rkeys.map((rkey, i) => ({
        action: WriteOpAction.Create as const,
        collection: FRIEND,
        rkey,
        record: friend(i),
      })),
    );
    const repo: SignedRepo = {
      signingKey: keypair.did(),
      cidAt: async (collection, rkey) =>
        (await signed.data.get(`${collection}/${rkey}`))?.toString() ?? null,
      put: async () => {
        throw new Error("not used");
      },
      remove: async () => {},
      proof: (path) =>
        collect(
          getRecords(storage, signed.cid, [{ collection: path.collection, rkey: path.rkey }]),
        ),
    };
    const h = await harness(repo);
    for (const rkey of rkeys) {
      h.store.upsert({
        uri: uriOf(rkey),
        cid: (await repo.cidAt(FRIEND, rkey))!,
        collection: FRIEND,
        repo: ALICE,
        rkey,
        body: {},
      });
    }
    // Every third one is still in the repo: a delete that never happened.
    const kept = rkeys.filter((_, i) => i % 3 === 0);
    const gone = rkeys.filter((_, i) => i % 3 !== 0);
    signed = await signed.applyWrites(
      gone.map((rkey) => ({ action: WriteOpAction.Delete as const, collection: FRIEND, rkey })),
      keypair,
    );
    h.pds.status = "deactivated";
    await h.accountEvent();
    for (const rkey of rkeys) {
      h.store.noteUnprovenDelete({ did: ALICE, collection: FRIEND, rkey });
    }
    expect(h.store.unprovenDeleteCount()).toBe(rkeys.length);

    h.pds.status = undefined;
    await h.accountEvent();

    expect(h.asked.follower).toBe(rkeys.length);
    expect(
      h.store
        .listByCollection(FRIEND, 1_000)
        .map((r) => r.rkey)
        .sort(),
    ).toEqual(kept);
    expect(h.store.unprovenDeleteCount()).toBe(0);
    expect(h.follower.getStats()).toMatchObject({ deletesProven: gone.length });
    await h.close();
  });
});

// One remembered delete whose proof cannot be asked for. The others are not
// kept waiting behind it: a record whose proof keeps failing would otherwise
// keep every later delete of that account from ever being proven, and those
// rows would come back with the account.
describe("a delete whose proof cannot be asked for, among others that can", () => {
  it("does not bring the other deleted records back when the account's rows return without it", async () => {
    const { repo, h } = await withFriends(4);
    for (const rkey of ["f1", "f2", "f3"]) await repo.remove(FRIEND, rkey);
    h.pds.status = "deactivated";
    for (const rkey of ["f1", "f2", "f3"]) await h.deleted(rkey);
    await h.accountEvent();
    expect(h.remembered()).toHaveLength(3);

    // She is back. Her PDS proves f2 and f3 gone and cannot be asked about
    // f1, the first one in line. This look has no retries, so her rows are
    // served again without that answer.
    h.pds.status = undefined;
    h.pds.unreachableFor.add("f1");
    await h.accountEvent();

    expect(h.asked.follower).toBe(3);
    expect(h.store.inactiveStatus(ALICE)).toBeNull();
    expect(h.store.get(uriOf("f4"))).not.toBeNull();
    // The two that were proven gone stay gone.
    expect(h.store.getEvenIfSetAside(uriOf("f2"))).toBeNull();
    expect(h.store.getEvenIfSetAside(uriOf("f3"))).toBeNull();
    // The one with no answer is served, as nothing proves it gone, and is
    // still asked about.
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.remembered()).toEqual([uriOf("f1")]);
    expect(h.follower.getStats()).toMatchObject({ deletesProven: 2, restored: 1 });

    h.pds.unreachableFor.clear();
    await h.follower.sweep();
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.remembered()).toEqual([]);
    await h.close();
  });

  it("removes the others while the account's rows still wait for the one", async () => {
    const { repo, h } = await withFriends(3, { retryDelaysMs: [60_000] });
    for (const rkey of ["f1", "f2"]) await repo.remove(FRIEND, rkey);
    h.pds.status = "deactivated";
    for (const rkey of ["f1", "f2"]) await h.deleted(rkey);
    await h.accountEvent();

    h.pds.status = undefined;
    h.pds.unreachableFor.add("f1");
    await h.accountEvent();

    // Held back for f1, with a retry to come.
    expect(h.store.inactiveStatus(ALICE)).toBe("returning");
    expect(h.store.get(uriOf("f3"))).toBeNull();
    expect(h.follower.getStats()).toMatchObject({ retried: 1, deletesProven: 1 });
    expect(h.store.getEvenIfSetAside(uriOf("f2"))).toBeNull();
    expect(h.remembered()).toEqual([uriOf("f1")]);
    await h.close();
  });

  it("counts a delete its PDS would not prove once, however often the look is retried", async () => {
    const { repo, h } = await withFriends(3, { retryDelaysMs: [5, 5, 5] });
    for (const rkey of ["f1", "f2"]) await repo.remove(FRIEND, rkey);
    h.pds.status = "deactivated";
    for (const rkey of ["f1", "f2"]) await h.deleted(rkey);
    await h.accountEvent();

    // She is back. Her PDS cannot be asked about f1 and serves no proof of
    // f2. The look is retried three times for f1.
    h.pds.status = undefined;
    h.pds.unreachableFor.add("f1");
    h.pds.refusedFor.add("f2");
    await h.accountEvent();
    await vi.waitFor(() => expect(h.store.inactiveStatus(ALICE)).toBeNull());
    await h.follower.idle();

    // Four passes, and both were asked for in each: a row that is not
    // proven gone comes back with the account. f2 was counted once.
    expect(h.asked.follower).toBe(8);
    const f2 = h.store.unprovenDeletes(ALICE).find((d) => d.rkey === "f2");
    expect(f2?.asked).toBe(1);
    expect(h.follower.getStats()).toMatchObject({ retried: 3, deletesGivenUp: 0 });

    // The next look is another one, and counts again.
    await h.accountEvent();
    expect(h.store.unprovenDeletes(ALICE).find((d) => d.rkey === "f2")?.asked).toBe(2);
    await h.close();
  });

  it("counts again when news about the account starts a new look during the wait", async () => {
    const { repo, h } = await withFriends(3, { retryDelaysMs: [60_000] });
    for (const rkey of ["f1", "f2"]) await repo.remove(FRIEND, rkey);
    h.pds.status = "deactivated";
    for (const rkey of ["f1", "f2"]) await h.deleted(rkey);
    await h.accountEvent();
    const counted = () => h.store.unprovenDeletes(ALICE).find((d) => d.rkey === "f2")?.asked;

    h.pds.status = undefined;
    h.pds.unreachableFor.add("f1");
    h.pds.refusedFor.add("f2");
    await h.accountEvent();
    expect(counted()).toBe(1);
    expect(h.follower.getStats()).toMatchObject({ retried: 1, pending: 1 });

    await h.accountEvent();
    expect(counted()).toBe(2);
    await h.close();
  });

  it("removes on a retry a row its PDS would not prove gone on the pass before", async () => {
    const { repo, h } = await withFriends(3, { retryDelaysMs: [60] });
    for (const rkey of ["f1", "f2"]) await repo.remove(FRIEND, rkey);
    h.pds.status = "deactivated";
    for (const rkey of ["f1", "f2"]) await h.deleted(rkey);
    await h.accountEvent();

    h.pds.status = undefined;
    h.pds.unreachableFor.add("f1");
    h.pds.refusedFor.add("f2");
    await h.accountEvent();
    expect(h.store.inactiveStatus(ALICE)).toBe("returning");

    // By the retry her PDS answers for both.
    h.pds.unreachableFor.clear();
    h.pds.refusedFor.clear();
    await vi.waitFor(() => expect(h.store.inactiveStatus(ALICE)).toBeNull());
    await h.follower.idle();

    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.store.get(uriOf("f3"))).not.toBeNull();
    expect(h.remembered()).toEqual([]);
    expect(h.follower.getStats()).toMatchObject({ deletesProven: 2, restored: 1 });
    await h.close();
  });

  it("stops asking once three requests in one pass have failed: the PDS is unwell", async () => {
    const { repo, h } = await withFriends(6);
    for (const rkey of ["f1", "f2", "f3", "f4", "f5"]) await repo.remove(FRIEND, rkey);
    h.pds.status = "deactivated";
    for (const rkey of ["f1", "f2", "f3", "f4", "f5"]) await h.deleted(rkey);
    await h.accountEvent();

    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();

    expect(h.asked.follower).toBe(3);
    expect(h.remembered()).toHaveLength(5);
    expect(h.lines.join("\n")).toContain(
      "3 proof requests failed, the first with: getRecord 503 from pds.example.com",
    );
    await h.close();
  });
});

// The account's PDS says it is active, and the proof for a delete remembered
// for it cannot be asked for (the PDS answers 5xx or 429 for the record, or
// times out). The answer about the account stands all the same: it ends a
// deleted account's count towards removal, and the account's rows wait for
// the proof for a bounded time only.
describe("an account that is active again while a delete's proof cannot be asked for", () => {
  const MINUTE = 60 * 1000;

  /** ALICE deleted f1 and her account then went away as `status`. The index
   *  has set her rows aside and remembers the delete. */
  async function setAsideWithDelete(status: string, opts: HarnessOpts = {}) {
    const { repo, h } = await withFriends(2, opts);
    await repo.remove(FRIEND, "f1");
    h.pds.status = status;
    await h.deleted("f1");
    await h.accountEvent();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.remembered()).toEqual([uriOf("f1")]);
    return h;
  }

  it("is not removed when its PDS says deleted again: the active answer started the count again", async () => {
    const h = await setAsideWithDelete("gone");
    expect(h.store.inactiveStatus(ALICE)).toBe("deleted");

    // Day 3: her PDS says she is active, and cannot be asked for the proof.
    h.advance(3 * DAY);
    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();
    expect(h.store.inactiveStatus(ALICE)).not.toBe("deleted");
    expect(h.follower.getStats().deletedAccounts).toBe(0);

    // Day 7: no such repo again. Seven days after the first such answer,
    // and four after her PDS said otherwise.
    h.advance(4 * DAY);
    h.pds.status = "gone";
    await h.accountEvent();
    expect(h.follower.getStats().purged).toBe(0);
    expect(h.store.inactiveStatus(ALICE)).toBe("deleted");
    expect(h.store.getEvenIfSetAside(uriOf("f2"))).not.toBeNull();

    // The count runs from day 7.
    h.advance(7 * DAY - 1);
    h.follower.recheckInactive();
    await h.follower.idle();
    expect(h.follower.getStats().purged).toBe(0);
    expect(h.store.getEvenIfSetAside(uriOf("f2"))).not.toBeNull();

    h.advance(1);
    h.follower.recheckInactive();
    await h.follower.idle();
    expect(h.follower.getStats().purged).toBe(1);
    expect(h.store.tracksRepo(ALICE)).toBe(false);
    await h.close();
  });

  it("is not removed either when deleted is the next answer while its rows still wait for the proof", async () => {
    const h = await setAsideWithDelete("gone", { retryDelaysMs: [MINUTE] });

    h.advance(3 * DAY);
    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();
    // The look is waiting to be tried again. Nothing of hers is served yet,
    // and she is no longer held as deleted.
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.store.inactiveStatus(ALICE)).toBe("returning");
    expect(h.follower.getStats()).toMatchObject({
      restored: 0,
      retried: 1,
      pending: 1,
      inactiveAccounts: 1,
      deletedAccounts: 0,
    });

    h.advance(4 * DAY);
    h.pds.status = "gone";
    await h.accountEvent();
    expect(h.follower.getStats().purged).toBe(0);
    expect(h.store.inactiveStatus(ALICE)).toBe("deleted");
    expect(h.store.getEvenIfSetAside(uriOf("f2"))).not.toBeNull();

    h.advance(7 * DAY);
    h.follower.recheckInactive();
    await h.follower.idle();
    expect(h.follower.getStats().purged).toBe(1);
    await h.close();
  });

  it("has its rows back as soon as a look has no retries left, and the delete is still asked about", async () => {
    const h = await setAsideWithDelete("deactivated");

    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();

    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.store.inactiveStatus(ALICE)).toBeNull();
    expect(h.follower.getStats()).toMatchObject({
      restored: 1,
      dropped: 0,
      pending: 0,
      inactiveAccounts: 0,
    });
    // Nothing proved f1 gone, so it is served with the rest. It is still
    // remembered, and a look that cannot ask is not counted against it.
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    for (let look = 0; look < 3; look++) {
      h.advance(DAY);
      await h.follower.sweep();
    }
    expect(h.store.unprovenDeletes(ALICE)).toMatchObject([{ uri: uriOf("f1"), asked: 0 }]);
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();

    // The first look that can ask settles it.
    h.pds.proofs = "served";
    await h.follower.sweep();
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.follower.getStats()).toMatchObject({ deletesProven: 1, unprovenDeletes: 0 });
    await h.close();
  });

  it("waits for the proof while the look is retried, and no longer", async () => {
    const h = await setAsideWithDelete("deactivated", { retryDelaysMs: [5, 5] });

    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.store.inactiveStatus(ALICE)).toBe("returning");

    // Both retries fail the same way. Her rows come back all the same.
    await vi.waitFor(() => expect(h.store.get(uriOf("f2"))).not.toBeNull());
    await h.follower.idle();
    expect(h.asked.follower).toBe(3);
    expect(h.store.inactiveStatus(ALICE)).toBeNull();
    expect(h.follower.getStats()).toMatchObject({
      restored: 1,
      retried: 2,
      dropped: 0,
      pending: 0,
    });
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.remembered()).toEqual([uriOf("f1")]);
    expect(h.lines.join("\n")).toContain("its rows are served again without it");
    await h.close();
  });

  it("has its rows back half an hour after its PDS said active, however many retries are left", async () => {
    const h = await setAsideWithDelete("deactivated", {
      retryDelaysMs: [MINUTE, MINUTE, MINUTE],
    });
    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();
    expect(h.store.inactiveStatus(ALICE)).toBe("returning");

    // The process stops, and picks the look up again when it starts: a look
    // that starts over has all its retries again.
    await h.follower.stop();
    h.advance(29 * MINUTE);
    h.follower.start();
    await h.follower.idle();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.follower.getStats()).toMatchObject({ restored: 0, pending: 1 });

    await h.follower.stop();
    h.advance(MINUTE);
    h.follower.start();
    await h.follower.idle();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.store.inactiveStatus(ALICE)).toBeNull();
    expect(h.follower.getStats()).toMatchObject({ restored: 1, pending: 0 });
    expect(h.remembered()).toEqual([uriOf("f1")]);
    await h.close();
  });

  it("has its rows back when the wait ends on an answer that says nothing about the account", async () => {
    const h = await setAsideWithDelete("deactivated", { retryDelaysMs: [5] });
    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();
    expect(h.store.inactiveStatus(ALICE)).toBe("returning");

    // The retry gets an answer the index does not act on. The last answer it
    // could act on said active.
    h.pds.status = "throttled";
    await vi.waitFor(() => expect(h.store.get(uriOf("f2"))).not.toBeNull());
    await h.follower.idle();
    expect(h.store.inactiveStatus(ALICE)).toBeNull();
    expect(h.follower.getStats()).toMatchObject({ restored: 1, unclear: 0, pending: 0 });
    await h.close();
  });

  it("stays set aside when its PDS says it is inactive again before the proof could be asked for", async () => {
    const h = await setAsideWithDelete("deactivated", { retryDelaysMs: [5] });
    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();
    expect(h.store.inactiveStatus(ALICE)).toBe("returning");

    h.pds.status = "suspended";
    await vi.waitFor(() => expect(h.store.inactiveStatus(ALICE)).toBe("suspended"));
    await h.follower.idle();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.store.getEvenIfSetAside(uriOf("f1"))).not.toBeNull();
    expect(h.follower.getStats()).toMatchObject({ restored: 0, pending: 0 });
    expect(h.remembered()).toEqual([uriOf("f1")]);
    await h.close();
  });

  it("is served at once when it is one of the service's own accounts", async () => {
    // With a retry left, any other account's rows would wait for it.
    const { repo, h } = await withFriends(2, { exempt: [ALICE], retryDelaysMs: [MINUTE] });
    // Her rows were set aside before the account was one of the service's
    // own, with a delete remembered.
    await repo.remove(FRIEND, "f1");
    h.store.markRepoInactive(ALICE, "deactivated");
    h.store.setAsideRows(ALICE, 100);
    h.store.noteUnprovenDelete({ did: ALICE, collection: FRIEND, rkey: "f1" });
    expect(h.store.get(uriOf("f2"))).toBeNull();

    h.pds.proofs = "unreachable";
    await h.accountEvent();

    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.store.inactiveStatus(ALICE)).toBeNull();
    expect(h.follower.getStats()).toMatchObject({ retried: 0, pending: 0 });
    expect(h.remembered()).toEqual([uriOf("f1")]);
    await h.close();
  });
});

describe("a deleted account's remembered deletes", () => {
  it("go with its rows when those are removed after the grace period", async () => {
    const { repo, h } = await withFriends(2);
    await repo.remove(FRIEND, "f1");
    h.pds.status = "gone";
    await h.deleted("f1");
    await h.accountEvent();
    expect(h.store.inactiveStatus(ALICE)).toBe("deleted");
    expect(h.remembered()).toEqual([uriOf("f1")]);

    h.advance(7 * DAY);
    h.follower.recheckInactive();
    await h.follower.idle();

    expect(h.store.tracksRepo(ALICE)).toBe(false);
    expect(h.remembered()).toEqual([]);
    expect(h.follower.getStats()).toMatchObject({ purged: 1, unprovenDeletes: 0 });
    // Nothing was asked of a PDS that has no such repo.
    expect(h.asked.follower).toBe(0);
    await h.close();
  });

  it("go when the account's data is wiped", async () => {
    const { repo, h } = await withFriends(2);
    await repo.remove(FRIEND, "f1");
    h.pds.status = "deactivated";
    await h.deleted("f1");
    await h.accountEvent();
    expect(h.remembered()).toEqual([uriOf("f1")]);

    h.store.purgeForDid(ALICE);

    expect(h.remembered()).toEqual([]);
    expect(h.follower.getStats().unprovenDeletes).toBe(0);
    await h.close();
  });
});

describe("a forged delete event for a record its author still holds", () => {
  it("removes nothing while the account is active, and leaves nothing to ask about", async () => {
    const { h } = await withFriends(1);

    await h.deleted("f1");

    expect(h.intake.getStats()).toMatchObject({ superseded: 1, unproven: 0, deleted: 0 });
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.remembered()).toEqual([]);
    await h.close();
  });

  it("removes nothing while the account is inactive, when it returns, or afterwards", async () => {
    const { h } = await withFriends(2);
    h.pds.status = "takendown";
    await h.accountEvent();

    // Forged while her PDS serves no proof: it cannot be told from a real
    // delete yet, so it is remembered like one. Nothing is removed.
    await h.deleted("f1");
    expect(h.intake.getStats()).toMatchObject({ unproven: 1, deleted: 0 });
    expect(h.store.getEvenIfSetAside(uriOf("f1"))).not.toBeNull();
    expect(h.remembered()).toEqual([uriOf("f1")]);

    // She returns. The proof is asked for and shows the record in her repo.
    h.pds.status = undefined;
    await h.accountEvent();
    expect(h.asked.follower).toBe(1);
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.remembered()).toEqual([]);
    expect(h.follower.getStats()).toMatchObject({ restored: 1, deletesProven: 0 });

    // Forged again now that her PDS answers: contradicted at once.
    await h.deleted("f2");
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.remembered()).toEqual([]);
    // And no later look has anything to ask.
    await h.accountEvent();
    await h.follower.sweep();
    expect(h.asked.follower).toBe(1);
    expect(h.store.listByCollection(FRIEND)).toHaveLength(2);
    await h.close();
  });

  it("removes nothing on a proof of absence that is not signed by the author's key", async () => {
    const { repo, h } = await withFriends(1);
    await repo.remove(FRIEND, "f1");
    h.pds.status = "deactivated";
    await h.deleted("f1");
    await h.accountEvent();

    // The account is active again, at a PDS whose proofs do not verify
    // against the key in the account's DID document.
    h.pds.status = undefined;
    h.pds.signingKey = (await Secp256k1Keypair.create()).did();
    await h.accountEvent();

    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.store.unprovenDeletes(ALICE)).toMatchObject([{ uri: uriOf("f1"), asked: 1 }]);
    expect(h.follower.getStats()).toMatchObject({ restored: 1, deletesProven: 0 });
    await h.close();
  });
});

describe("a delete that could not be proven for an account that stayed active", () => {
  it("is asked about again by the next sweep, and removed on proof", async () => {
    const { repo, h } = await withFriends(2);

    // Her PDS refuses the proof for a while (an outage, a proxy in front of
    // it), and the account never goes inactive.
    await repo.remove(FRIEND, "f1");
    h.pds.proofs = "refused";
    await h.deleted("f1");
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.remembered()).toEqual([uriOf("f1")]);

    h.pds.proofs = "served";
    expect(await h.follower.sweep()).toBe(1);

    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.remembered()).toEqual([]);
    expect(h.follower.getStats()).toMatchObject({ active: 1, deletesProven: 1, restored: 0 });
    await h.close();
  });

  it("is asked about again on an account event too", async () => {
    // An account that went inactive and came back between two looks: the
    // follower only ever saw it active.
    const { repo, h } = await withFriends(2);
    await repo.remove(FRIEND, "f1");
    h.pds.status = "deactivated";
    await h.deleted("f1");
    h.pds.status = undefined;

    await h.accountEvent();

    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    expect(h.follower.getStats()).toMatchObject({ setAside: 0, restored: 0, deletesProven: 1 });
    await h.close();
  });

  it("is given up on after three more asks when the PDS never proves a record gone, and the row stays", async () => {
    const { repo, h } = await withFriends(2);
    await repo.remove(FRIEND, "f1");
    h.pds.proofs = "refused if absent";
    await h.deleted("f1");
    expect(h.remembered()).toEqual([uriOf("f1")]);

    await h.follower.sweep();
    await h.follower.sweep();
    expect(h.asked.follower).toBe(2);
    expect(h.store.unprovenDeletes(ALICE)).toMatchObject([{ uri: uriOf("f1"), asked: 2 }]);
    expect(h.follower.getStats()).toMatchObject({ deletesGivenUp: 0 });

    await h.follower.sweep();
    expect(h.asked.follower).toBe(3);
    expect(h.remembered()).toEqual([]);
    expect(h.follower.getStats()).toMatchObject({ deletesGivenUp: 1, deletesProven: 0 });
    expect(h.lines.join("\n")).toContain(`giving up on proving ${uriOf("f1")} deleted`);

    // From here on a look at the account costs no request for the record.
    await h.follower.sweep();
    await h.accountEvent();
    expect(h.asked.follower).toBe(3);
    // Nothing proved it gone, so it is still served.
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    await h.close();
  });

  it("is not counted as asked when the PDS could not be reached: the next look asks again", async () => {
    const { repo, h } = await withFriends(2);
    await repo.remove(FRIEND, "f1");
    h.pds.proofs = "refused";
    await h.deleted("f1");

    h.pds.proofs = "unreachable";
    await h.follower.sweep();
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.store.unprovenDeletes(ALICE)).toMatchObject([{ uri: uriOf("f1"), asked: 0 }]);
    expect(h.follower.getStats()).toMatchObject({ dropped: 1 });

    h.pds.proofs = "served";
    await h.follower.sweep();
    expect(h.store.get(uriOf("f1"))).toBeNull();
    await h.close();
  });
});

describe("a remembered delete and the index's other writers", () => {
  it("is forgotten when the record is written again: nothing is asked, and the record stays", async () => {
    const { repo, h } = await withFriends(1);
    await repo.remove(FRIEND, "f1");
    h.pds.proofs = "refused";
    await h.deleted("f1");
    expect(h.remembered()).toEqual([uriOf("f1")]);

    // She writes the record back, and the intake indexes it on proof.
    h.pds.proofs = "served";
    const cid = await repo.put(FRIEND, "f1", { ...friend(1), note: "back" });
    await h.written("f1");
    expect(h.store.get(uriOf("f1"))?.cid).toBe(cid);
    expect(h.remembered()).toEqual([]);

    // The account goes away and comes back: the record comes with it.
    h.pds.status = "deactivated";
    await h.accountEvent();
    h.pds.status = undefined;
    await h.accountEvent();
    expect(h.asked.follower).toBe(0);
    expect(h.store.get(uriOf("f1"))?.cid).toBe(cid);
    await h.close();
  });

  it("a proof of absence that is still on its way when the record is written back is not applied", async () => {
    const { repo, h } = await withFriends(1);
    await repo.remove(FRIEND, "f1");
    h.pds.proofs = "refused";
    await h.deleted("f1");
    h.pds.proofs = "served";

    // The follower asks. The PDS answers "nothing at that path", and the
    // answer has not arrived yet.
    const proof = gate();
    h.pds.followerGate = proof.opened;
    const swept = h.follower.sweep();
    await vi.waitFor(() => expect(h.asked.follower).toBe(1));
    await new Promise((resolve) => setImmediate(resolve));

    // Meanwhile she writes the record back and the intake indexes it.
    const cid = await repo.put(FRIEND, "f1", { ...friend(1), note: "back" });
    await h.written("f1");
    expect(h.store.get(uriOf("f1"))?.cid).toBe(cid);

    proof.open();
    await swept;

    // The old answer was dropped and a fresh one asked for, which shows
    // the record.
    expect(h.asked.follower).toBe(2);
    expect(h.store.get(uriOf("f1"))?.cid).toBe(cid);
    expect(h.follower.getStats()).toMatchObject({ deletesProven: 0 });
    expect(h.remembered()).toEqual([]);
    await h.close();
  });

  it("a write route's proof of the record, fetched before the delete, is not put on top of it", async () => {
    const { repo, h } = await withFriends(2);

    // ALICE edits f1 through the AppView. The route asks her repo for the
    // proof, the PDS answers with the new version, and the answer has not
    // arrived yet.
    const cid = await repo.put(FRIEND, "f1", { ...friend(1), note: "edited" });
    const proof = gate();
    h.pds.confirmerGate = proof.opened;
    const confirmed = h.confirmer.written({ did: ALICE, collection: FRIEND, rkey: "f1" }, cid);
    await vi.waitFor(() => expect(h.asked.confirmer).toBe(1));
    await new Promise((resolve) => setImmediate(resolve));

    // Then she deletes it and deactivates. The intake cannot prove the
    // delete, and remembers it.
    await repo.remove(FRIEND, "f1");
    h.pds.status = "deactivated";
    await h.deleted("f1");
    expect(h.remembered()).toEqual([uriOf("f1")]);

    // The route's proof lands now. It is older than the delete: applied, it
    // would count as the record being written again, and the delete would
    // be forgotten.
    proof.open();
    expect(await confirmed).toBe("unchanged");
    expect(h.remembered()).toEqual([uriOf("f1")]);

    await h.accountEvent();
    h.pds.status = undefined;
    await h.accountEvent();
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    await h.close();
  });

  it("a write route's delete that could not be proven is remembered the same way", async () => {
    const { repo, h } = await withFriends(2);

    // ALICE deletes f1 through the AppView. Her PDS takes the delete, and
    // her account is inactive by the time the route asks for the proof.
    await repo.remove(FRIEND, "f1");
    h.pds.status = "deactivated";
    expect(await h.confirmer.deleted({ did: ALICE, collection: FRIEND, rkey: "f1" })).toBe(
      "unchanged",
    );
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.remembered()).toEqual([uriOf("f1")]);

    await h.accountEvent();
    h.pds.status = undefined;
    await h.accountEvent();

    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(h.store.get(uriOf("f2"))).not.toBeNull();
    await h.close();
  });

  it("a write route remembers nothing for a delete the repo contradicts or proves", async () => {
    const { repo, h } = await withFriends(2);

    // Contradicted: the record is still in the repo.
    expect(await h.confirmer.deleted({ did: ALICE, collection: FRIEND, rkey: "f1" })).toBe(
      "unchanged",
    );
    // Proven.
    await repo.remove(FRIEND, "f2");
    expect(await h.confirmer.deleted({ did: ALICE, collection: FRIEND, rkey: "f2" })).toBe(
      "removed",
    );

    expect(h.remembered()).toEqual([]);
    expect(h.store.get(uriOf("f1"))).not.toBeNull();
    expect(h.store.get(uriOf("f2"))).toBeNull();
    await h.close();
  });

  it("a write route remembers a delete whose PDS it could not reach", async () => {
    const { repo, h } = await withFriends(1);
    await repo.remove(FRIEND, "f1");
    h.pds.proofs = "unreachable";

    expect(await h.confirmer.deleted({ did: ALICE, collection: FRIEND, rkey: "f1" })).toBe(
      "unchanged",
    );
    expect(h.remembered()).toEqual([uriOf("f1")]);

    h.pds.proofs = "served";
    await h.follower.sweep();
    expect(h.store.get(uriOf("f1"))).toBeNull();
    await h.close();
  });
});
