// A record written just before its account goes inactive.
//
// On the Jetstream intake a create or update event is a hint: the record is
// indexed only when the author's PDS serves a signed proof that the repo
// holds that CID at that path. A PDS serves no record proof for an account
// that is deactivated, suspended, taken down or deleted. So a write whose
// proof is asked for after the account went inactive cannot be proven, and
// nothing is indexed. Nothing announces the record a second time when the
// account is active again.
//
// What has to hold: the record is indexed once the account is back, nothing
// is indexed without the proof, and the account's other rows never wait for
// it. These tests run the real JetstreamIntake, WriteConfirmer,
// AccountFollower, Indexer and Store over a REAL signed repo, so "proven"
// means what it means in production. The other half, a record deleted just
// before its account goes inactive, is account-status.deletes.test.ts.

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

import { Store, UNPROVEN_WRITES_PER_REPO } from "../store.ts";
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
const PDS = "https://pds.example.com";
const T0 = 1_800_000_000_000_000;

/** A collection's name, as the repo library types one. */
type Nsid = `${string}.${string}.${string}`;

const uriOf = (rkey: string) => `at://${ALICE}/${FRIEND}/${rkey}`;
const pathOf = (rkey: string): RecordPath => ({ did: ALICE, collection: FRIEND, rkey });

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
    async remove(collection: Nsid, rkey: string): Promise<void> {
      repo = await repo.applyWrites({ action: WriteOpAction.Delete, collection, rkey }, keypair);
    },
    /** What `com.atproto.sync.getRecord` serves for the path right now. */
    proof: (path: RecordPath) =>
      collect(getRecords(storage, repo.cid, [{ collection: path.collection, rkey: path.rkey }])),
  };
}

type SignedRepo = Awaited<ReturnType<typeof makeRepo>>;

const friend = (note: string, createdAt = "2026-12-01T00:00:00Z") => ({
  $type: FRIEND,
  subject: BOB,
  note,
  createdAt,
});

const says = (did: string, status?: string): RepoStatusAnswer => ({
  httpStatus: 200,
  body: { did, active: status === undefined, ...(status ? { status } : {}) },
});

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
async function harness(repo: SignedRepo, opts: { retryDelaysMs?: number[] } = {}) {
  const store = new Store(":memory:");
  const indexer = new Indexer(store);
  const firehose = new Firehose();
  indexer.subscribe(firehose);
  // Something else that acts on a newly proven record, as the exchange does.
  const heard: string[] = [];
  firehose.on(null, async (rec) => {
    heard.push(rec.uri);
  });

  // The PDS as the test sets it.
  const pds = {
    /** The account's standing: undefined is active. */
    status: undefined as string | undefined,
    /** What becomes of a request for a record proof while the account is
     *  active. An inactive account's is always refused. */
    proofs: "served" as "served" | "refused" | "unreachable",
    /** Record keys whose proof cannot be asked for, whatever `proofs` is. */
    unreachableFor: new Set<string>(),
    /** Holds back the proofs the follower asks for, once set. */
    followerGate: undefined as Promise<void> | undefined,
  };
  const asked = { intake: 0, follower: 0, confirmer: 0 };
  const proofDeps = (who: "intake" | "follower" | "confirmer"): IntakeDeps => ({
    resolveIdentity: async () => ({ pds: PDS, signingKey: repo.signingKey }),
    fetchRecordProof: async (_pds, path) => {
      asked[who] += 1;
      if (pds.proofs === "unreachable" || pds.unreachableFor.has(path.rkey)) {
        throw new Error("getRecord 503 from pds.example.com");
      }
      if (pds.status !== undefined || pds.proofs === "refused") return null;
      // The PDS answers now. The answer may take its time to arrive.
      const car = await repo.proof(path);
      if (who === "follower") await pds.followerGate;
      return car;
    },
  });
  const statusDeps: AccountStatusDeps = {
    resolvePds: async () => PDS,
    fetchRepoStatus: async (_pds, did) => says(did, did === ALICE ? pds.status : undefined),
  };

  const lines: string[] = [];
  const follower = new AccountFollower({
    store,
    deps: statusDeps,
    proofDeps: proofDeps("follower"),
    out: firehose,
    retryDelaysMs: opts.retryDelaysMs ?? [],
    recheckMs: 0,
    sweepGapMs: 0,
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
    onUnprovenWrite: (write) => indexer.noteUnprovenWrite(write),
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
    indexer,
    intake,
    follower,
    confirmer,
    pds,
    lines,
    asked,
    heard,
    /** Writes remembered for ALICE right now, as `rkey cid`. */
    remembered: () => store.unprovenWrites(ALICE).map((w) => `${w.rkey} ${w.cid}`),
    /** The note the index serves for one of ALICE's friend records. */
    served: (rkey: string) =>
      (store.get(uriOf(rkey))?.body as { note?: string } | undefined)?.note ?? null,
    /** The intake hears that a record was written, and has acted on it. */
    async written(rkey: string, cid?: string) {
      const hinted = cid ?? (await repo.cidAt(FRIEND, rkey));
      send({
        kind: "commit",
        commit: { rev: "3k", operation: "create", collection: FRIEND, rkey, cid: hinted },
      });
      await intake.idle();
    },
    /** The intake hears that a record was deleted, and has acted on it. */
    async deleted(rkey: string) {
      send({
        kind: "commit",
        commit: { rev: "3k", operation: "delete", collection: FRIEND, rkey },
      });
      await intake.idle();
    },
    /** The intake hears an account event. The follower asks the PDS, and
     *  has acted on the answer (or is waiting to ask again) when this
     *  returns. */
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

/** ALICE with friend record f1 in her repo and in the index. */
async function withOneFriend(opts: { retryDelaysMs?: number[] } = {}) {
  const repo = await makeRepo();
  await repo.put(FRIEND, "f1", friend("one"));
  const h = await harness(repo, opts);
  await h.written("f1");
  expect(h.served("f1")).toBe("one");
  return { repo, h };
}

// The intake and the indexer say what they leave alone on stderr. That is
// expected in every test here.
vi.spyOn(console, "error").mockImplementation(() => {});

describe("a record written just before its account goes inactive", () => {
  it("is indexed when the account comes back", async () => {
    const { repo, h } = await withOneFriend();

    // ALICE writes f2 and deactivates her account before the intake has
    // asked for the proof. Her PDS serves no proof now, so nothing says the
    // record exists and nothing is indexed.
    const cid = await repo.put(FRIEND, "f2", friend("two"));
    h.pds.status = "deactivated";
    await h.written("f2");
    expect(h.store.getEvenIfSetAside(uriOf("f2"))).toBeNull();
    expect(h.remembered()).toEqual([`f2 ${cid}`]);

    // The follower hears of the deactivation: nothing of hers is served.
    // Her PDS is not asked for a proof it will not serve.
    await h.accountEvent();
    expect(h.served("f1")).toBeNull();
    expect(h.asked.follower).toBe(0);
    expect(h.remembered()).toEqual([`f2 ${cid}`]);

    // She comes back. What was indexed is served again, and so is what she
    // wrote last: her PDS serves the proof now.
    h.pds.status = undefined;
    await h.accountEvent();
    expect(h.served("f1")).toBe("one");
    expect(h.served("f2")).toBe("two");
    expect(h.store.get(uriOf("f2"))?.cid).toBe(cid);
    // One proof was asked for, for the one path that was in question.
    expect(h.asked.follower).toBe(1);
    expect(h.follower.getStats()).toMatchObject({
      restored: 1,
      writesProven: 1,
      unprovenWrites: 0,
    });
    expect(h.lines.join("\n")).toContain(`${uriOf("f2")} was reported written`);
    await h.close();
  });

  it("reaches everything that acts on a newly proven record, once", async () => {
    const { repo, h } = await withOneFriend();
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.status = "suspended";
    await h.written("f2");
    await h.accountEvent();
    expect(h.heard).toEqual([uriOf("f1")]);

    h.pds.status = undefined;
    await h.accountEvent();

    expect(h.heard).toEqual([uriOf("f1"), uriOf("f2")]);
    // The follower does not take the record it sent on for news about the
    // account: two account events, two looks.
    expect(h.follower.getStats()).toMatchObject({ hints: 2, pending: 0 });
    await h.close();
  });

  it("replaces the version the index holds when it was an update", async () => {
    const { repo, h } = await withOneFriend();

    await repo.put(FRIEND, "f1", friend("one, changed"));
    h.pds.status = "deactivated";
    await h.written("f1");
    // Not proven, so the row is the version that was.
    expect(h.served("f1")).toBe("one");
    await h.accountEvent();

    h.pds.status = undefined;
    await h.accountEvent();

    expect(h.served("f1")).toBe("one, changed");
    expect(h.store.get(uriOf("f1"))?.cid).toBe(await repo.cidAt(FRIEND, "f1"));
    expect(h.remembered()).toEqual([]);
    await h.close();
  });

  it("is asked about as its newest version when it was written twice", async () => {
    const { repo, h } = await withOneFriend();

    const first = await repo.put(FRIEND, "f2", friend("two"));
    const second = await repo.put(FRIEND, "f2", friend("two, changed"));
    h.pds.status = "takendown";
    await h.written("f2", first);
    await h.written("f2", second);
    // One entry for the path, with the CID heard of last.
    expect(h.remembered()).toEqual([`f2 ${second}`]);
    await h.accountEvent();

    h.pds.status = undefined;
    await h.accountEvent();

    expect(h.served("f2")).toBe("two, changed");
    expect(h.asked.follower).toBe(1);
    await h.close();
  });

  it("does not keep the account's rows waiting when its proof cannot be asked for", async () => {
    const { repo, h } = await withOneFriend({ retryDelaysMs: [60] });
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.status = "deactivated";
    await h.written("f2");
    await h.accountEvent();

    // She is back, and her PDS answers for the account and not for the
    // record. Her rows are served at once: the record is only late.
    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();
    expect(h.served("f1")).toBe("one");
    expect(h.store.inactiveStatus(ALICE)).toBeNull();
    expect(h.served("f2")).toBeNull();
    expect(h.remembered()).toHaveLength(1);
    expect(h.follower.getStats()).toMatchObject({ restored: 1, retried: 1, pending: 1 });

    // The look is tried again, and gets the proof.
    h.pds.proofs = "served";
    await vi.waitFor(() => expect(h.served("f2")).toBe("two"));
    await h.follower.idle();
    expect(h.follower.getStats()).toMatchObject({ writesProven: 1, pending: 0, dropped: 0 });
    // A request that could not be made is not one the PDS refused.
    expect(h.remembered()).toEqual([]);
    await h.close();
  });

  it("is not indexed from a proof that was overtaken while it was on its way", async () => {
    const { repo, h } = await withOneFriend();
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.status = "deactivated";
    await h.written("f2");
    await h.accountEvent();

    // She is back, and the follower's proof of f2 is on its way.
    const proof = gate();
    h.pds.followerGate = proof.opened;
    h.pds.status = undefined;
    const back = h.accountEvent();
    await vi.waitFor(() => expect(h.asked.follower).toBe(1));

    // Meanwhile she changes f2, and the intake proves and indexes that.
    await repo.put(FRIEND, "f2", friend("two, changed"));
    await h.written("f2");
    expect(h.served("f2")).toBe("two, changed");

    // The older proof arrives. It is of a repo that has moved on, and is
    // not applied over what the intake brought.
    proof.open();
    await back;
    expect(h.served("f2")).toBe("two, changed");
    expect(h.follower.getStats()).toMatchObject({ writesProven: 0, unprovenWrites: 0 });
    await h.close();
  });
});

describe("a write whose proof cannot be asked for, among others that can", () => {
  it("does not keep the others from being indexed", async () => {
    const { repo, h } = await withOneFriend({ retryDelaysMs: [60] });
    for (const rkey of ["f2", "f3", "f4"]) await repo.put(FRIEND, rkey, friend(rkey));
    h.pds.status = "deactivated";
    for (const rkey of ["f2", "f3", "f4"]) await h.written(rkey);
    await h.accountEvent();
    expect(h.remembered()).toHaveLength(3);

    // She is back. Her PDS cannot be asked about f2, the first one in line.
    h.pds.status = undefined;
    h.pds.unreachableFor.add("f2");
    await h.accountEvent();

    expect(h.served("f3")).toBe("f3");
    expect(h.served("f4")).toBe("f4");
    expect(h.served("f2")).toBeNull();
    expect(h.remembered().map((w) => w.split(" ")[0])).toEqual(["f2"]);
    expect(h.follower.getStats()).toMatchObject({ writesProven: 2, retried: 1, pending: 1 });

    // The look is tried again for the one that is left.
    h.pds.unreachableFor.clear();
    await vi.waitFor(() => expect(h.served("f2")).toBe("f2"));
    await h.follower.idle();
    expect(h.follower.getStats()).toMatchObject({ writesProven: 3, pending: 0 });
    await h.close();
  });

  it("stops asking once three requests in one pass have failed: the PDS is unwell", async () => {
    const { repo, h } = await withOneFriend();
    const rkeys = ["f2", "f3", "f4", "f5", "f6"];
    for (const rkey of rkeys) await repo.put(FRIEND, rkey, friend(rkey));
    h.pds.status = "deactivated";
    for (const rkey of rkeys) await h.written(rkey);
    await h.accountEvent();

    h.pds.status = undefined;
    h.pds.proofs = "unreachable";
    await h.accountEvent();

    expect(h.asked.follower).toBe(3);
    expect(h.remembered()).toHaveLength(5);
    // Her rows are served all the same.
    expect(h.served("f1")).toBe("one");
    await h.close();
  });
});

describe("a remembered write the index does not take", () => {
  it("is settled all the same when its proof is had and the row it would replace is newer", async () => {
    const repo = await makeRepo();
    await repo.put(FRIEND, "f1", friend("one", "2026-12-02T00:00:00Z"));
    const h = await harness(repo);
    await h.written("f1");

    // The record is written again with an earlier date than the row has.
    // The index does not apply such a write, proven or not.
    await repo.put(FRIEND, "f1", friend("one, backdated", "2026-12-01T00:00:00Z"));
    h.pds.status = "deactivated";
    await h.written("f1");
    await h.accountEvent();

    h.pds.status = undefined;
    await h.accountEvent();
    expect(h.served("f1")).toBe("one");
    // The proof was had, and the record went where any proven record goes.
    // There is nothing left to ask.
    expect(h.remembered()).toEqual([]);
    expect(h.asked.follower).toBe(1);
    await h.follower.sweep();
    expect(h.asked.follower).toBe(1);
    await h.close();
  });

  it("is still remembered, and not indexed, when the follower is stopped while the proof is on its way", async () => {
    const { repo, h } = await withOneFriend();
    for (const rkey of ["f2", "f3"]) await repo.put(FRIEND, rkey, friend(rkey));
    h.pds.status = "deactivated";
    for (const rkey of ["f2", "f3"]) await h.written(rkey);
    await h.accountEvent();

    const proof = gate();
    h.pds.followerGate = proof.opened;
    h.pds.status = undefined;
    const back = h.accountEvent();
    await vi.waitFor(() => expect(h.asked.follower).toBe(1));
    const stopping = h.follower.stop();
    proof.open();
    await Promise.all([back, stopping]);

    expect(h.served("f2")).toBeNull();
    expect(h.remembered()).toHaveLength(2);
    // The second one was not asked about at all.
    expect(h.asked.follower).toBe(1);
    // The look is still queued for the next start.
    expect(h.store.pendingAccountChecks()).toEqual([ALICE]);
    await h.close();
  });
});

describe("a remembered write whose repo has moved on", () => {
  it("is forgotten when the record was replaced, and the replacement arrives as any write does", async () => {
    const { repo, h } = await withOneFriend();
    const first = await repo.put(FRIEND, "f2", friend("two"));
    h.pds.status = "deactivated";
    await h.written("f2");
    await h.accountEvent();

    // She comes back and changes f2 before the follower has looked.
    h.pds.status = undefined;
    await repo.put(FRIEND, "f2", friend("two, changed"));
    await h.accountEvent();
    // The proof shows another CID at that path. The CID that was heard of
    // is not what her repo holds, and nothing is indexed on its account.
    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.remembered()).toEqual([]);
    expect(h.follower.getStats()).toMatchObject({ writesProven: 0, writesGivenUp: 0 });

    await h.written("f2");
    expect(h.served("f2")).toBe("two, changed");
    expect(h.store.get(uriOf("f2"))?.cid).not.toBe(first);
    await h.close();
  });

  it("is forgotten when the record was deleted", async () => {
    const { repo, h } = await withOneFriend();
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.status = "deactivated";
    await h.written("f2");
    await h.accountEvent();

    h.pds.status = undefined;
    await repo.remove(FRIEND, "f2");
    await h.accountEvent();

    expect(h.store.get(uriOf("f2"))).toBeNull();
    expect(h.remembered()).toEqual([]);
    expect(h.served("f1")).toBe("one");
    await h.close();
  });

  it("is forgotten when the intake proves a delete of it first", async () => {
    const { repo, h } = await withOneFriend();
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.proofs = "refused";
    await h.written("f2");
    expect(h.remembered()).toHaveLength(1);

    h.pds.proofs = "served";
    await repo.remove(FRIEND, "f2");
    await h.deleted("f2");

    expect(h.remembered()).toEqual([]);
    await h.close();
  });
});

describe("a write the PDS of an active account would not prove", () => {
  it("is indexed by the next sweep when the PDS serves the proof by then", async () => {
    const { repo, h } = await withOneFriend();
    // An outage: the PDS answers, and serves no proof.
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.proofs = "refused";
    await h.written("f2");
    expect(h.served("f2")).toBeNull();

    h.pds.proofs = "served";
    await h.follower.sweep();

    expect(h.served("f2")).toBe("two");
    expect(h.follower.getStats()).toMatchObject({ writesProven: 1, unprovenWrites: 0 });
    await h.close();
  });

  it("is asked about three more times, then given up on", async () => {
    const { repo, h } = await withOneFriend();
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.proofs = "refused";
    await h.written("f2");

    await h.follower.sweep();
    await h.follower.sweep();
    expect(h.asked.follower).toBe(2);
    expect(h.remembered()).toHaveLength(1);
    expect(h.follower.getStats()).toMatchObject({ writesGivenUp: 0 });

    await h.follower.sweep();
    expect(h.asked.follower).toBe(3);
    expect(h.remembered()).toEqual([]);
    expect(h.follower.getStats()).toMatchObject({ writesGivenUp: 1, writesProven: 0 });
    expect(h.lines.join("\n")).toContain(`giving up on proving ${uriOf("f2")} written`);

    // Nothing is indexed, and nothing more is asked.
    await h.follower.sweep();
    expect(h.asked.follower).toBe(3);
    expect(h.store.get(uriOf("f2"))).toBeNull();
    await h.close();
  });

  it("is not counted as asked about while its account is inactive", async () => {
    const { repo, h } = await withOneFriend();
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.status = "deactivated";
    await h.written("f2");

    // Looked at four times while she is away. Her PDS is never asked for
    // the proof, and the entry is as it was.
    for (let i = 0; i < 4; i += 1) await h.accountEvent();
    expect(h.asked.follower).toBe(0);
    expect(h.store.unprovenWrite(uriOf("f2"))?.asked).toBe(0);

    h.pds.status = undefined;
    await h.accountEvent();
    expect(h.served("f2")).toBe("two");
    await h.close();
  });

  it("is asked about on the periodic look when the account has no served rows left", async () => {
    const { repo, h } = await withOneFriend();
    await repo.put(FRIEND, "f2", friend("two"));
    h.pds.proofs = "refused";
    await h.written("f2");

    // Her one indexed record goes, on proof. A sweep asks about the
    // accounts the index serves rows for, and she is no longer one.
    h.pds.proofs = "served";
    await repo.remove(FRIEND, "f1");
    await h.deleted("f1");
    expect(h.store.get(uriOf("f1"))).toBeNull();
    expect(await h.follower.sweep()).toBe(0);
    expect(h.served("f2")).toBeNull();

    h.follower.recheckInactive();
    await h.follower.idle();

    expect(h.served("f2")).toBe("two");
    expect(h.remembered()).toEqual([]);
    await h.close();
  });
});

describe("what is remembered about a write", () => {
  it("is nothing for an account the index holds no rows for", async () => {
    const repo = await makeRepo();
    await repo.put(FRIEND, "f1", friend("one"));
    const h = await harness(repo);
    h.pds.status = "deactivated";

    await h.written("f1");

    expect(h.remembered()).toEqual([]);
    expect(h.store.tracksRepo(ALICE)).toBe(false);
    await h.close();
  });

  it("includes a write made through the write routes", async () => {
    const { repo, h } = await withOneFriend();
    // The PDS accepts the write and reports its CID. By the time the route
    // asks for the proof the account is inactive.
    const cid = await repo.put(FRIEND, "f2", friend("two"));
    h.pds.status = "deactivated";
    expect(await h.confirmer.written(pathOf("f2"), cid)).toBe("unchanged");
    expect(h.remembered()).toEqual([`f2 ${cid}`]);
    await h.accountEvent();

    h.pds.status = undefined;
    await h.accountEvent();

    expect(h.served("f2")).toBe("two");
    await h.close();
  });

  it("does not include a hint for a collection that is not indexed, or one whose address does not add up", async () => {
    const { h } = await withOneFriend();
    const write = {
      uri: uriOf("f2"),
      cid: "bafyfake",
      collection: FRIEND,
      repo: ALICE,
      rkey: "f2",
    };

    h.indexer.noteUnprovenWrite({
      ...write,
      uri: `at://${ALICE}/app.bsky.feed.post/p1`,
      collection: "app.bsky.feed.post",
      rkey: "p1",
    });
    // Said to be at one address, and to be another record of hers.
    h.indexer.noteUnprovenWrite({ ...write, uri: uriOf("f9") });
    expect(h.store.unprovenWriteCount()).toBe(0);

    h.indexer.noteUnprovenWrite(write);
    expect(h.remembered()).toEqual(["f2 bafyfake"]);
    await h.close();
  });

  it("says once when an account has as many remembered as will be, and again after there was room", async () => {
    const { h } = await withOneFriend();
    const errors = vi.mocked(console.error);
    const said = () =>
      errors.mock.calls.filter((call) =>
        String(call[0]).includes("not remembering the unproven write"),
      ).length;
    const hear = (rkey: string) =>
      h.indexer.noteUnprovenWrite({
        uri: uriOf(rkey),
        cid: "bafyfake",
        collection: FRIEND,
        repo: ALICE,
        rkey,
      });
    for (let i = 0; i < UNPROVEN_WRITES_PER_REPO; i += 1) hear(`w${i}`);
    const before = said();

    hear("over-1");
    hear("over-2");
    expect(said() - before).toBe(1);
    expect(h.store.unprovenWriteCount()).toBe(UNPROVEN_WRITES_PER_REPO);

    // One is settled, so the next is taken; the one after that is said.
    h.store.forgetUnprovenWrite(uriOf("w0"));
    hear("over-3");
    hear("over-4");
    expect(said() - before).toBe(2);
    await h.close();
  });

  it("does not include a write the routes found replaced", async () => {
    const { repo, h } = await withOneFriend();
    const first = await repo.put(FRIEND, "f2", friend("two"));
    await repo.put(FRIEND, "f2", friend("two, changed"));

    // The repo answers: it holds another CID there. Nothing is in question.
    expect(await h.confirmer.written(pathOf("f2"), first)).toBe("unchanged");

    expect(h.remembered()).toEqual([]);
    await h.close();
  });
});
