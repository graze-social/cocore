// Tests for the WriteConfirmer: the write routes' way into the index.
//
// A write route knows what a PDS answered. That is not evidence of what a
// repo holds, so the confirmer asks the repo for a signed proof and follows
// only that. These tests build REAL signed repos (a secp256k1 keypair, a
// commit, an MST) and real `sync.getRecord` proof CARs, as the Jetstream
// intake's tests do, so "proven" here means what it means in production.

import { Secp256k1Keypair } from "@atproto/crypto";
import { MemoryBlockstore, Repo, WriteOpAction, getRecords } from "@atproto/repo";
import { metrics } from "@cocore/o11y";
import { Effect, Metric } from "effect";
import { describe, expect, it, vi } from "vitest";

import { Store } from "../store.ts";
import { Indexer } from "./index.ts";
import type { IntakeDeps, RecordPath } from "./jetstream-intake.ts";
import { WriteConfirmer } from "./write-confirm.ts";

const ALICE = "did:plc:alice0000000000000000000";
const PROFILE = "dev.cocore.account.profile";
const PDS = "https://pds.example.com";
const SELF: RecordPath = { did: ALICE, collection: PROFILE, rkey: "self" };
const SELF_URI = `at://${ALICE}/${PROFILE}/self`;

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

/** A real signed repo, empty to begin with. */
async function makeRepo(did = ALICE) {
  const keypair = await Secp256k1Keypair.create();
  const storage = new MemoryBlockstore();
  let repo = await Repo.create(storage, did, keypair, []);
  const cidAt = async (collection: string, rkey: string) =>
    (await repo.data.get(`${collection}/${rkey}`))?.toString() ?? null;
  return {
    signingKey: keypair.did(),
    cidAt,
    /** Create or replace a record; answers its CID. */
    async put(collection: string, rkey: string, record: Record<string, unknown>): Promise<string> {
      const action = (await cidAt(collection, rkey)) ? WriteOpAction.Update : WriteOpAction.Create;
      repo = await repo.applyWrites({ action, collection, rkey, record }, keypair);
      return (await cidAt(collection, rkey))!;
    },
    async remove(collection: string, rkey: string): Promise<void> {
      repo = await repo.applyWrites({ action: WriteOpAction.Delete, collection, rkey }, keypair);
    },
    /** What `com.atproto.sync.getRecord` serves for the path right now. */
    proof: (path: RecordPath) =>
      collect(getRecords(storage, repo.cid, [{ collection: path.collection, rkey: path.rkey }])),
  };
}

type SignedRepo = Awaited<ReturnType<typeof makeRepo>>;

/** Proofs straight from the repo, as an honest PDS serves them. */
function depsFor(repo: SignedRepo, signingKey = repo.signingKey): IntakeDeps & { fetches: number } {
  const deps = {
    fetches: 0,
    resolveIdentity: async () => ({ pds: PDS, signingKey }),
    fetchRecordProof: async (_pds: string, path: RecordPath) => {
      deps.fetches += 1;
      return repo.proof(path);
    },
  };
  return deps;
}

/** Retries a few milliseconds apart, so a test of a PDS that stays down
 *  does not take the six seconds production allows it. */
const QUICK_RETRIES = [2, 2];

function setup(deps: IntakeDeps, retryDelaysMs = QUICK_RETRIES) {
  const store = new Store(":memory:");
  const indexer = new Indexer(store);
  const confirmer = new WriteConfirmer(indexer, store, deps, { retryDelaysMs });
  return { store, indexer, confirmer };
}

const notConfirmed = async () =>
  (await Effect.runPromise(Metric.value(metrics.mirrorFailed))).count as number;

/** Long enough for a count that was going to be made to have been made. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 25));

/** A promise and the function that resolves it. */
function gate(): { opened: Promise<void>; open: () => void } {
  let open = () => {};
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { opened, open };
}

describe("WriteConfirmer.written", () => {
  it("indexes a write once the author's repo proves it, with the record the repo holds", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const { store, confirmer } = setup(depsFor(repo));

    expect(await confirmer.written(SELF, cid)).toBe("indexed");
    expect(store.get(SELF_URI)).toMatchObject({
      uri: SELF_URI,
      cid,
      collection: PROFILE,
      repo: ALICE,
      rkey: "self",
      body: { $type: PROFILE, displayName: "Alice" },
    });
  });

  it("indexes nothing for a write the repo does not hold: a PDS's answer is not evidence", async () => {
    const repo = await makeRepo();
    // A real CID, of a record that sits somewhere else.
    const cid = await repo.put(PROFILE, "elsewhere", { $type: PROFILE, displayName: "Alice" });
    const { store, confirmer } = setup(depsFor(repo));

    expect(await confirmer.written(SELF, cid)).toBe("unchanged");
    expect(store.get(SELF_URI)).toBeNull();
  });

  it("indexes nothing when the repo holds a different record at that path", async () => {
    const repo = await makeRepo();
    const claimed = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice B." });
    const { store, confirmer } = setup(depsFor(repo));

    expect(await confirmer.written(SELF, claimed)).toBe("unchanged");
    expect(store.get(SELF_URI)).toBeNull();
  });

  it("indexes nothing, and counts it, when the proof is not signed by the author's key", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const someoneElse = (await Secp256k1Keypair.create()).did();
    const { store, confirmer } = setup(depsFor(repo, someoneElse));
    const before = await notConfirmed();

    expect(await confirmer.written(SELF, cid)).toBe("unchanged");
    expect(store.get(SELF_URI)).toBeNull();
    await vi.waitFor(async () => expect(await notConfirmed()).toBe(before + 1));
  });

  it("holds the proven record to the same validation as the wire intake", async () => {
    const receipt: RecordPath = {
      did: ALICE,
      collection: "dev.cocore.compute.receipt",
      rkey: "r1",
    };
    const repo = await makeRepo();
    const cid = await repo.put(receipt.collection, "r1", { $type: receipt.collection, foo: 1 });
    const { store, confirmer } = setup(depsFor(repo));
    const dropped = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      expect(await confirmer.written(receipt, cid)).toBe("unchanged");
      expect(store.get(`at://${ALICE}/${receipt.collection}/r1`)).toBeNull();
      expect(dropped.mock.calls.flat().join(" ")).toContain("structural-invalid");
    } finally {
      dropped.mockRestore();
    }
  });

  it("leaves the index alone, counts it once and does not reject when the PDS stays unreachable", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    let asks = 0;
    const { store, confirmer } = setup({
      resolveIdentity: async () => ({ pds: PDS, signingKey: repo.signingKey }),
      fetchRecordProof: async () => {
        asks += 1;
        throw new Error("connect ETIMEDOUT");
      },
    });
    const before = await notConfirmed();

    expect(await confirmer.written(SELF, cid)).toBe("unchanged");
    expect(store.get(SELF_URI)).toBeNull();
    // The first try and one for each retry delay, then it stops.
    expect(asks).toBe(1 + QUICK_RETRIES.length);
    await vi.waitFor(async () => expect(await notConfirmed()).toBe(before + 1));
  });

  it("asks again when the PDS could not be reached, and indexes the write once it answers", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const honest = depsFor(repo);
    let asks = 0;
    const { store, confirmer } = setup({
      ...honest,
      fetchRecordProof: async (pds, path) => {
        asks += 1;
        if (asks === 1) throw new Error("getRecord 429");
        return honest.fetchRecordProof(pds, path);
      },
    });
    const before = await notConfirmed();

    expect(await confirmer.written(SELF, cid)).toBe("indexed");
    expect(store.get(SELF_URI)).toMatchObject({ cid });
    expect(asks).toBe(2);
    // Nothing went unconfirmed, so nothing is counted.
    await settle();
    expect(await notConfirmed()).toBe(before);
  });

  it("does not ask again for a proof that came back and does not verify", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const someoneElse = (await Secp256k1Keypair.create()).did();
    const deps = depsFor(repo, someoneElse);
    const { confirmer } = setup(deps);

    expect(await confirmer.written(SELF, cid)).toBe("unchanged");
    // One fetch, and one more after re-resolving the DID document: that is
    // the verification's own second look, not a retry of the confirmation.
    expect(deps.fetches).toBe(2);
  });

  it("stops asking once something else has brought the row up to date", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    let asks = 0;
    const failed = gate();
    const { store, indexer, confirmer } = setup(
      {
        resolveIdentity: async () => ({ pds: PDS, signingKey: repo.signingKey }),
        fetchRecordProof: async () => {
          asks += 1;
          failed.open();
          throw new Error("getRecord 503");
        },
      },
      [60, 60],
    );
    const before = await notConfirmed();

    const confirming = confirmer.written(SELF, cid);
    await failed.opened;
    // The wire intake delivers the same write while the retry waits.
    await new Promise((resolve) => setTimeout(resolve, 15));
    indexer.ingest({
      uri: SELF_URI,
      cid,
      collection: PROFILE,
      repo: ALICE,
      rkey: "self",
      record: { $type: PROFILE, displayName: "Alice" },
    });

    expect(await confirming).toBe("unchanged");
    expect(asks).toBe(1);
    expect(store.get(SELF_URI)).toMatchObject({ cid });
    await settle();
    expect(await notConfirmed()).toBe(before);
  });

  it("does not count a failed fetch as a miss when the row was brought up to date meanwhile", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const asked = gate();
    const fail = gate();
    // No retries at all: the one failure is the last word on this fetch.
    const { store, indexer, confirmer } = setup(
      {
        resolveIdentity: async () => ({ pds: PDS, signingKey: repo.signingKey }),
        fetchRecordProof: async () => {
          asked.open();
          await fail.opened;
          throw new Error("getRecord 503");
        },
      },
      [],
    );
    const before = await notConfirmed();

    const confirming = confirmer.written(SELF, cid);
    await asked.opened;
    indexer.ingest({
      uri: SELF_URI,
      cid,
      collection: PROFILE,
      repo: ALICE,
      rkey: "self",
      record: { $type: PROFILE, displayName: "Alice" },
    });
    fail.open();

    expect(await confirming).toBe("unchanged");
    expect(store.get(SELF_URI)).toMatchObject({ cid });
    await settle();
    expect(await notConfirmed()).toBe(before);
  });

  it("does not put back a record that was proven deleted while its proof was on the way", async () => {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const honest = depsFor(repo);
    const asked = gate();
    const answer = gate();
    const { store, indexer, confirmer } = setup({
      ...honest,
      fetchRecordProof: async (pds, path) => {
        // The PDS reads the repo now, and its answer takes a while to arrive.
        const proof = await honest.fetchRecordProof(pds, path);
        asked.open();
        await answer.opened;
        return proof;
      },
    });

    const confirming = confirmer.written(SELF, cid);
    await asked.opened;
    // Meanwhile the record is deleted and the wire intake, with its own
    // proof, takes it out of the index.
    await repo.remove(PROFILE, "self");
    indexer.remove({ uri: SELF_URI, collection: PROFILE, repo: ALICE, rkey: "self" });
    answer.open();

    expect(await confirming).toBe("unchanged");
    expect(store.get(SELF_URI)).toBeNull();
  });

  it("does not overwrite a newer version the wire intake indexed while its proof was on the way", async () => {
    const repo = await makeRepo();
    const first = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const honest = depsFor(repo);
    const asked = gate();
    const answer = gate();
    const { store, indexer, confirmer } = setup({
      ...honest,
      fetchRecordProof: async (pds, path) => {
        const proof = await honest.fetchRecordProof(pds, path);
        asked.open();
        await answer.opened;
        return proof;
      },
    });

    const confirming = confirmer.written(SELF, first);
    await asked.opened;
    const second = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice B." });
    indexer.ingest({
      uri: SELF_URI,
      cid: second,
      collection: PROFILE,
      repo: ALICE,
      rkey: "self",
      record: { $type: PROFILE, displayName: "Alice B." },
    });
    answer.open();

    expect(await confirming).toBe("unchanged");
    expect(store.get(SELF_URI)).toMatchObject({ cid: second, body: { displayName: "Alice B." } });
  });
});

describe("WriteConfirmer.deleted", () => {
  /** A repo holding Alice's profile, and an index that has it. */
  async function indexedProfile(deps?: (repo: SignedRepo) => IntakeDeps) {
    const repo = await makeRepo();
    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const made = setup(deps ? deps(repo) : depsFor(repo));
    made.indexer.ingest({
      uri: SELF_URI,
      cid,
      collection: PROFILE,
      repo: ALICE,
      rkey: "self",
      record: { $type: PROFILE, displayName: "Alice" },
    });
    expect(made.store.get(SELF_URI)).not.toBeNull();
    return { repo, cid, ...made };
  }

  it("drops the row once the author's repo proves the path empty", async () => {
    const { repo, store, confirmer } = await indexedProfile();
    await repo.remove(PROFILE, "self");

    expect(await confirmer.deleted(SELF)).toBe("removed");
    expect(store.get(SELF_URI)).toBeNull();
    expect(store.unprovenDeleteCount()).toBe(0);
  });

  it("keeps the row when the repo still holds the record, whatever the PDS answered", async () => {
    const { store, confirmer } = await indexedProfile();

    expect(await confirmer.deleted(SELF)).toBe("unchanged");
    expect(store.get(SELF_URI)).not.toBeNull();
    // The repo answered: there is nothing left to ask.
    expect(store.unprovenDeleteCount()).toBe(0);
  });

  it("keeps the row, and counts it, when the PDS serves no proof that the record is gone", async () => {
    const { repo, store, confirmer } = await indexedProfile((r) => ({
      resolveIdentity: async () => ({ pds: PDS, signingKey: r.signingKey }),
      fetchRecordProof: async () => null,
    }));
    await repo.remove(PROFILE, "self");
    const before = await notConfirmed();

    expect(await confirmer.deleted(SELF)).toBe("unchanged");
    expect(store.get(SELF_URI)).not.toBeNull();
    await vi.waitFor(async () => expect(await notConfirmed()).toBe(before + 1));
    // Remembered, so the proof is asked for again when the account's PDS
    // says it is active (account-status.deletes.test.ts).
    expect(store.unprovenDeletes(ALICE).map((d) => d.uri)).toEqual([SELF_URI]);
  });

  it("keeps the row when the proof of absence is not signed by the author's key", async () => {
    const someoneElse = (await Secp256k1Keypair.create()).did();
    const { repo, store, confirmer } = await indexedProfile((r) => depsFor(r, someoneElse));
    await repo.remove(PROFILE, "self");

    expect(await confirmer.deleted(SELF)).toBe("unchanged");
    expect(store.get(SELF_URI)).not.toBeNull();
    expect(store.unprovenDeletes(ALICE).map((d) => d.uri)).toEqual([SELF_URI]);
  });

  it("asks again when the PDS could not be reached, and drops the row once the repo proves it gone", async () => {
    let asks = 0;
    const { repo, store, confirmer } = await indexedProfile((r) => {
      const honest = depsFor(r);
      return {
        ...honest,
        fetchRecordProof: async (pds, path) => {
          asks += 1;
          if (asks === 1) throw new Error("getRecord 502");
          return honest.fetchRecordProof(pds, path);
        },
      };
    });
    await repo.remove(PROFILE, "self");

    expect(await confirmer.deleted(SELF)).toBe("removed");
    expect(store.get(SELF_URI)).toBeNull();
    expect(asks).toBe(2);
  });

  it("keeps the row and does not reject when the PDS stays unreachable", async () => {
    const { repo, store, confirmer } = await indexedProfile((r) => ({
      resolveIdentity: async () => ({ pds: PDS, signingKey: r.signingKey }),
      fetchRecordProof: async () => {
        throw new Error("503");
      },
    }));
    await repo.remove(PROFILE, "self");

    expect(await confirmer.deleted(SELF)).toBe("unchanged");
    expect(store.get(SELF_URI)).not.toBeNull();
    expect(store.unprovenDeletes(ALICE).map((d) => d.uri)).toEqual([SELF_URI]);
  });

  it("does not remove a record that was written back while the proof of absence was on the way", async () => {
    const asked = gate();
    const answer = gate();
    const { repo, store, indexer, confirmer } = await indexedProfile((r) => {
      const honest = depsFor(r);
      return {
        ...honest,
        fetchRecordProof: async (pds, path) => {
          const proof = await honest.fetchRecordProof(pds, path);
          asked.open();
          await answer.opened;
          return proof;
        },
      };
    });
    await repo.remove(PROFILE, "self");

    const confirming = confirmer.deleted(SELF);
    await asked.opened;
    // Written back, and indexed by the wire intake, before the answer lands.
    const again = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice again" });
    indexer.ingest({
      uri: SELF_URI,
      cid: again,
      collection: PROFILE,
      repo: ALICE,
      rkey: "self",
      record: { $type: PROFILE, displayName: "Alice again" },
    });
    answer.open();

    expect(await confirming).toBe("unchanged");
    expect(store.get(SELF_URI)).toMatchObject({ cid: again });
    expect(store.unprovenDeleteCount()).toBe(0);
  });
});

describe("WriteConfirmer ordering", () => {
  it("confirms two writes to one record in the order they were made", async () => {
    const repo = await makeRepo();
    const honest = depsFor(repo);
    const firstAnswer = gate();
    let asks = 0;
    const { store, confirmer } = setup({
      ...honest,
      fetchRecordProof: async (pds, path) => {
        asks += 1;
        // Only the first answer is slow. Were the second asked alongside it,
        // it would be applied first and the first would then land on top.
        if (asks === 1) {
          const proof = await honest.fetchRecordProof(pds, path);
          await firstAnswer.opened;
          return proof;
        }
        return honest.fetchRecordProof(pds, path);
      },
    });

    const cid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const written = confirmer.written(SELF, cid);
    await vi.waitFor(() => expect(asks).toBe(1));

    await repo.remove(PROFILE, "self");
    const deleted = confirmer.deleted(SELF);
    // The delete waits its turn: nothing is asked about it yet.
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(asks).toBe(1);

    firstAnswer.open();
    expect(await written).toBe("indexed");
    expect(await deleted).toBe("removed");
    expect(asks).toBe(2);
    expect(store.get(SELF_URI)).toBeNull();
  });

  it("does not hold up a write to another record", async () => {
    const repo = await makeRepo();
    const honest = depsFor(repo);
    const slow = gate();
    const { store, confirmer } = setup({
      ...honest,
      fetchRecordProof: async (pds, path) => {
        if (path.rkey === "self") await slow.opened;
        return honest.fetchRecordProof(pds, path);
      },
    });
    const selfCid = await repo.put(PROFILE, "self", { $type: PROFILE, displayName: "Alice" });
    const otherCid = await repo.put(PROFILE, "other", { $type: PROFILE, displayName: "Other" });

    const first = confirmer.written(SELF, selfCid);
    expect(await confirmer.written({ ...SELF, rkey: "other" }, otherCid)).toBe("indexed");
    expect(store.get(SELF_URI)).toBeNull();

    slow.open();
    expect(await first).toBe("indexed");
  });
});
