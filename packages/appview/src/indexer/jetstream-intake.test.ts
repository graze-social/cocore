// Tests for the Jetstream intake.
//
// The security-critical half is `fetchVerifiedRecord`: a Jetstream event is
// only a hint, and a record is indexed only when a proof from its author's
// PDS verifies against the author's signing key. Those tests build REAL
// signed repos (a secp256k1 keypair, a commit, an MST) and real
// `sync.getRecord` proof CARs, so they exercise the same cryptography as
// production rather than a mock of it.
//
// A delete event is a hint too, and gets the same treatment in reverse
// (`fetchVerifiedDeletion`): the indexed row goes only when the author's
// signed repo proves nothing is at that path any more.
//
// The other half is delivery: the persisted cursor must never move past a
// hint that is still unverified, so a crash or a flaky PDS replays instead
// of dropping. Those tests drive the intake through a fake socket.

import { Secp256k1Keypair } from "@atproto/crypto";
import { MemoryBlockstore, Repo, WriteOpAction, getRecords } from "@atproto/repo";
import { Firehose, type IndexedRecord, type RecordDeletion } from "@cocore/sdk";
import { describe, expect, it, vi } from "vitest";

import { Store } from "../store.ts";
import { Indexer } from "./index.ts";
import {
  CursorTracker,
  JetstreamIntake,
  buildSubscribeUrl,
  fetchVerifiedDeletion,
  fetchVerifiedRecord,
  isPublicHttpsOrigin,
  parseJetstreamEvent,
  type IntakeDeps,
  type RecordHint,
  type SocketFactory,
  type SocketHandlers,
} from "./jetstream-intake.ts";

const DID = "did:plc:testprovider0000000000000";
const RECEIPT = "dev.cocore.compute.receipt";
const PDS = "https://pds.example.com";

async function collect(chunks: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of chunks) {
    parts.push(chunk);
    size += chunk.byteLength;
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/** A real signed repo holding one receipt, plus helpers to mint proofs. */
async function makeRepo(did = DID) {
  const keypair = await Secp256k1Keypair.create();
  const storage = new MemoryBlockstore();
  const body = {
    $type: RECEIPT,
    provider: did,
    model: "stub",
    tokens: { in: 3, out: 5 },
    sig: new Uint8Array([1, 2, 3, 4]),
  };
  let repo = await Repo.create(storage, did, keypair, [
    { action: WriteOpAction.Create, collection: RECEIPT, rkey: "r1", record: body },
  ]);
  const cidOf = async (rkey: string) => {
    const cid = await repo.data.get(`${RECEIPT}/${rkey}`);
    if (!cid) throw new Error(`no record at ${rkey}`);
    return cid.toString();
  };
  const proof = (rkey: string) =>
    collect(getRecords(storage, repo.cid, [{ collection: RECEIPT, rkey }]));
  const update = async (rkey: string, record: Record<string, unknown>) => {
    repo = await repo.applyWrites(
      { action: WriteOpAction.Update, collection: RECEIPT, rkey, record },
      keypair,
    );
  };
  const remove = async (rkey: string) => {
    repo = await repo.applyWrites(
      { action: WriteOpAction.Delete, collection: RECEIPT, rkey },
      keypair,
    );
  };
  const create = async (rkey: string, record: Record<string, unknown>) => {
    repo = await repo.applyWrites(
      { action: WriteOpAction.Create, collection: RECEIPT, rkey, record },
      keypair,
    );
  };
  return { keypair, body, cidOf, proof, update, remove, create, signingKey: keypair.did() };
}

function depsFor(
  signingKey: string,
  proof: () => Promise<Uint8Array | null>,
): IntakeDeps & { resolves: boolean[]; fetches: number } {
  const deps = {
    resolves: [] as boolean[],
    fetches: 0,
    resolveIdentity: async (_did: string, forceRefresh?: boolean) => {
      deps.resolves.push(forceRefresh === true);
      return { pds: PDS, signingKey };
    },
    fetchRecordProof: async () => {
      deps.fetches += 1;
      return proof();
    },
  };
  return deps;
}

describe("fetchVerifiedRecord", () => {
  it("accepts a record whose proof verifies, decoded exactly as the relay path decodes it", async () => {
    const repo = await makeRepo();
    const cid = await repo.cidOf("r1");
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid,
    });

    expect(outcome.kind).toBe("verified");
    if (outcome.kind !== "verified") return;
    expect(outcome.record).toMatchObject({
      uri: `at://${DID}/${RECEIPT}/r1`,
      cid,
      collection: RECEIPT,
      repo: DID,
      rkey: "r1",
    });
    const body = outcome.record.body as typeof repo.body;
    expect(body.tokens).toEqual({ in: 3, out: 5 });
    // `bytes` fields come back as bytes (the relay path's shape), not as the
    // `{ $bytes }` JSON form Jetstream itself would have handed us.
    expect(body.sig).toBeInstanceOf(Uint8Array);
    expect([...body.sig]).toEqual([1, 2, 3, 4]);
    expect(deps.resolves).toEqual([false]);
  });

  it("rejects a proof signed by a key that is not in the author's DID document", async () => {
    const repo = await makeRepo();
    const stranger = await Secp256k1Keypair.create();
    const deps = depsFor(stranger.did(), () => repo.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await repo.cidOf("r1"),
    });

    expect(outcome.kind).toBe("rejected");
    // It re-resolved the DID document once before giving up.
    expect(deps.resolves).toEqual([false, true]);
  });

  it("recovers when the first key is stale and a forced re-resolve returns the rotated key", async () => {
    const repo = await makeRepo();
    const stale = await Secp256k1Keypair.create();
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));
    deps.resolveIdentity = async (_did, forceRefresh) => {
      deps.resolves.push(forceRefresh === true);
      return { pds: PDS, signingKey: forceRefresh ? repo.signingKey : stale.did() };
    };

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await repo.cidOf("r1"),
    });

    expect(outcome.kind).toBe("verified");
    expect(deps.resolves).toEqual([false, true]);
  });

  it("rejects a validly signed proof from someone else's repo", async () => {
    // The attacker's PDS serves a real, correctly signed repo — just not the
    // one the hint names. The commit's DID must match the hinted DID.
    const attacker = await makeRepo("did:plc:attacker000000000000000000");
    const deps = depsFor(attacker.signingKey, () => attacker.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await attacker.cidOf("r1"),
    });

    expect(outcome.kind).toBe("rejected");
  });

  it("treats a hint as superseded when the repo now holds a different CID at that path", async () => {
    const repo = await makeRepo();
    const oldCid = await repo.cidOf("r1");
    await repo.update("r1", { ...repo.body, model: "changed" });
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: oldCid,
    });

    expect(outcome.kind).toBe("superseded");
  });

  it("does not let a hint claim a CID for a path that holds a different record", async () => {
    // A forged hint: a real CID from this repo, but named at the wrong rkey.
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "does-not-exist",
      cid: await repo.cidOf("r1"),
    });

    expect(outcome.kind).toBe("superseded");
  });

  it("treats a PDS that has no such record as superseded", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => null);
    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await repo.cidOf("r1"),
    });
    expect(outcome.kind).toBe("superseded");
  });

  it("rejects bytes that are not a CAR at all", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7]));
    const outcome = await fetchVerifiedRecord(deps, {
      did: DID,
      collection: RECEIPT,
      rkey: "r1",
      cid: await repo.cidOf("r1"),
    });
    expect(outcome.kind).toBe("rejected");
  });

  it("throws on a transient failure so the caller can retry", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => {
      throw new Error("getRecord 503 from pds.example.com");
    });
    await expect(
      fetchVerifiedRecord(deps, { did: DID, collection: RECEIPT, rkey: "r1", cid: "bafy" }),
    ).rejects.toThrow("503");
  });
});

describe("fetchVerifiedDeletion", () => {
  const PATH = { did: DID, collection: RECEIPT, rkey: "r1" };

  it("confirms a deletion when the author's signed repo holds nothing at that path", async () => {
    const repo = await makeRepo();
    await repo.remove("r1");
    // What a PDS answers for a missing record: the commit and the MST path to
    // where the key would sit, with no record block.
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    expect(await fetchVerifiedDeletion(deps, PATH)).toEqual({ kind: "deleted" });
    expect(deps.resolves).toEqual([false]);
  });

  it("does not confirm a deletion the repo contradicts: a forged delete hint evicts nothing", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    expect(await fetchVerifiedDeletion(deps, PATH)).toEqual({ kind: "superseded" });
  });

  it("does not confirm a deletion once the record has been created again", async () => {
    const repo = await makeRepo();
    await repo.remove("r1");
    await repo.create("r1", { ...repo.body, model: "second" });
    const deps = depsFor(repo.signingKey, () => repo.proof("r1"));

    expect(await fetchVerifiedDeletion(deps, PATH)).toEqual({ kind: "superseded" });
  });

  it("leaves a deletion unproven when the PDS serves no proof", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => null);

    expect(await fetchVerifiedDeletion(deps, PATH)).toEqual({ kind: "unproven" });
  });

  it("rejects a proof of absence signed by a key that is not in the author's DID document", async () => {
    const repo = await makeRepo();
    await repo.remove("r1");
    const stranger = await Secp256k1Keypair.create();
    const deps = depsFor(stranger.did(), () => repo.proof("r1"));

    const outcome = await fetchVerifiedDeletion(deps, PATH);

    expect(outcome.kind).toBe("rejected");
    // It re-resolved the DID document once before giving up.
    expect(deps.resolves).toEqual([false, true]);
  });

  it("rejects a validly signed proof of absence from someone else's repo", async () => {
    // Another repo that really has nothing at this path proves nothing about
    // the repo the hint names.
    const other = await makeRepo("did:plc:attacker000000000000000000");
    await other.remove("r1");
    const deps = depsFor(other.signingKey, () => other.proof("r1"));

    expect((await fetchVerifiedDeletion(deps, PATH)).kind).toBe("rejected");
  });

  it("rejects bytes that are not a CAR at all", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7]));

    expect((await fetchVerifiedDeletion(deps, PATH)).kind).toBe("rejected");
  });

  it("throws on a transient failure so the caller can retry", async () => {
    const repo = await makeRepo();
    const deps = depsFor(repo.signingKey, async () => {
      throw new Error("getRecord 503 from pds.example.com");
    });

    await expect(fetchVerifiedDeletion(deps, PATH)).rejects.toThrow("503");
  });
});

describe("parseJetstreamEvent", () => {
  it("parses a commit event", () => {
    const evt = parseJetstreamEvent(
      JSON.stringify({
        did: DID,
        time_us: 1_700_000_000_000_000,
        kind: "commit",
        commit: { rev: "3k", operation: "create", collection: RECEIPT, rkey: "r1", cid: "bafyx" },
      }),
    );
    expect(evt).toEqual({
      kind: "commit",
      timeUs: 1_700_000_000_000_000,
      did: DID,
      operation: "create",
      collection: RECEIPT,
      rkey: "r1",
      cid: "bafyx",
    });
  });

  it("keeps the timestamp of identity and account events so the cursor still advances", () => {
    expect(parseJetstreamEvent(JSON.stringify({ did: DID, time_us: 5, kind: "identity" }))).toEqual(
      { kind: "other", timeUs: 5 },
    );
  });

  it("returns null for garbage and for commits missing required fields", () => {
    expect(parseJetstreamEvent("not json")).toBeNull();
    expect(parseJetstreamEvent(JSON.stringify({ kind: "commit" }))).toBeNull();
    expect(
      parseJetstreamEvent(JSON.stringify({ did: DID, time_us: 5, kind: "commit", commit: {} })),
    ).toBeNull();
  });
});

describe("buildSubscribeUrl", () => {
  it("asks the instance to filter to each collection and to start at the cursor", () => {
    const url = new URL(
      buildSubscribeUrl(
        "wss://jetstream.example/subscribe",
        [RECEIPT, "dev.cocore.compute.job"],
        42,
      ),
    );
    expect(url.searchParams.getAll("wantedCollections")).toEqual([
      RECEIPT,
      "dev.cocore.compute.job",
    ]);
    expect(url.searchParams.get("cursor")).toBe("42");
  });

  it("omits the cursor for a live tail", () => {
    const url = new URL(buildSubscribeUrl("wss://jetstream.example/subscribe", [RECEIPT]));
    expect(url.searchParams.has("cursor")).toBe(false);
  });
});

describe("CursorTracker", () => {
  it("never reports a cursor at or past an event that is still in flight", () => {
    const tracker = new CursorTracker(10);
    tracker.observe(20);
    tracker.begin(30);
    tracker.observe(40);
    tracker.begin(50);
    expect(tracker.safe()).toBe(29);
    tracker.end(50);
    expect(tracker.safe()).toBe(29);
    tracker.end(30);
    expect(tracker.safe()).toBe(50);
    expect(tracker.pending()).toBe(0);
  });
});

describe("isPublicHttpsOrigin", () => {
  it("allows public https PDS hosts only", () => {
    expect(isPublicHttpsOrigin("https://porcini.us-east.host.bsky.network")).toBe(true);
    for (const bad of [
      "http://pds.example.com",
      "https://localhost",
      "https://169.254.169.254",
      "https://10.20.0.5:8443",
      "https://[::1]",
      "https://cocore-services",
      "https://kubernetes.default.svc",
      "https://postgres.railway.internal",
      "not a url",
    ]) {
      expect(isPublicHttpsOrigin(bad), bad).toBe(false);
    }
  });
});

// ---------------------------------------------------------------- intake ---

function fakeSockets() {
  const conns: { url: string; handlers: SocketHandlers; closed: boolean }[] = [];
  const connect: SocketFactory = (url, handlers) => {
    const conn = { url, handlers, closed: false };
    conns.push(conn);
    return {
      close: () => {
        conn.closed = true;
      },
    };
  };
  return { conns, connect };
}

async function waitFor(cond: () => boolean, ms = 3_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("waitFor timed out");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/** A promise and the function that resolves it. */
function gate(): { opened: Promise<void>; open: () => void } {
  let open = () => {};
  const opened = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { opened, open };
}

function commitFrame(hint: RecordHint, timeUs: number, operation = "create"): string {
  return JSON.stringify({
    did: hint.did,
    time_us: timeUs,
    kind: "commit",
    commit: {
      rev: "3k",
      operation,
      collection: hint.collection,
      rkey: hint.rkey,
      // Jetstream sends a delete with neither a CID nor a record.
      ...(operation === "delete" ? {} : { cid: hint.cid, record: {} }),
    },
  });
}

const T0 = 1_800_000_000_000_000;

async function harness(opts: { shadow?: boolean; retryDelaysMs?: number[] } = {}) {
  const repo = await makeRepo();
  const hint: RecordHint = {
    did: DID,
    collection: RECEIPT,
    rkey: "r1",
    cid: await repo.cidOf("r1"),
  };
  const deps = depsFor(repo.signingKey, () => repo.proof("r1"));
  const sockets = fakeSockets();
  const out = new Firehose();
  const dispatched: IndexedRecord[] = [];
  out.on(null, async (rec) => {
    dispatched.push(rec);
  });
  const deleted: RecordDeletion[] = [];
  out.onDelete(null, async (del) => {
    deleted.push(del);
  });
  const reported: IndexedRecord[] = [];
  const skipped: string[] = [];
  const unproven: RecordDeletion[] = [];
  const cursors: number[] = [];
  const intake = new JetstreamIntake({
    services: ["wss://a.example/subscribe", "wss://b.example/subscribe"],
    // As the services process wires it: nothing is remembered in shadow mode.
    ...(opts.shadow ? {} : { out, onUnprovenDelete: (del) => unproven.push(del) }),
    onRecord: (rec) => reported.push(rec),
    onSkipped: (rec, reason) => skipped.push(`${reason} ${rec.uri}`),
    initialCursor: T0,
    setCursor: async (cursor) => {
      cursors.push(cursor);
    },
    deps,
    connect: sockets.connect,
    retryDelaysMs: opts.retryDelaysMs ?? [10],
  });
  intake.start();
  await waitFor(() => sockets.conns.length === 1);
  const push = (frame: string) => sockets.conns.at(-1)!.handlers.onMessage(frame);
  return {
    repo,
    hint,
    deps,
    sockets,
    out,
    dispatched,
    deleted,
    reported,
    skipped,
    unproven,
    cursors,
    intake,
    push,
  };
}

describe("JetstreamIntake", () => {
  it("subscribes from just before the stored cursor, filtered to the cocore collections", async () => {
    const h = await harness();
    const url = new URL(h.sockets.conns[0]!.url);
    expect(url.host).toBe("a.example");
    expect(url.searchParams.get("cursor")).toBe(String(T0 - 5_000_000));
    expect(url.searchParams.getAll("wantedCollections")).toContain(RECEIPT);
    await h.intake.stop();
  });

  it("verifies a hinted record against its PDS and dispatches it", async () => {
    const h = await harness();
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(1);
    expect(h.dispatched.map((r) => r.uri)).toEqual([`at://${DID}/${RECEIPT}/r1`]);
    expect(h.dispatched[0]!.cid).toBe(h.hint.cid);
    expect(h.reported).toHaveLength(1);

    await h.intake.stop();
    expect(h.cursors.at(-1)).toBe(T0 + 100);
    expect(h.intake.getStats()).toMatchObject({ hints: 1, verified: 1, pending: 0 });
  });

  it("in shadow mode verifies and reports but dispatches nothing", async () => {
    const h = await harness({ shadow: true });
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();

    expect(h.reported).toHaveLength(1);
    expect(h.dispatched).toHaveLength(0);
    await h.intake.stop();
  });

  it("does not fetch for other collections or identity noise, but still advances the cursor", async () => {
    const h = await harness();
    h.push(commitFrame({ ...h.hint, collection: "app.bsky.feed.post" }, T0 + 10));
    h.push(commitFrame({ ...h.hint, collection: "app.bsky.feed.post" }, T0 + 20, "delete"));
    h.push(JSON.stringify({ did: DID, time_us: T0 + 30, kind: "identity" }));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(0);
    expect(h.dispatched).toHaveLength(0);
    expect(h.deleted).toHaveLength(0);
    await h.intake.stop();
    expect(h.cursors.at(-1)).toBe(T0 + 30);
  });

  it("holds the cursor behind a hint whose PDS is failing, then indexes it on retry", async () => {
    const h = await harness({ retryDelaysMs: [40] });
    let failing = true;
    const real = h.deps.fetchRecordProof;
    h.deps.fetchRecordProof = async (pds, hint) => {
      if (failing) throw new Error("getRecord 503");
      return real(pds, hint);
    };

    h.push(commitFrame(h.hint, T0 + 100));
    h.push(JSON.stringify({ did: DID, time_us: T0 + 900, kind: "account" }));
    await h.intake.idle();

    // Later events arrived, but the cursor must stay before the unverified hint
    // so a crash here would replay it.
    expect(h.dispatched).toHaveLength(0);
    expect(h.intake.getStats()).toMatchObject({ pending: 1, retried: 1, cursorUs: T0 + 99 });

    failing = false;
    await waitFor(() => h.dispatched.length === 1);
    expect(h.intake.getStats()).toMatchObject({ pending: 0, verified: 1, cursorUs: T0 + 900 });
    await h.intake.stop();
  });

  it("gives up after the retry budget, logs it as dropped, and releases the cursor", async () => {
    const h = await harness({ retryDelaysMs: [5, 5] });
    h.deps.fetchRecordProof = async () => {
      throw new Error("getRecord 503");
    };
    h.push(commitFrame(h.hint, T0 + 100));
    await waitFor(() => h.intake.getStats().dropped === 1);

    expect(h.dispatched).toHaveLength(0);
    expect(h.intake.getStats()).toMatchObject({ retried: 2, dropped: 1, pending: 0 });
    expect(h.skipped).toEqual([`dropped at://${DID}/${RECEIPT}/r1`]);
    await h.intake.stop();
  });

  it("indexes nothing for a version the repo has already replaced, and says so", async () => {
    const h = await harness();
    const oldCid = h.hint.cid;
    await h.repo.update("r1", { ...h.repo.body, model: "changed" });
    h.push(commitFrame({ ...h.hint, cid: oldCid }, T0 + 100));
    await h.intake.idle();

    expect(h.dispatched).toHaveLength(0);
    expect(h.skipped).toEqual([`superseded at://${DID}/${RECEIPT}/r1`]);
    expect(h.intake.getStats()).toMatchObject({ superseded: 1, pending: 0 });
    await h.intake.stop();
  });

  it("fetches a hint once even when a reconnect replays it", async () => {
    const h = await harness();
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(1);
    expect(h.dispatched).toHaveLength(1);
    await h.intake.stop();
  });

  // ------------------------------------------------------------ deletes ---

  const URI = `at://${DID}/${RECEIPT}/r1`;
  const DELETION = { uri: URI, collection: RECEIPT, repo: DID, rkey: "r1" };

  it("removes the indexed row on a delete hint once the author's repo proves the record is gone", async () => {
    const h = await harness();
    // A real index on the same firehose, already holding the record.
    const store = new Store(":memory:");
    new Indexer(store).subscribe(h.out);
    store.upsert({ ...DELETION, cid: h.hint.cid, body: {} });

    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(1);
    expect(h.deleted).toEqual([DELETION]);
    expect(store.get(URI)).toBeNull();
    await h.intake.stop();
    expect(h.cursors.at(-1)).toBe(T0 + 100);
    expect(h.intake.getStats()).toMatchObject({ hints: 1, deleted: 1, pending: 0 });
  });

  it("removes nothing on a delete hint the author's repo contradicts", async () => {
    // Jetstream is not authenticated: a delete event is a claim. The record
    // is still in the signed repo, so the claim is false and the row stays.
    const h = await harness();
    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(1);
    expect(h.deleted).toHaveLength(0);
    expect(h.intake.getStats()).toMatchObject({ deleted: 0, superseded: 1, pending: 0 });
    await h.intake.stop();
  });

  it("removes nothing, and says so, when the PDS serves no proof that the record is gone", async () => {
    const h = await harness();
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      h.deps.fetchRecordProof = async () => null;
      h.push(commitFrame(h.hint, T0 + 100, "delete"));
      await h.intake.idle();

      expect(h.deleted).toHaveLength(0);
      expect(h.intake.getStats()).toMatchObject({ deleted: 0, unproven: 1, pending: 0 });
      expect(logged.mock.calls.flat().join(" ")).toContain(`delete hint for ${URI} left alone`);
      // The question is passed on, so it can be asked again later.
      expect(h.unproven).toEqual([DELETION]);
    } finally {
      logged.mockRestore();
    }
    await h.intake.stop();
  });

  it("passes on a delete hint whose proof does not verify, and removes nothing", async () => {
    const h = await harness();
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      await h.repo.remove("r1");
      const stranger = await Secp256k1Keypair.create();
      h.deps.resolveIdentity = async () => ({ pds: PDS, signingKey: stranger.did() });
      h.push(commitFrame(h.hint, T0 + 100, "delete"));
      await h.intake.idle();

      expect(h.deleted).toHaveLength(0);
      expect(h.intake.getStats()).toMatchObject({ deleted: 0, rejected: 1, pending: 0 });
      expect(h.unproven).toEqual([DELETION]);
    } finally {
      logged.mockRestore();
    }
    await h.intake.stop();
  });

  it("passes on a delete hint it gave up on because the PDS stayed unreachable", async () => {
    const h = await harness({ retryDelaysMs: [5, 5] });
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      h.deps.fetchRecordProof = async () => {
        throw new Error("getRecord 503");
      };
      h.push(commitFrame(h.hint, T0 + 100, "delete"));
      await waitFor(() => h.intake.getStats().dropped === 1);

      expect(h.deleted).toHaveLength(0);
      expect(h.intake.getStats()).toMatchObject({ retried: 2, dropped: 1, pending: 0 });
      expect(h.unproven).toEqual([DELETION]);
    } finally {
      logged.mockRestore();
    }
    await h.intake.stop();
  });

  it("passes nothing on for a delete it could answer, or for a record it could not index", async () => {
    const h = await harness({ retryDelaysMs: [] });
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      // Contradicted by the repo: the record is there.
      await h.repo.create("r4", { ...h.repo.body, model: "other" });
      h.deps.fetchRecordProof = async () => h.repo.proof("r4");
      h.push(commitFrame({ ...h.hint, rkey: "r4" }, T0 + 100, "delete"));
      await h.intake.idle();
      // A record hint the PDS serves nothing for, and one it cannot be asked
      // about: neither is a delete.
      h.deps.fetchRecordProof = async () => null;
      h.push(commitFrame({ ...h.hint, rkey: "r2" }, T0 + 200));
      await h.intake.idle();
      h.deps.fetchRecordProof = async () => {
        throw new Error("getRecord 503");
      };
      h.push(commitFrame({ ...h.hint, rkey: "r3" }, T0 + 300));
      await waitFor(() => h.intake.getStats().dropped === 1);
      // Proven gone.
      await h.repo.remove("r1");
      h.deps.fetchRecordProof = async () => h.repo.proof("r1");
      h.push(commitFrame(h.hint, T0 + 400, "delete"));
      await h.intake.idle();

      expect(h.intake.getStats()).toMatchObject({ superseded: 2, dropped: 1, deleted: 1 });
      expect(h.unproven).toEqual([]);
    } finally {
      logged.mockRestore();
    }
    await h.intake.stop();
  });

  it("in shadow mode verifies a delete and removes nothing", async () => {
    const h = await harness({ shadow: true });
    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await h.intake.idle();

    expect(h.intake.getStats()).toMatchObject({ deleted: 1 });
    expect(h.deleted).toHaveLength(0);
    // A delete is not a record that failed to index, so it is not reported
    // to the relay comparison as one.
    expect(h.skipped).toHaveLength(0);
    await h.intake.stop();
  });

  it("in shadow mode remembers nothing about a delete it could not prove", async () => {
    const h = await harness({ shadow: true });
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      h.deps.fetchRecordProof = async () => null;
      h.push(commitFrame(h.hint, T0 + 100, "delete"));
      await h.intake.idle();

      expect(h.intake.getStats()).toMatchObject({ unproven: 1 });
      expect(h.unproven).toEqual([]);
    } finally {
      logged.mockRestore();
    }
    await h.intake.stop();
  });

  it("indexes a record again when the same bytes are written back after a delete", async () => {
    // The same record body has the same CID, so the second create's hint is
    // identical to the first. It must not be mistaken for a reconnect replay
    // of the first: the row was removed in between.
    const h = await harness();
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();
    expect(h.dispatched).toHaveLength(1);

    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 200, "delete"));
    await h.intake.idle();
    expect(h.deleted).toHaveLength(1);

    await h.repo.create("r1", h.repo.body);
    expect(await h.repo.cidOf("r1")).toBe(h.hint.cid);
    h.push(commitFrame(h.hint, T0 + 300));
    await h.intake.idle();

    expect(h.dispatched).toHaveLength(2);
    await h.intake.stop();
  });

  it("acts on a second delete of a record that was written back in between", async () => {
    const h = await harness();
    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await h.intake.idle();

    await h.repo.create("r1", h.repo.body);
    h.push(commitFrame(h.hint, T0 + 200));
    await h.intake.idle();

    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 300, "delete"));
    await h.intake.idle();

    expect(h.deleted).toHaveLength(2);
    await h.intake.stop();
  });

  it("fetches a delete hint once even when a reconnect replays it", async () => {
    const h = await harness();
    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await h.intake.idle();
    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(1);
    expect(h.deleted).toHaveLength(1);
    await h.intake.stop();
  });

  it("holds the cursor behind a delete hint whose PDS is failing, then removes the row on retry", async () => {
    const h = await harness({ retryDelaysMs: [40] });
    await h.repo.remove("r1");
    let failing = true;
    const real = h.deps.fetchRecordProof;
    h.deps.fetchRecordProof = async (pds, path) => {
      if (failing) throw new Error("getRecord 503");
      return real(pds, path);
    };

    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    h.push(JSON.stringify({ did: DID, time_us: T0 + 900, kind: "account" }));
    await h.intake.idle();

    expect(h.deleted).toHaveLength(0);
    expect(h.intake.getStats()).toMatchObject({ pending: 1, retried: 1, cursorUs: T0 + 99 });

    failing = false;
    await waitFor(() => h.deleted.length === 1);
    expect(h.intake.getStats()).toMatchObject({ pending: 0, deleted: 1, cursorUs: T0 + 900 });
    await h.intake.stop();
  });

  // A hint's answer is the repo at the moment its PDS was asked. The next
  // three tests are about answers that arrive, or are remembered, out of
  // step with the events they belong to.

  it("acts on a delete after an earlier delete of the same record settled late", async () => {
    // Delete, write back, delete again. The first delete's PDS call fails and
    // it waits on a retry; by the time it is answered the record is back, so
    // it removes nothing. It must not be remembered as "this delete was
    // handled": the second delete carries the same key and is a real one.
    const h = await harness({ retryDelaysMs: [200] });
    await h.repo.remove("r1");
    let failing = true;
    const real = h.deps.fetchRecordProof;
    h.deps.fetchRecordProof = async (pds, path) => {
      if (failing) throw new Error("getRecord 503");
      return real(pds, path);
    };
    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await h.intake.idle();
    expect(h.intake.getStats()).toMatchObject({ retried: 1, pending: 1 });

    // Written back and indexed while the first delete still waits.
    failing = false;
    await h.repo.create("r1", h.repo.body);
    h.push(commitFrame(h.hint, T0 + 200));
    await h.intake.idle();
    expect(h.dispatched).toHaveLength(1);
    expect(h.intake.getStats().pending).toBe(1);

    // The first delete's retry: the repo holds the record, nothing to remove.
    await waitFor(() => h.intake.getStats().pending === 0);
    expect(h.deleted).toHaveLength(0);

    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 300, "delete"));
    await h.intake.idle();

    expect(h.deleted).toEqual([DELETION]);
    await h.intake.stop();
  });

  it("acts on a delete that arrives while an earlier delete of the same record is being verified", async () => {
    const h = await harness();
    const real = h.deps.fetchRecordProof;
    const asked = gate();
    const answer = gate();
    let calls = 0;
    h.deps.fetchRecordProof = async (pds, path) => {
      calls += 1;
      if (calls > 1) return real(pds, path);
      // The PDS reads the repo now; its answer is slow to arrive.
      const proof = await real(pds, path);
      asked.open();
      await answer.opened;
      return proof;
    };

    // Deleted and written back before the delete's hint is looked at, so the
    // answer to it says the record is there.
    await h.repo.remove("r1");
    await h.repo.create("r1", h.repo.body);
    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await asked.opened;
    h.push(commitFrame(h.hint, T0 + 200));
    // Deleted again while that answer is still on its way. Same record, same
    // key as the hint in hand: not a replay of it.
    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 300, "delete"));
    answer.open();

    await waitFor(() => h.intake.getStats().pending === 0);
    expect(h.deleted).toEqual([DELETION]);
    expect(h.dispatched).toHaveLength(0);
    await h.intake.stop();
    expect(h.cursors.at(-1)).toBe(T0 + 300);
  });

  it("finishes a retry before it verifies a newer hint for the same record", async () => {
    // The delete's retry holds a proof that the record is gone. The record is
    // then written back. If the write's hint were verified alongside the
    // retry, the retry's older answer could land last and remove a record
    // its repo holds, with no later event to put it back.
    const h = await harness({ retryDelaysMs: [20] });
    const order: string[] = [];
    h.out.on(null, async () => {
      order.push("indexed");
    });
    h.out.onDelete(null, async () => {
      order.push("removed");
    });
    await h.repo.remove("r1");
    const real = h.deps.fetchRecordProof;
    const retryAsked = gate();
    const retryAnswer = gate();
    let calls = 0;
    h.deps.fetchRecordProof = async (pds, path) => {
      calls += 1;
      if (calls === 1) throw new Error("getRecord 503");
      if (calls > 2) return real(pds, path);
      const proof = await real(pds, path);
      retryAsked.open();
      await retryAnswer.opened;
      return proof;
    };

    h.push(commitFrame(h.hint, T0 + 100, "delete"));
    await retryAsked.opened;
    await h.repo.create("r1", h.repo.body);
    h.push(commitFrame(h.hint, T0 + 200));
    // Every chance for the write's hint to run, if it were going to.
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(calls).toBe(2);
    expect(order).toEqual([]);

    retryAnswer.open();
    await waitFor(() => h.intake.getStats().pending === 0);
    // The index ends on what the repo holds.
    expect(order).toEqual(["removed", "indexed"]);
    await h.intake.stop();
  });

  // A hint is remembered once it is settled, so that a reconnect's replay of
  // it is not fetched twice. The next tests are about a hint that is
  // identical to one heard before and is not a replay of it: skipped, it
  // would leave the index on something its repo no longer holds, with no
  // later event to put that right.

  /** What an index fed by this firehose holds: for each record, the CID
   *  last indexed, until the record is removed. */
  function indexFedBy(out: Firehose): Map<string, string> {
    const held = new Map<string, string>();
    out.on(null, async (rec) => {
      held.set(rec.uri, rec.cid);
    });
    out.onDelete(null, async (del) => {
      held.delete(del.uri);
    });
    return held;
  }

  it("indexes a record that is changed and then changed back to the bytes it had", async () => {
    // The same bytes have the same CID, so the third write's hint is
    // identical to the first's, and nothing was deleted in between. The
    // index holds the second version by then and has to go back.
    const h = await harness();
    const index = indexFedBy(h.out);
    const first = h.hint.cid;
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();
    expect(index.get(URI)).toBe(first);

    await h.repo.update("r1", { ...h.repo.body, model: "changed" });
    const second = await h.repo.cidOf("r1");
    h.push(commitFrame({ ...h.hint, cid: second }, T0 + 200, "update"));
    await h.intake.idle();
    expect(index.get(URI)).toBe(second);

    await h.repo.update("r1", h.repo.body);
    expect(await h.repo.cidOf("r1")).toBe(first);
    h.push(commitFrame(h.hint, T0 + 300, "update"));
    await h.intake.idle();

    expect(index.get(URI)).toBe(first);
    expect(h.dispatched.map((r) => r.cid)).toEqual([first, second, first]);
    await h.intake.stop();
  });

  it("indexes a change back that is heard while the change before it is still being verified", async () => {
    // Why a remembered hint is forgotten when another hint for its record
    // arrives, not when that one settles. The second version's answer is on
    // its way when the record goes back to the first. If the first were
    // still remembered, the third hint would be skipped, the second
    // version's answer would land, and the index would stay on it.
    const h = await harness();
    const index = indexFedBy(h.out);
    const first = h.hint.cid;
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();

    await h.repo.update("r1", { ...h.repo.body, model: "changed" });
    const second = await h.repo.cidOf("r1");
    const real = h.deps.fetchRecordProof;
    const asked = gate();
    const answer = gate();
    let calls = 0;
    h.deps.fetchRecordProof = async (pds, path) => {
      calls += 1;
      if (calls > 1) return real(pds, path);
      // The PDS reads the repo now; its answer is slow to arrive.
      const proof = await real(pds, path);
      asked.open();
      await answer.opened;
      return proof;
    };
    h.push(commitFrame({ ...h.hint, cid: second }, T0 + 200, "update"));
    await asked.opened;
    await h.repo.update("r1", h.repo.body);
    h.push(commitFrame(h.hint, T0 + 300, "update"));
    answer.open();

    await waitFor(() => h.intake.getStats().pending === 0);
    expect(h.dispatched.map((r) => r.cid)).toEqual([first, second, first]);
    expect(index.get(URI)).toBe(first);
    await h.intake.stop();
    expect(h.cursors.at(-1)).toBe(T0 + 300);
  });

  it("asks again about both writes of a record when a reconnect replays both, and ends on what the repo holds", async () => {
    // One hint is remembered for each record: the newest. A rewind that
    // reaches back past it replays the older write too, which is then the
    // newest thing heard and is not known to be a replay. So both are asked
    // about again. That costs two requests and cannot put the index back:
    // the repo no longer holds the older version, so its hint indexes
    // nothing.
    const h = await harness();
    const index = indexFedBy(h.out);
    const first = h.hint.cid;
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();
    await h.repo.update("r1", { ...h.repo.body, model: "changed" });
    const second = await h.repo.cidOf("r1");
    const update = commitFrame({ ...h.hint, cid: second }, T0 + 200, "update");
    h.push(update);
    await h.intake.idle();
    expect(h.deps.fetches).toBe(2);

    // A rewind that reaches the newer write only: nothing is asked.
    h.push(update);
    await h.intake.idle();
    expect(h.deps.fetches).toBe(2);

    // A rewind that reaches both.
    h.push(commitFrame(h.hint, T0 + 100));
    h.push(update);
    await h.intake.idle();

    expect(h.deps.fetches).toBe(4);
    expect(h.skipped).toEqual([`superseded ${URI}`]);
    expect(h.dispatched.map((r) => r.cid)).toEqual([first, second, second]);
    expect(index.get(URI)).toBe(second);

    // And the newer write is the one remembered again.
    h.push(update);
    await h.intake.idle();
    expect(h.deps.fetches).toBe(4);
    await h.intake.stop();
  });

  it("acts on a real delete after a delete hint the author's repo contradicted", async () => {
    // The first delete hint is false: the record is in the signed repo, so
    // nothing is removed. No write follows it. The real delete then carries
    // the same key, and must not be taken for a replay of the false one.
    const h = await harness();
    const index = indexFedBy(h.out);
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();
    h.push(commitFrame(h.hint, T0 + 200, "delete"));
    await h.intake.idle();
    expect(h.intake.getStats()).toMatchObject({ deleted: 0, superseded: 1 });
    expect(index.get(URI)).toBe(h.hint.cid);

    await h.repo.remove("r1");
    h.push(commitFrame(h.hint, T0 + 300, "delete"));
    await h.intake.idle();

    expect(h.deleted).toEqual([DELETION]);
    expect(index.has(URI)).toBe(false);
    await h.intake.stop();
  });

  it("indexes a write whose hint the author's repo contradicted the first time", async () => {
    // A hint for a version the repo has already replaced indexes nothing.
    // The repo then goes back to that version, and the hint for the version
    // in between was never heard. The same hint arrives again, and this time
    // it is true.
    const h = await harness();
    const index = indexFedBy(h.out);
    const first = h.hint.cid;
    await h.repo.update("r1", { ...h.repo.body, model: "changed" });
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();
    expect(h.intake.getStats()).toMatchObject({ verified: 0, superseded: 1 });
    expect(index.has(URI)).toBe(false);

    await h.repo.update("r1", h.repo.body);
    h.push(commitFrame(h.hint, T0 + 300, "update"));
    await h.intake.idle();

    expect(index.get(URI)).toBe(first);
    await h.intake.stop();
  });

  it("asks again about a replayed hint the author's repo contradicted, and still changes nothing", async () => {
    // What not remembering a contradicted hint costs: one more request each
    // time it is replayed.
    const h = await harness();
    const index = indexFedBy(h.out);
    h.push(commitFrame(h.hint, T0 + 100));
    await h.intake.idle();
    h.push(commitFrame(h.hint, T0 + 200, "delete"));
    await h.intake.idle();
    h.push(commitFrame(h.hint, T0 + 200, "delete"));
    await h.intake.idle();

    expect(h.deps.fetches).toBe(3);
    expect(h.deleted).toHaveLength(0);
    expect(index.get(URI)).toBe(h.hint.cid);
    await h.intake.stop();
  });

  it("reconnects to the next instance, resuming from the safe cursor", async () => {
    const h = await harness();
    h.push(JSON.stringify({ did: DID, time_us: T0 + 7_000_000, kind: "identity" }));
    h.sockets.conns[0]!.handlers.onClose("closed code=1006");

    await waitFor(() => h.sockets.conns.length === 2, 5_000);
    const url = new URL(h.sockets.conns[1]!.url);
    expect(url.host).toBe("b.example");
    expect(url.searchParams.get("cursor")).toBe(String(T0 + 7_000_000 - 5_000_000));
    expect(h.sockets.conns[0]!.closed).toBe(true);
    await h.intake.stop();
  });
});
