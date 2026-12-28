// Tests for account standing.
//
// An `#account` event is an unsigned hint on both transports. The rule under
// test: nothing in the index changes on an event's word; the account's own
// PDS is asked, and its answer alone decides. The end-to-end tests at the
// bottom drive each intake with a real event (a WebSocket frame through
// @atproto/sync for the relay, a Jetstream text frame for Jetstream) into a
// real store.

import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Duplex } from "node:stream";

import { Secp256k1Keypair } from "@atproto/crypto";
import { BlockMap, MemoryBlockstore, Repo, WriteOpAction, getRecords } from "@atproto/repo";
import { Firehose } from "@cocore/sdk";
import { describe, expect, it, vi } from "vitest";

import { Store } from "../store.ts";
import {
  AccountFollower,
  fetchAccountStanding,
  repoStatusFetcher,
  standingFromRepoStatus,
  type AccountStatusDeps,
  type RepoStatusAnswer,
} from "./account-status.ts";
import { Indexer } from "./index.ts";
import {
  JetstreamIntake,
  parseJetstreamEvent,
  type IntakeDeps,
  type SocketFactory,
  type SocketHandlers,
} from "./jetstream-intake.ts";
import { RelayFirehose } from "./relay-firehose.ts";

const ALICE = "did:plc:alice000000000000000000";
const BOB = "did:plc:bob00000000000000000000";
const RECEIPT = "dev.cocore.compute.receipt";
const PROFILE = "dev.cocore.account.profile";
const PDS = "https://pds.example.com";

function newStore(): Store {
  return new Store(join(mkdtempSync(join(tmpdir(), "cocore-accounts-")), "appview.db"));
}

function put(store: Store, repo: string, collection: string, rkey: string, body: object = {}) {
  const uri = `at://${repo}/${collection}/${rkey}`;
  store.upsert({ uri, cid: `cid-${rkey}`, collection, repo, rkey, body });
  return uri;
}

function setAsideCount(store: Store, repo: string): number {
  const row = store.db
    .prepare(`SELECT COUNT(*) AS n FROM records_set_aside WHERE repo = ?`)
    .get(repo) as { n: number };
  return row.n;
}

const ok = (did: string, active: boolean, status?: string): RepoStatusAnswer => ({
  httpStatus: 200,
  body: { did, active, ...(status ? { status } : {}) },
});
const xrpcError = (error: string, httpStatus = 400): RepoStatusAnswer => ({
  httpStatus,
  body: { error, message: `${error}: test` },
});

/** A PDS whose answer per account the test sets. An account with no entry
 *  is active. A function entry is called each time, so it can throw. */
function fakePds(initial: Record<string, RepoStatusAnswer | (() => RepoStatusAnswer)> = {}) {
  const answers = new Map(Object.entries(initial));
  const asked: string[] = [];
  const deps: AccountStatusDeps = {
    resolvePds: async () => PDS,
    fetchRepoStatus: async (_pds, did) => {
      asked.push(did);
      const answer = answers.get(did) ?? ok(did, true);
      return typeof answer === "function" ? answer() : answer;
    },
  };
  return { deps, asked, answers };
}

function follower(store: Store, deps: AccountStatusDeps, opts: { retryDelaysMs?: number[] } = {}) {
  const lines: string[] = [];
  const f = new AccountFollower({
    store,
    deps,
    retryDelaysMs: opts.retryDelaysMs ?? [],
    recheckMs: 0,
    log: (line) => lines.push(line),
  });
  return { follower: f, lines };
}

// ------------------------------------------------------------- standing ----

describe("standingFromRepoStatus", () => {
  it("reads an active account", () => {
    expect(standingFromRepoStatus(ALICE, ok(ALICE, true))).toEqual({ kind: "active" });
  });

  it("reads the three statuses a PDS can undo as inactive", () => {
    for (const status of ["takendown", "suspended", "deactivated"]) {
      expect(standingFromRepoStatus(ALICE, ok(ALICE, false, status)), status).toEqual({
        kind: "inactive",
        status,
      });
    }
  });

  it("reads `deleted` and `RepoNotFound` as deleted", () => {
    expect(standingFromRepoStatus(ALICE, ok(ALICE, false, "deleted"))).toEqual({
      kind: "deleted",
    });
    // What a reference PDS answers once the account row is gone.
    expect(standingFromRepoStatus(ALICE, xrpcError("RepoNotFound"))).toEqual({ kind: "deleted" });
  });

  it("reads the error names some PDSes use in place of a status body", () => {
    expect(standingFromRepoStatus(ALICE, xrpcError("RepoTakendown"))).toEqual({
      kind: "inactive",
      status: "takendown",
    });
    expect(standingFromRepoStatus(ALICE, xrpcError("RepoDeactivated"))).toEqual({
      kind: "inactive",
      status: "deactivated",
    });
    expect(standingFromRepoStatus(ALICE, xrpcError("RepoSuspended"))).toEqual({
      kind: "inactive",
      status: "suspended",
    });
  });

  it("changes nothing on an answer that does not say whether to serve the account", () => {
    const unclear: Array<[string, RepoStatusAnswer]> = [
      // Sync conditions at a host, not a verdict on the account.
      ["desynchronized", ok(ALICE, false, "desynchronized")],
      ["throttled", ok(ALICE, false, "throttled")],
      ["a status this code does not know", ok(ALICE, false, "quarantined")],
      ["inactive with no status", ok(ALICE, false)],
      ["no active field", { httpStatus: 200, body: { did: ALICE } }],
      ["active is not a boolean", { httpStatus: 200, body: { did: ALICE, active: "false" } }],
      ["about another account", ok(BOB, false, "deleted")],
      ["endpoint not implemented", { httpStatus: 404, body: null }],
      ["an unrelated error", xrpcError("InvalidRequest")],
      ["auth required", xrpcError("AuthRequired", 401)],
      ["a redirect", { httpStatus: 302, body: null }],
      ["a body that is not an object", { httpStatus: 200, body: "deleted" }],
    ];
    for (const [name, answer] of unclear) {
      expect(standingFromRepoStatus(ALICE, answer).kind, name).toBe("unclear");
    }
  });
});

describe("repoStatusFetcher", () => {
  function fetchReturning(res: Response | (() => Response)) {
    const calls: Array<{ url: string; init: RequestInit | undefined }> = [];
    const impl = (async (input: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(input), init });
      return typeof res === "function" ? res() : res;
    }) as typeof fetch;
    return { impl, calls };
  }

  it("asks the account's PDS for getRepoStatus and never follows a redirect", async () => {
    const { impl, calls } = fetchReturning(Response.json({ did: ALICE, active: true }));
    const answer = await repoStatusFetcher(impl)(PDS, ALICE);

    expect(answer).toEqual({ httpStatus: 200, body: { did: ALICE, active: true } });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe(
      `${PDS}/xrpc/com.atproto.sync.getRepoStatus?did=${encodeURIComponent(ALICE)}`,
    );
    expect(calls[0]?.init?.redirect).toBe("manual");
  });

  it("passes a 400 RepoNotFound through as an answer", async () => {
    const { impl } = fetchReturning(
      Response.json({ error: "RepoNotFound", message: "Could not find repo" }, { status: 400 }),
    );
    const answer = await repoStatusFetcher(impl)(PDS, ALICE);
    expect(standingFromRepoStatus(ALICE, answer)).toEqual({ kind: "deleted" });
  });

  it("throws on 429 and 5xx, which may succeed later", async () => {
    for (const status of [429, 500, 502, 503]) {
      const { impl } = fetchReturning(() => new Response("busy", { status }));
      await expect(repoStatusFetcher(impl)(PDS, ALICE), String(status)).rejects.toThrow(
        `getRepoStatus ${status}`,
      );
    }
  });

  it("does not fetch from a PDS endpoint that is not a public https origin", async () => {
    const { impl, calls } = fetchReturning(Response.json({ did: ALICE, active: false }));
    for (const pds of ["http://pds.example.com", "https://localhost", "https://10.0.0.5"]) {
      const answer = await repoStatusFetcher(impl)(pds, ALICE);
      expect(standingFromRepoStatus(ALICE, answer).kind, pds).toBe("unclear");
    }
    expect(calls).toHaveLength(0);
  });

  it("reads an oversized or non-JSON answer as no answer", async () => {
    const huge = fetchReturning(new Response("x".repeat(200_000)));
    expect(standingFromRepoStatus(ALICE, await repoStatusFetcher(huge.impl)(PDS, ALICE)).kind).toBe(
      "unclear",
    );
    const html = fetchReturning(new Response("<html>not found</html>", { status: 404 }));
    expect(await repoStatusFetcher(html.impl)(PDS, ALICE)).toEqual({ httpStatus: 404, body: null });
  });
});

describe("fetchAccountStanding", () => {
  it("asks the PDS the DID document names", async () => {
    const seen: string[] = [];
    const deps: AccountStatusDeps = {
      resolvePds: async (did) => `https://pds-of-${did.slice(-3)}.example.com`,
      fetchRepoStatus: async (pds, did) => {
        seen.push(pds);
        return ok(did, false, "takendown");
      },
    };
    expect(await fetchAccountStanding(deps, ALICE)).toEqual({
      kind: "inactive",
      status: "takendown",
    });
    expect(seen).toEqual(["https://pds-of-000.example.com"]);
  });

  it("lets a failed DID resolution through as a transient failure", async () => {
    const deps: AccountStatusDeps = {
      resolvePds: async () => {
        throw new Error("plc.directory timed out");
      },
      fetchRepoStatus: async () => ok(ALICE, true),
    };
    await expect(fetchAccountStanding(deps, ALICE)).rejects.toThrow("plc.directory timed out");
  });
});

// ------------------------------------------------------------- follower ----

describe("AccountFollower", () => {
  it("removes a deleted account's rows and nobody else's", async () => {
    const store = newStore();
    put(store, ALICE, PROFILE, "self");
    put(store, ALICE, RECEIPT, "r1");
    const bobProfile = put(store, BOB, PROFILE, "self");
    // In Bob's repo, naming Alice: still exists at Bob's PDS.
    const bobReceipt = put(store, BOB, RECEIPT, "r9", { requester: ALICE });
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const { follower: f, lines } = follower(store, pds.deps);

    f.hint(ALICE);
    await f.idle();

    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.get(bobProfile)).not.toBeNull();
    expect(store.get(bobReceipt)).not.toBeNull();
    expect(store.pendingAccountChecks()).toEqual([]);
    expect(f.getStats()).toMatchObject({ hints: 1, purged: 1, pending: 0, inactiveAccounts: 0 });
    expect(lines.join("\n")).toContain(`${ALICE} is deleted at its PDS; 2 rows removed`);
    store.db.close();
  });

  it("removes them when the PDS answers with a `deleted` status body too", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const { follower: f } = follower(store, fakePds({ [ALICE]: ok(ALICE, false, "deleted") }).deps);

    f.hint(ALICE);
    await f.idle();

    expect(store.tracksRepo(ALICE)).toBe(false);
    store.db.close();
  });

  it("changes nothing when the PDS says the account is active, whatever the event said", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const { follower: f, lines } = follower(store, pds.deps);

    f.hint(ALICE);
    await f.idle();

    expect(pds.asked).toEqual([ALICE]);
    expect(store.get(uri)).not.toBeNull();
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(f.getStats()).toMatchObject({ hints: 1, active: 1, purged: 0, setAside: 0 });
    expect(lines).toEqual([]);
    store.db.close();
  });

  it("does not ask any PDS about an account the index holds nothing for", async () => {
    const store = newStore();
    // Bob appears only inside Alice's record.
    put(store, ALICE, RECEIPT, "r1", { requester: BOB });
    const pds = fakePds({ [BOB]: xrpcError("RepoNotFound") });
    const { follower: f } = follower(store, pds.deps);

    f.hint(BOB);
    f.hint("did:plc:stranger0000000000000000");
    await f.idle();

    expect(pds.asked).toEqual([]);
    expect(store.pendingAccountChecks()).toEqual([]);
    expect(f.getStats().hints).toBe(0);
    store.db.close();
  });

  it("sets an inactive account's rows aside and restores them when it is active again", async () => {
    for (const status of ["deactivated", "suspended", "takendown"]) {
      const store = newStore();
      const profile = put(store, ALICE, PROFILE, "self", { handle: "alice.test" });
      const receipt = put(store, ALICE, RECEIPT, "r1");
      const bob = put(store, BOB, RECEIPT, "r1");
      const pds = fakePds({ [ALICE]: ok(ALICE, false, status) });
      const { follower: f, lines } = follower(store, pds.deps);

      f.hint(ALICE);
      await f.idle();

      expect(store.get(profile), status).toBeNull();
      expect(store.get(receipt), status).toBeNull();
      expect(store.getProfile(ALICE), status).toBeNull();
      expect(store.listByCollection(RECEIPT).map((r) => r.uri)).toEqual([bob]);
      expect(setAsideCount(store, ALICE)).toBe(2);
      expect(store.inactiveStatus(ALICE)).toBe(status);
      expect(f.getStats()).toMatchObject({ setAside: 1, inactiveAccounts: 1 });
      expect(lines.join("\n")).toContain(`${ALICE} is ${status} at its PDS; 2 rows set aside`);

      pds.answers.set(ALICE, ok(ALICE, true));
      f.hint(ALICE);
      await f.idle();

      expect(store.get(profile), status).not.toBeNull();
      expect(store.get(receipt), status).not.toBeNull();
      expect(store.inactiveStatus(ALICE)).toBeNull();
      expect(setAsideCount(store, ALICE)).toBe(0);
      expect(f.getStats()).toMatchObject({ restored: 1, inactiveAccounts: 0 });

      // Its new records are indexed like anyone's again.
      const next = put(store, ALICE, RECEIPT, "r2");
      expect(store.get(next), status).not.toBeNull();
      store.db.close();
    }
  });

  it("purges rows that were set aside when the account is later deleted", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    const { follower: f } = follower(store, pds.deps);
    f.hint(ALICE);
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(1);

    pds.answers.set(ALICE, xrpcError("RepoNotFound"));
    f.hint(ALICE);
    await f.idle();

    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(store.tracksRepo(ALICE)).toBe(false);
    store.db.close();
  });

  it("leaves the index alone on an answer that gives no usable status", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "desynchronized") });
    const { follower: f, lines } = follower(store, pds.deps);

    f.hint(ALICE);
    await f.idle();

    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(f.getStats().unclear).toBe(1);
    expect(store.pendingAccountChecks()).toEqual([]);
    expect(lines.join("\n")).toContain("no usable status");
    store.db.close();
  });

  it("works through a large account in batches", async () => {
    const store = newStore();
    for (let i = 0; i < 25; i++) put(store, ALICE, RECEIPT, `r${i}`);
    put(store, BOB, RECEIPT, "r0");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "takendown") });
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      batchRows: 4,
      recheckMs: 0,
      log: () => {},
    });

    f.hint(ALICE);
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(25);

    pds.answers.set(ALICE, ok(ALICE, true));
    f.hint(ALICE);
    await f.idle();
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.listByCollection(RECEIPT, 100)).toHaveLength(26);

    pds.answers.set(ALICE, xrpcError("RepoNotFound"));
    f.hint(ALICE);
    await f.idle();
    expect(store.listByCollection(RECEIPT, 100).map((r) => r.repo)).toEqual([BOB]);
    store.db.close();
  });

  it("retries an unreachable PDS and acts once it answers", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    let failures = 2;
    const pds = fakePds({
      [ALICE]: () => {
        if (failures-- > 0) throw new Error("getRepoStatus 503 from pds.example.com");
        return xrpcError("RepoNotFound");
      },
    });
    const { follower: f } = follower(store, pds.deps, { retryDelaysMs: [1, 1, 1] });

    f.hint(ALICE);
    await f.idle();
    // Still owed while it waits on the retry.
    expect(store.pendingAccountChecks()).toEqual([ALICE]);
    expect(store.tracksRepo(ALICE)).toBe(true);

    await vi.waitFor(() => expect(store.tracksRepo(ALICE)).toBe(false));
    expect(pds.asked).toHaveLength(3);
    expect(f.getStats()).toMatchObject({ retried: 2, purged: 1, dropped: 0 });
    expect(store.pendingAccountChecks()).toEqual([]);
    store.db.close();
  });

  it("gives up after the retry budget and leaves the rows as they are", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({
      [ALICE]: () => {
        throw new Error("connect ECONNREFUSED");
      },
    });
    const { follower: f, lines } = follower(store, pds.deps, { retryDelaysMs: [1, 1] });

    f.hint(ALICE);
    await vi.waitFor(() => expect(f.getStats().dropped).toBe(1));

    expect(pds.asked).toHaveLength(3);
    expect(store.get(uri)).not.toBeNull();
    expect(store.pendingAccountChecks()).toEqual([]);
    expect(lines.join("\n")).toContain(`giving up on the status of ${ALICE} after 3 attempts`);
    store.db.close();
  });

  it("a second event during a check leads to one more look, so the latest answer wins", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    let release: (answer: RepoStatusAnswer) => void = () => {};
    const first = new Promise<RepoStatusAnswer>((resolve) => {
      release = resolve;
    });
    let calls = 0;
    const deps: AccountStatusDeps = {
      resolvePds: async () => PDS,
      fetchRepoStatus: async (_pds, did) => {
        calls += 1;
        // The first answer was already on its way when the account came back.
        return calls === 1 ? first : ok(did, true);
      },
    };
    const { follower: f } = follower(store, deps);

    f.hint(ALICE);
    await vi.waitFor(() => expect(calls).toBe(1));
    f.hint(ALICE);
    release(ok(ALICE, false, "deactivated"));
    await f.idle();

    expect(calls).toBe(2);
    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(store.pendingAccountChecks()).toEqual([]);
    store.db.close();
  });

  it("picks up a check that a previous run left unfinished", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cocore-accounts-")), "appview.db");
    const before = new Store(path);
    put(before, ALICE, RECEIPT, "r1");
    const unreachable = fakePds({
      [ALICE]: () => {
        throw new Error("timeout");
      },
    });
    const first = follower(before, unreachable.deps, { retryDelaysMs: [60_000] }).follower;
    first.hint(ALICE);
    await first.idle();
    // The process stops while the check waits on its retry.
    await first.stop();
    expect(before.pendingAccountChecks()).toEqual([ALICE]);
    before.db.close();

    const after = new Store(path);
    const second = follower(after, fakePds({ [ALICE]: xrpcError("RepoNotFound") }).deps).follower;
    second.start();
    await second.idle();

    expect(after.tracksRepo(ALICE)).toBe(false);
    expect(after.pendingAccountChecks()).toEqual([]);
    await second.stop();
    after.db.close();
  });

  it("a check still waiting on its PDS at stop changes nothing and stays queued", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    let answer: (a: RepoStatusAnswer) => void = () => {};
    const deps: AccountStatusDeps = {
      resolvePds: async () => PDS,
      fetchRepoStatus: () => new Promise((resolve) => (answer = resolve)),
    };
    const { follower: f } = follower(store, deps);
    f.hint(ALICE);
    await new Promise((resolve) => setImmediate(resolve));

    const stopped = f.stop();
    answer(xrpcError("RepoNotFound"));
    await stopped;

    expect(store.get(uri)).not.toBeNull();
    expect(store.pendingAccountChecks()).toEqual([ALICE]);
    store.db.close();
  });

  it("a failure while finishing one check does not stop the checks after it", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const bob = put(store, BOB, RECEIPT, "r1");
    const pds = fakePds({ [BOB]: xrpcError("RepoNotFound") });
    const { follower: f, lines } = follower(store, pds.deps);
    const clear = store.clearAccountCheck.bind(store);
    let failed = false;
    store.clearAccountCheck = (did) => {
      if (!failed) {
        failed = true;
        throw new Error("database is locked");
      }
      clear(did);
    };

    f.hint(ALICE);
    f.hint(BOB);
    await f.idle();

    expect(pds.asked).toEqual([ALICE, BOB]);
    expect(store.get(bob)).toBeNull();
    expect(lines.join("\n")).toContain("database is locked");
    // Alice's check was not marked finished, so the next start repeats it.
    expect(store.pendingAccountChecks()).toEqual([ALICE]);
    store.db.close();
  });

  it("ignores hints once stopped", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const { follower: f } = follower(store, pds.deps);
    await f.stop();

    f.hint(ALICE);
    await f.idle();

    expect(pds.asked).toEqual([]);
    expect(store.tracksRepo(ALICE)).toBe(true);
    store.db.close();
  });

  it("a record from a set-aside account prompts a new look, which can bring it back", async () => {
    const store = newStore();
    const firehose = new Firehose();
    new Indexer(store).subscribe(firehose);
    const old = put(store, ALICE, PROFILE, "self", { handle: "alice.test" });
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    let clock = 1_000_000;
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      recheckMs: 0,
      log: () => {},
      now: () => clock,
    });
    f.subscribe(firehose);
    f.hint(ALICE);
    await f.idle();
    expect(pds.asked).toHaveLength(1);

    const incoming = (rkey: string) => ({
      uri: `at://${ALICE}/${PROFILE}/${rkey}`,
      cid: `cid-${rkey}`,
      collection: PROFILE as never,
      repo: ALICE,
      rkey,
      body: { handle: "alice.test", displayName: rkey },
    });

    // A burst right after the check (a replay): set aside, no new request.
    await firehose.dispatch(incoming("a"));
    await firehose.dispatch(incoming("b"));
    await f.idle();
    expect(pds.asked).toHaveLength(1);
    expect(store.get(`at://${ALICE}/${PROFILE}/a`)).toBeNull();
    expect(setAsideCount(store, ALICE)).toBe(3);

    // Later, still inactive: one more request, still set aside.
    clock += 61_000;
    await firehose.dispatch(incoming("c"));
    await f.idle();
    expect(pds.asked).toHaveLength(2);
    expect(store.get(`at://${ALICE}/${PROFILE}/c`)).toBeNull();

    // The account came back and the event saying so never arrived. Its next
    // record is what gets it looked at again.
    pds.answers.set(ALICE, ok(ALICE, true));
    clock += 61_000;
    await firehose.dispatch(incoming("d"));
    await f.idle();

    expect(pds.asked).toHaveLength(3);
    expect(store.inactiveStatus(ALICE)).toBeNull();
    for (const uri of [old, ...["a", "b", "c", "d"].map((k) => `at://${ALICE}/${PROFILE}/${k}`)]) {
      expect(store.get(uri), uri).not.toBeNull();
    }
    store.db.close();
  });

  it("a replay for a set-aside account whose PDS is not answering costs one request, not one per record", async () => {
    const store = newStore();
    const firehose = new Firehose();
    new Indexer(store).subscribe(firehose);
    put(store, ALICE, PROFILE, "self");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    let clock = 1_000_000;
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      retryDelaysMs: [60_000],
      recheckMs: 0,
      log: () => {},
      now: () => clock,
    });
    f.subscribe(firehose);
    f.hint(ALICE);
    await f.idle();

    pds.answers.set(ALICE, () => {
      throw new Error("connect ECONNREFUSED");
    });
    clock += 61_000;
    for (const rkey of ["a", "b", "c", "d"]) {
      await firehose.dispatch({
        uri: `at://${ALICE}/${PROFILE}/${rkey}`,
        cid: `cid-${rkey}`,
        collection: PROFILE as never,
        repo: ALICE,
        rkey,
        body: {},
      });
      await f.idle();
    }

    expect(pds.asked).toHaveLength(2);
    expect(setAsideCount(store, ALICE)).toBe(5);
    await f.stop();
    store.db.close();
  });

  it.each([
    ["comes back", "restoreRows", ok(ALICE, true)],
    ["is deleted", "purgeRepoRows", xrpcError("RepoNotFound")],
  ] as const)(
    "a record that lands just as a set-aside account %s is served, not stranded",
    async (_what, lastStep, answer) => {
      const store = newStore();
      put(store, ALICE, RECEIPT, "r1");
      const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
      const { follower: f } = follower(store, pds.deps);
      f.hint(ALICE);
      await f.idle();

      // A record indexed in the first microtask after the batch that found
      // nothing left: the earliest another writer can run.
      const step = store[lastStep].bind(store);
      let late = "";
      store[lastStep] = (did, limit) => {
        const n = step(did, limit);
        if (n === 0) queueMicrotask(() => (late = put(store, ALICE, RECEIPT, "late")));
        return n;
      };
      pds.answers.set(ALICE, answer);
      f.hint(ALICE);
      await f.idle();

      expect(store.inactiveStatus(ALICE)).toBeNull();
      expect(store.get(late)).not.toBeNull();
      expect(setAsideCount(store, ALICE)).toBe(0);
      store.db.close();
    },
  );

  it("the periodic re-check restores an account whose return was never announced", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    put(store, BOB, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "suspended") });
    const { follower: f } = follower(store, pds.deps);
    f.hint(ALICE);
    await f.idle();

    pds.answers.set(ALICE, ok(ALICE, true));
    f.recheckInactive();
    await f.idle();

    // Only the set-aside account was asked about again.
    expect(pds.asked).toEqual([ALICE, ALICE]);
    expect(store.get(uri)).not.toBeNull();
    store.db.close();
  });
});

// ---------------------------------------------------------------- sweep ----

/** A follower for sweep tests: no pause between accounts, no timers. */
function sweeper(
  store: Store,
  deps: AccountStatusDeps,
  opts: { retryDelaysMs?: number[]; sweepEveryMs?: number; now?: () => number } = {},
) {
  const lines: string[] = [];
  const f = new AccountFollower({
    store,
    deps,
    retryDelaysMs: opts.retryDelaysMs ?? [],
    recheckMs: 0,
    sweepGapMs: 0,
    ...(opts.sweepEveryMs !== undefined ? { sweepEveryMs: opts.sweepEveryMs } : {}),
    ...(opts.now ? { now: opts.now } : {}),
    log: (line) => lines.push(line),
  });
  return { follower: f, lines };
}

/** A PDS that holds its answer about one account until `release()`. */
function gatedPds(held: string, answers: Record<string, RepoStatusAnswer> = {}) {
  const asked: string[] = [];
  let release: () => void = () => {};
  const gate = new Promise<void>((resolve) => (release = resolve));
  const deps: AccountStatusDeps = {
    resolvePds: async () => PDS,
    fetchRepoStatus: async (_pds, did) => {
      asked.push(did);
      if (did === held) await gate;
      return answers[did] ?? ok(did, true);
    },
  };
  return { deps, asked, release };
}

const tick = () => new Promise((resolve) => setImmediate(resolve));

describe("AccountFollower sweep", () => {
  it("stops serving an account that was deleted with no event ever sent, and removes it on a second look", async () => {
    const store = newStore();
    const aliceRows = [put(store, ALICE, PROFILE, "self"), put(store, ALICE, RECEIPT, "r1")];
    const bobRow = put(store, BOB, RECEIPT, "r1", { requester: ALICE });
    const bobBefore = store.get(bobRow);
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const { follower: f, lines } = sweeper(store, pds.deps);

    expect(await f.sweep()).toBe(2);

    // Not served from the first answer on. Not deleted on that answer alone.
    for (const uri of aliceRows) expect(store.get(uri), uri).toBeNull();
    expect(store.inactiveStatus(ALICE)).toBe("deleted");
    expect(setAsideCount(store, ALICE)).toBe(2);
    expect(lines.join("\n")).toContain("until a second look agrees");
    expect(store.get(bobRow)).toEqual(bobBefore);

    // The re-check of set-aside accounts is the second look.
    f.recheckInactive();
    await f.idle();

    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.get(bobRow)).toEqual(bobBefore);
    expect(pds.asked).toEqual([ALICE, BOB, ALICE]);
    store.db.close();
  });

  it("a wrong `RepoNotFound` on a sweep costs nothing once the PDS answers properly again", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const { follower: f } = sweeper(store, pds.deps);
    await f.sweep();
    expect(store.get(uri)).toBeNull();

    pds.answers.set(ALICE, ok(ALICE, true));
    f.recheckInactive();
    await f.idle();

    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    store.db.close();
  });

  it("sets aside an account it finds deactivated, suspended or taken down", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const bob = put(store, BOB, RECEIPT, "r1");
    const { follower: f } = sweeper(
      store,
      fakePds({ [ALICE]: ok(ALICE, false, "takendown") }).deps,
    );

    await f.sweep();

    expect(store.get(uri)).toBeNull();
    expect(store.inactiveStatus(ALICE)).toBe("takendown");
    expect(store.get(bob)).not.toBeNull();
    store.db.close();
  });

  it("asks about every served account once, however many rows each has", async () => {
    const store = newStore();
    const dids = Array.from({ length: 450 }, (_, i) => `did:plc:acct${String(i).padStart(4, "0")}`);
    for (const did of dids) put(store, did, PROFILE, "self");
    for (let i = 0; i < 30; i++) put(store, dids[7] as string, RECEIPT, `r${i}`);
    // An account whose rows are already set aside is not part of a sweep.
    store.markRepoInactive(dids[3] as string, "deactivated");
    store.setAsideRows(dids[3] as string, 10);
    const pds = fakePds();
    const { follower: f, lines } = sweeper(store, pds.deps);

    expect(await f.sweep()).toBe(449);

    expect(pds.asked).toEqual(dids.filter((_, i) => i !== 3));
    expect(f.getStats().sweep).toMatchObject({ running: false, completed: 1, asked: 449 });
    expect(f.getStats().sweep.lastFinishedAt).not.toBeNull();
    expect(lines.at(-1)).toContain("sweep asked about 449 accounts");
    store.db.close();
  });

  it("tries an unreachable PDS once, leaves that account's rows, and goes on to the others", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    put(store, BOB, RECEIPT, "r1");
    const pds = fakePds({
      [ALICE]: () => {
        throw new Error("connect ETIMEDOUT");
      },
      [BOB]: ok(BOB, false, "deactivated"),
    });
    // A retry budget is configured, and a sweep does not use it.
    const { follower: f, lines } = sweeper(store, pds.deps, { retryDelaysMs: [1, 1, 1] });

    expect(await f.sweep()).toBe(2);
    await new Promise((resolve) => setTimeout(resolve, 20));
    await f.idle();

    expect(pds.asked).toEqual([ALICE, BOB]);
    expect(store.get(uri)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(store.inactiveStatus(BOB)).toBe("deactivated");
    expect(f.getStats()).toMatchObject({ dropped: 1, retried: 0, pending: 0 });
    expect(lines.join("\n")).toContain(`sweep could not ask about ${ALICE}`);
    expect(store.pendingAccountChecks()).toEqual([]);
    store.db.close();
  });

  it("an account event that arrives during a sweep waits behind one request, and acts as an event", async () => {
    const store = newStore();
    const [a, b, c] = ["did:plc:aaa", "did:plc:bbb", "did:plc:ccc"];
    for (const did of [a, b, c]) put(store, did, RECEIPT, "r1");
    const pds = gatedPds(a, { [c]: xrpcError("RepoNotFound") });
    const { follower: f } = sweeper(store, pds.deps);

    const sweeping = f.sweep();
    await tick();
    expect(pds.asked).toEqual([a]);
    f.hint(c);
    pds.release();

    // The sweep asked about two accounts. The third was gone by its turn.
    expect(await sweeping).toBe(2);
    expect(pds.asked).toEqual([a, c, b]);
    // Announced by an event, so removed on the first answer.
    expect(store.tracksRepo(c)).toBe(false);
    store.db.close();
  });

  it("an event about the account a sweep is asking about makes that check an announced one", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = gatedPds(ALICE, { [ALICE]: xrpcError("RepoNotFound") });
    const { follower: f } = sweeper(store, pds.deps);

    const sweeping = f.sweep();
    await tick();
    f.hint(ALICE);
    pds.release();
    await sweeping;
    await f.idle();

    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(store.pendingAccountChecks()).toEqual([]);
    store.db.close();
  });

  it("stop ends a sweep before its next account and leaves it to be run again", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const bob = put(store, BOB, RECEIPT, "r1");
    const pds = gatedPds(ALICE, {
      [ALICE]: xrpcError("RepoNotFound"),
      [BOB]: xrpcError("RepoNotFound"),
    });
    const { follower: f } = sweeper(store, pds.deps);

    const sweeping = f.sweep();
    await tick();
    const stopping = f.stop();
    pds.release();
    await stopping;

    expect(await sweeping).toBe(1);
    expect(pds.asked).toEqual([ALICE]);
    expect(store.tracksRepo(ALICE)).toBe(true);
    expect(store.get(bob)).not.toBeNull();
    expect(f.getStats().sweep).toMatchObject({ completed: 0, lastFinishedAt: null });
    store.db.close();
  });

  it("is due once per interval, and a restart does not start another", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "cocore-accounts-")), "appview.db");
    const HOUR = 60 * 60 * 1000;
    let clock = 1_800_000_000_000;
    const now = () => clock;
    const pds = fakePds();
    const before = new Store(path);
    put(before, ALICE, RECEIPT, "r1");
    const first = sweeper(before, pds.deps, { sweepEveryMs: 24 * HOUR, now }).follower;

    // Never swept: due.
    first.sweepIfDue();
    expect(first.getStats().sweep.running).toBe(true);
    await first.sweep();
    expect(pds.asked).toEqual([ALICE]);

    // Swept an hour ago: not due.
    clock += HOUR;
    first.sweepIfDue();
    expect(first.getStats().sweep.running).toBe(false);
    await first.stop();
    before.db.close();

    // A new process, 23 hours after the sweep: still not due.
    clock += 22 * HOUR;
    const after = new Store(path);
    const second = sweeper(after, pds.deps, { sweepEveryMs: 24 * HOUR, now }).follower;
    second.sweepIfDue();
    expect(second.getStats().sweep.running).toBe(false);
    expect(second.getStats().sweep.lastFinishedAt).toBe(new Date(1_800_000_000_000).toISOString());

    // A day after: due again.
    clock += HOUR;
    second.sweepIfDue();
    expect(second.getStats().sweep.running).toBe(true);
    await second.sweep();
    expect(pds.asked).toEqual([ALICE, ALICE]);
    after.db.close();
  });

  it("never sweeps on a schedule unless an interval is set", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const { follower: f } = sweeper(store, pds.deps);

    f.start();
    f.sweepIfDue();
    await tick();

    expect(f.getStats().sweep.running).toBe(false);
    expect(pds.asked).toEqual([]);
    await f.stop();
    store.db.close();
  });

  it("start() runs a due sweep after the delay", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const f = new AccountFollower({
      store,
      deps: pds.deps,
      recheckMs: 0,
      sweepEveryMs: 60 * 60 * 1000,
      sweepDelayMs: 5,
      sweepGapMs: 0,
      log: () => {},
    });

    f.start();
    expect(pds.asked).toEqual([]);
    await new Promise((resolve) => setTimeout(resolve, 60));

    expect(pds.asked).toEqual([ALICE]);
    expect(f.getStats().sweep.completed).toBe(1);
    await f.stop();
    store.db.close();
  });
});

// ---------------------------------------------- through the relay intake ---

/** A WebSocket server, just enough of one to hand @atproto/sync the frames
 *  of a `subscribeRepos` stream. Each frame is two DAG-CBOR values: a header
 *  and a body. */
async function cbor(value: Record<string, unknown>): Promise<Uint8Array> {
  const blocks = new BlockMap();
  const cid = await blocks.add(value as never);
  const bytes = blocks.get(cid);
  if (!bytes) throw new Error("no bytes");
  return bytes;
}

async function accountFrame(body: {
  seq: number;
  did: string;
  active: boolean;
  status?: string;
}): Promise<Buffer> {
  const header = await cbor({ op: 1, t: "#account" });
  const payload = await cbor({ time: "2026-12-28T22:11:00.173Z", ...body });
  return Buffer.concat([header, payload]);
}

async function fakeRelay() {
  const sockets = new Set<Duplex>();
  const server = createServer();
  server.on("upgrade", (req: IncomingMessage, socket: Duplex) => {
    const accept = createHash("sha1")
      .update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    );
    socket.on("error", () => {});
    socket.on("close", () => sockets.delete(socket));
    sockets.add(socket);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `ws://127.0.0.1:${port}`,
    connected: () => sockets.size,
    /** One unmasked binary frame to every client. */
    send: (payload: Buffer) => {
      if (payload.length >= 126) throw new Error("test frame too long");
      const frame = Buffer.concat([Buffer.from([0x82, payload.length]), payload]);
      for (const socket of sockets) socket.write(frame);
    },
    close: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function relayHarness(store: Store, deps: AccountStatusDeps) {
  const server = await fakeRelay();
  const { follower: f } = follower(store, deps);
  const seen: string[] = [];
  const relay = new RelayFirehose({
    service: server.url,
    out: new Firehose(),
    unauthenticatedCommits: true,
    onAccount: (did) => {
      seen.push(did);
      f.hint(did);
    },
  });
  relay.start();
  await vi.waitFor(() => expect(server.connected()).toBe(1));
  return {
    server,
    follower: f,
    seen,
    stop: async () => {
      await relay.stop();
      await server.close();
    },
  };
}

describe("an account event from the relay", () => {
  it("removes a deleted account's rows and nobody else's", async () => {
    const store = newStore();
    put(store, ALICE, PROFILE, "self");
    put(store, ALICE, RECEIPT, "r1");
    const bob = put(store, BOB, RECEIPT, "r1", { requester: ALICE });
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const h = await relayHarness(store, pds.deps);
    try {
      h.server.send(await accountFrame({ seq: 1, did: ALICE, active: false, status: "deleted" }));
      await vi.waitFor(() => expect(h.seen).toEqual([ALICE]));
      await h.follower.idle();

      expect(store.tracksRepo(ALICE)).toBe(false);
      expect(store.get(bob)).not.toBeNull();
      expect(pds.asked).toEqual([ALICE]);
    } finally {
      await h.stop();
      store.db.close();
    }
  });

  it("removes nothing when the account's own PDS still serves it", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    // The relay says taken down; that is the relay's own copy. The PDS
    // (the default answer here) says active.
    const pds = fakePds();
    const h = await relayHarness(store, pds.deps);
    try {
      h.server.send(await accountFrame({ seq: 1, did: ALICE, active: false, status: "takendown" }));
      h.server.send(await accountFrame({ seq: 2, did: ALICE, active: false, status: "deleted" }));
      await vi.waitFor(() => expect(h.seen).toHaveLength(2));
      await h.follower.idle();

      expect(store.get(uri)).not.toBeNull();
      expect(store.inactiveStatus(ALICE)).toBeNull();
    } finally {
      await h.stop();
      store.db.close();
    }
  });

  it("an account that comes back is served again and its new records are indexed", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: ok(ALICE, false, "deactivated") });
    const h = await relayHarness(store, pds.deps);
    try {
      h.server.send(
        await accountFrame({ seq: 1, did: ALICE, active: false, status: "deactivated" }),
      );
      await vi.waitFor(() => expect(store.get(uri)).toBeNull());
      await h.follower.idle();

      pds.answers.set(ALICE, ok(ALICE, true));
      h.server.send(await accountFrame({ seq: 2, did: ALICE, active: true }));
      await vi.waitFor(() => expect(store.get(uri)).not.toBeNull());
      await h.follower.idle();

      expect(store.get(put(store, ALICE, RECEIPT, "r2"))).not.toBeNull();
    } finally {
      await h.stop();
      store.db.close();
    }
  });
});

// ------------------------------------------ through the Jetstream intake ---

const T0 = 1_800_000_000_000_000;

/** An account frame with the fields the public instances send (captured
 *  2026-12-28). */
function jetstreamAccountFrame(did: string, active: boolean, status?: string, timeUs = T0): string {
  return JSON.stringify({
    did,
    time_us: timeUs,
    cursor: 30504482754,
    kind: "account",
    account: {
      active,
      did,
      seq: 36951953448,
      ...(status ? { status } : {}),
      time: "2026-12-28T22:11:00.173Z",
    },
  });
}

function fakeSockets() {
  const conns: { url: string; handlers: SocketHandlers }[] = [];
  const connect: SocketFactory = (url, handlers) => {
    conns.push({ url, handlers });
    return { close: () => {} };
  };
  return { conns, connect };
}

const noRecords: IntakeDeps = {
  resolveIdentity: async () => {
    throw new Error("no record hints expected");
  },
  fetchRecordProof: async () => null,
};

async function jetstreamHarness(
  store: Store,
  deps: AccountStatusDeps,
  opts: { shadow?: boolean; intakeDeps?: IntakeDeps } = {},
) {
  const sockets = fakeSockets();
  const firehose = new Firehose();
  new Indexer(store).subscribe(firehose);
  const { follower: f } = follower(store, deps);
  f.subscribe(firehose);
  const intake = new JetstreamIntake({
    services: ["wss://jetstream.test/subscribe"],
    connect: sockets.connect,
    deps: opts.intakeDeps ?? noRecords,
    initialCursor: T0,
    ...(opts.shadow ? {} : { out: firehose, onAccount: (did: string) => f.hint(did) }),
  });
  intake.start();
  await vi.waitFor(() => expect(sockets.conns).toHaveLength(1));
  const send = (frame: string) => sockets.conns[0]?.handlers.onMessage(frame);
  return { intake, follower: f, send };
}

describe("parseJetstreamEvent: account events", () => {
  it("keeps the DID and nothing the event claims about the account", () => {
    expect(parseJetstreamEvent(jetstreamAccountFrame(ALICE, false, "deleted", 77))).toEqual({
      kind: "account",
      timeUs: 77,
      did: ALICE,
    });
    expect(parseJetstreamEvent(jetstreamAccountFrame(ALICE, true, undefined, 78))).toEqual({
      kind: "account",
      timeUs: 78,
      did: ALICE,
    });
  });

  it("treats an account event with no DID as any other event", () => {
    expect(parseJetstreamEvent(JSON.stringify({ kind: "account", time_us: 5 }))).toEqual({
      kind: "other",
      timeUs: 5,
    });
  });
});

describe("an account event from Jetstream", () => {
  it("removes a deleted account's rows and nobody else's", async () => {
    const store = newStore();
    put(store, ALICE, PROFILE, "self");
    put(store, ALICE, RECEIPT, "r1");
    const bob = put(store, BOB, RECEIPT, "r1", { requester: ALICE });
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const h = await jetstreamHarness(store, pds.deps);

    h.send(jetstreamAccountFrame(ALICE, false, "deleted"));
    await h.follower.idle();

    expect(store.tracksRepo(ALICE)).toBe(false);
    expect(store.get(bob)).not.toBeNull();
    // The cursor moved past the event: the check is kept in the store.
    expect(h.intake.getStats().cursorUs).toBe(T0);
    await h.intake.stop();
    store.db.close();
  });

  it("a forged account event removes nothing", async () => {
    const store = newStore();
    const profile = put(store, ALICE, PROFILE, "self");
    const receipt = put(store, ALICE, RECEIPT, "r1");
    // The account is alive and well at its PDS (the default answer).
    const pds = fakePds();
    const h = await jetstreamHarness(store, pds.deps);

    h.send(jetstreamAccountFrame(ALICE, false, "deleted", T0 + 1));
    h.send(jetstreamAccountFrame(ALICE, false, "takendown", T0 + 2));
    h.send(jetstreamAccountFrame(ALICE, false, "deactivated", T0 + 3));
    await h.follower.idle();

    expect(store.get(profile)).not.toBeNull();
    expect(store.get(receipt)).not.toBeNull();
    expect(store.inactiveStatus(ALICE)).toBeNull();
    expect(setAsideCount(store, ALICE)).toBe(0);
    expect(pds.asked.length).toBeGreaterThanOrEqual(1);
    expect(h.follower.getStats()).toMatchObject({ purged: 0, setAside: 0 });
    await h.intake.stop();
    store.db.close();
  });

  it("the account events of the rest of the network cost no request", async () => {
    const store = newStore();
    put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds();
    const h = await jetstreamHarness(store, pds.deps);

    for (let i = 0; i < 50; i++) {
      h.send(
        jetstreamAccountFrame(
          `did:plc:stranger${String(i).padStart(16, "0")}`,
          false,
          "deleted",
          T0 + i,
        ),
      );
    }
    await h.follower.idle();

    expect(pds.asked).toEqual([]);
    expect(h.follower.getStats().hints).toBe(0);
    await h.intake.stop();
    store.db.close();
  });

  it("does nothing in shadow mode", async () => {
    const store = newStore();
    const uri = put(store, ALICE, RECEIPT, "r1");
    const pds = fakePds({ [ALICE]: xrpcError("RepoNotFound") });
    const h = await jetstreamHarness(store, pds.deps, { shadow: true });

    h.send(jetstreamAccountFrame(ALICE, false, "deleted"));
    await h.follower.idle();

    expect(pds.asked).toEqual([]);
    expect(store.get(uri)).not.toBeNull();
    await h.intake.stop();
    store.db.close();
  });

  it("a reactivated account's records are indexed again, through a real proof", async () => {
    // A real signed repo, so the record hint after reactivation goes through
    // the same proof check as in production.
    const keypair = await Secp256k1Keypair.create();
    const storage = new MemoryBlockstore();
    const body = (n: number) => ({
      $type: RECEIPT,
      job: { uri: `at://${BOB}/dev.cocore.compute.job/${n}`, cid: "jcid" },
      requester: BOB,
      model: "m",
      inputCommitment: "a".repeat(64),
      outputCommitment: "b".repeat(64),
      tokens: { in: n, out: n },
      startedAt: "2026-05-07T12:00:00Z",
      completedAt: "2026-05-07T12:00:03Z",
      price: { amount: 50, currency: "USD" },
      attestation: { uri: `at://${ALICE}/dev.cocore.compute.attestation/1`, cid: "acid" },
      enclaveSignature: "sig",
    });
    let repo = await Repo.create(storage, ALICE, keypair, [
      { action: WriteOpAction.Create, collection: RECEIPT, rkey: "r1", record: body(1) },
    ]);
    const cidOf = async (rkey: string) => (await repo.data.get(`${RECEIPT}/${rkey}`))?.toString();
    const proofOf = async (rkey: string) => {
      const parts: Uint8Array[] = [];
      for await (const chunk of getRecords(storage, repo.cid, [{ collection: RECEIPT, rkey }])) {
        parts.push(chunk);
      }
      return Buffer.concat(parts);
    };
    let accountActive = true;
    const intakeDeps: IntakeDeps = {
      resolveIdentity: async () => ({ pds: PDS, signingKey: keypair.did() }),
      // A PDS serves no record of an inactive account.
      fetchRecordProof: async (_pds, hint) => (accountActive ? proofOf(hint.rkey) : null),
    };
    const recordFrame = async (rkey: string, timeUs: number) =>
      JSON.stringify({
        did: ALICE,
        time_us: timeUs,
        kind: "commit",
        commit: {
          rev: "3k",
          operation: "create",
          collection: RECEIPT,
          rkey,
          cid: await cidOf(rkey),
        },
      });

    const store = newStore();
    const pds = fakePds();
    const h = await jetstreamHarness(store, pds.deps, { intakeDeps });
    const r1 = `at://${ALICE}/${RECEIPT}/r1`;
    const r2 = `at://${ALICE}/${RECEIPT}/r2`;

    h.send(await recordFrame("r1", T0 + 1));
    await h.intake.idle();
    expect(store.get(r1)).not.toBeNull();

    // Deactivated at its PDS: nothing of it is served.
    accountActive = false;
    pds.answers.set(ALICE, ok(ALICE, false, "deactivated"));
    h.send(jetstreamAccountFrame(ALICE, false, "deactivated", T0 + 2));
    await h.follower.idle();
    expect(store.get(r1)).toBeNull();
    expect(store.listByCollection(RECEIPT)).toEqual([]);

    // Active again: the old record is back, and a new one is indexed.
    accountActive = true;
    pds.answers.set(ALICE, ok(ALICE, true));
    h.send(jetstreamAccountFrame(ALICE, true, undefined, T0 + 3));
    await h.follower.idle();
    expect(store.get(r1)).not.toBeNull();

    repo = await repo.applyWrites(
      { action: WriteOpAction.Create, collection: RECEIPT, rkey: "r2", record: body(2) },
      keypair,
    );
    h.send(await recordFrame("r2", T0 + 4));
    await h.intake.idle();

    expect(store.get(r2)?.cid).toBe(await cidOf("r2"));
    expect(
      store
        .listByCollection(RECEIPT)
        .map((r) => r.uri)
        .sort(),
    ).toEqual([r1, r2]);
    await h.intake.stop();
    store.db.close();
  });
});
