import { describe, expect, it, vi } from "vitest";
import { Secp256k1Keypair } from "@atproto/crypto";
import { MemoryBlockstore, Repo, WriteOpAction, getRecords } from "@atproto/repo";
import { HttpRouter } from "@effect/platform";
import { metrics } from "@cocore/o11y";
import { Effect, Metric } from "effect";

import { AccountStore } from "../operational/account-store.ts";
import type { AppviewOAuthClient } from "../auth/oauth-client.ts";
import { withAppviewServer } from "../api/http-app.ts";
import { Indexer } from "../indexer/index.ts";
import type { IntakeDeps, RecordPath } from "../indexer/jetstream-intake.ts";
import { WriteConfirmer } from "../indexer/write-confirm.ts";
import { Store } from "../store.ts";
import {
  buildInternalPdsRouter,
  buildPdsRouter,
  buildProxyAliasRouter,
  followWritten,
  type WriteIndex,
} from "./write.ts";

const ALICE = "did:plc:alice";
const INTERNAL_SECRET = "test-internal-secret";

/** A fake OAuth client whose restored session echoes the repo call it
 *  received, so tests can assert what would have hit the PDS. `restore`
 *  returns null for `nullFor` DIDs (simulates an expired session). */
type PdsReply = { status: number; body: unknown };

function fakeOauth(
  opts: {
    reply?: (path: string, payload: unknown) => PdsReply | Promise<PdsReply>;
    nullFor?: Set<string>;
  } = {},
): AppviewOAuthClient {
  const reply =
    opts.reply ??
    ((path, payload) => {
      const p = payload as { collection?: string; rkey?: string };
      if (path.endsWith("createRecord")) {
        return {
          status: 200,
          body: {
            uri: `at://${ALICE}/${p.collection}/rk`,
            cid: "bafycid",
            commit: { cid: "c", rev: "r" },
          },
        };
      }
      if (path.endsWith("putRecord")) {
        return {
          status: 200,
          body: { uri: `at://${ALICE}/${p.collection}/${p.rkey}`, cid: "bafycid" },
        };
      }
      return { status: 200, body: {} };
    });
  return {
    restore: async (did: string) => {
      if (opts.nullFor?.has(did)) throw new Error("no session");
      return {
        handle: async (path: string, init: { body?: string }) => {
          const payload = init.body ? JSON.parse(init.body) : {};
          const { status, body } = await reply(path, payload);
          return new Response(JSON.stringify(body), {
            status,
            headers: { "content-type": "application/json" },
          });
        },
      };
    },
  } as unknown as AppviewOAuthClient;
}

/** Build an in-memory AccountStore + router and hand the running server's
 *  base URL (and the minted bearer secret) to `fn`. The server is torn
 *  down when `fn` resolves. */
async function withServer(
  oauth: AppviewOAuthClient | undefined,
  fn: (base: string, secret: string) => Promise<void>,
  index?: WriteIndex,
  indexWaitMs?: number,
): Promise<void> {
  const accounts = new AccountStore(":memory:");
  const { secret } = accounts.createKey({ did: ALICE, name: "agent" });
  const ctx = {
    accounts,
    oauth: oauth ?? fakeOauth(),
    ...(index ? { index } : {}),
    ...(indexWaitMs === undefined ? {} : { indexWaitMs }),
  };
  const proxyAlias = buildProxyAliasRouter(ctx);
  const router = HttpRouter.empty.pipe(
    HttpRouter.concat(buildPdsRouter(ctx)),
    HttpRouter.concat(buildInternalPdsRouter(ctx, INTERNAL_SECRET)),
    // Mirror server.ts: the deprecated proxy alias is served bare and under /api.
    HttpRouter.concat(proxyAlias),
    HttpRouter.concat(proxyAlias.pipe(HttpRouter.prefixAll("/api"))),
  );
  await withAppviewServer(router, (base) => fn(base, secret));
}

function post(base: string, path: string, secret: string | null, body: unknown): Promise<Response> {
  return fetch(`${base}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(secret ? { authorization: `Bearer ${secret}` } : {}),
    },
    body: JSON.stringify(body),
  });
}

describe("/pds/* write endpoints", () => {
  it("createRecord writes via the session and returns uri/cid/commit", async () => {
    await withServer(undefined, async (base, secret) => {
      const r = await post(base, "/pds/createRecord", secret, {
        collection: "dev.cocore.compute.receipt",
        record: { foo: 1 },
      });
      expect(r.status).toBe(200);
      expect((await r.json()) as unknown).toMatchObject({ cid: "bafycid", commit: { rev: "r" } });
    });
  });

  it("putRecord requires an rkey and echoes it back", async () => {
    await withServer(undefined, async (base, secret) => {
      const ok = await post(base, "/pds/putRecord", secret, {
        collection: "dev.cocore.compute.provider",
        rkey: "self",
        record: { a: 1 },
      });
      expect(((await ok.json()) as { uri: string }).uri).toContain("/self");

      const noRkey = await post(base, "/pds/putRecord", secret, {
        collection: "dev.cocore.compute.provider",
        record: {},
      });
      expect(noRkey.status).toBe(400);
    });
  });

  it("deleteRecord returns the uri", async () => {
    await withServer(undefined, async (base, secret) => {
      const r = await post(base, "/pds/deleteRecord", secret, {
        collection: "dev.cocore.account.profile",
        rkey: "self",
      });
      expect(r.status).toBe(200);
      expect(((await r.json()) as { uri: string }).uri).toBe(
        `at://${ALICE}/dev.cocore.account.profile/self`,
      );
    });
  });

  it("401s without a valid bearer key", async () => {
    await withServer(undefined, async (base) => {
      expect((await post(base, "/pds/createRecord", null, {})).status).toBe(401);
      expect((await post(base, "/pds/createRecord", "cocore-bogus", {})).status).toBe(401);
    });
  });

  it("401s when the OAuth session can't be restored", async () => {
    await withServer(fakeOauth({ nullFor: new Set([ALICE]) }), async (base, secret) => {
      const r = await post(base, "/pds/createRecord", secret, {
        collection: "dev.cocore.compute.job",
        record: {},
      });
      expect(r.status).toBe(401);
    });
  });

  it("400s a collection outside dev.cocore.*", async () => {
    await withServer(undefined, async (base, secret) => {
      const r = await post(base, "/pds/createRecord", secret, {
        collection: "app.bsky.feed.post",
        record: {},
      });
      expect(r.status).toBe(400);
    });
  });

  it("405s on the wrong method", async () => {
    await withServer(undefined, async (base) => {
      expect((await fetch(`${base}/pds/createRecord`)).status).toBe(405);
    });
  });
});

describe("deprecated dev.cocore.proxy.* aliases", () => {
  // These are the exact paths older agents (apiBase → AppView) still POST to;
  // they were 404ing before the alias was mounted. Same auth + cores as /pds/*.
  it("putRecord works at /api/xrpc/dev.cocore.proxy.putRecord (the live 404 path)", async () => {
    await withServer(undefined, async (base, secret) => {
      const r = await post(base, "/api/xrpc/dev.cocore.proxy.putRecord", secret, {
        collection: "dev.cocore.compute.provider",
        rkey: "self",
        record: { a: 1 },
      });
      expect(r.status).toBe(200);
      expect(((await r.json()) as { uri: string }).uri).toContain("/self");
    });
  });

  it("createRecord + deleteRecord are served under the proxy alias", async () => {
    await withServer(undefined, async (base, secret) => {
      const created = await post(base, "/api/xrpc/dev.cocore.proxy.createRecord", secret, {
        collection: "dev.cocore.compute.receipt",
        record: { foo: 1 },
      });
      expect(created.status).toBe(200);

      const deleted = await post(base, "/api/xrpc/dev.cocore.proxy.deleteRecord", secret, {
        collection: "dev.cocore.account.profile",
        rkey: "self",
      });
      expect(deleted.status).toBe(200);
    });
  });

  it("still enforces bearer auth on the alias", async () => {
    await withServer(undefined, async (base) => {
      const r = await post(base, "/api/xrpc/dev.cocore.proxy.putRecord", null, {
        collection: "dev.cocore.compute.provider",
        rkey: "self",
        record: {},
      });
      expect(r.status).toBe(401);
    });
  });
});

describe("/internal/pds/* (trusted-DID write)", () => {
  function ipost(base: string, path: string, secret: string | null, b: unknown): Promise<Response> {
    return fetch(`${base}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(secret ? { "x-cocore-internal-secret": secret } : {}),
      },
      body: JSON.stringify(b),
    });
  }

  it("writes with the secret + an asserted did", async () => {
    await withServer(undefined, async (base) => {
      const r = await ipost(base, "/internal/pds/createRecord", INTERNAL_SECRET, {
        did: ALICE,
        collection: "dev.cocore.compute.receipt",
        record: { x: 1 },
      });
      expect(r.status).toBe(200);
      expect((await r.json()) as unknown).toMatchObject({ cid: "bafycid" });
    });
  });

  it("403 without the internal secret", async () => {
    await withServer(undefined, async (base) => {
      const r = await ipost(base, "/internal/pds/createRecord", null, {
        did: ALICE,
        collection: "dev.cocore.compute.job",
        record: {},
      });
      expect(r.status).toBe(403);
    });
  });

  it("400 without an asserted did", async () => {
    await withServer(undefined, async (base) => {
      const r = await ipost(base, "/internal/pds/createRecord", INTERNAL_SECRET, {
        collection: "dev.cocore.compute.job",
        record: {},
      });
      expect(r.status).toBe(400);
    });
  });

  it("401 when the session can't restore", async () => {
    await withServer(fakeOauth({ nullFor: new Set([ALICE]) }), async (base) => {
      const r = await ipost(base, "/internal/pds/createRecord", INTERNAL_SECRET, {
        did: ALICE,
        collection: "dev.cocore.compute.job",
        record: {},
      });
      expect(r.status).toBe(401);
    });
  });
});

// graze-social/cocore#257: callers (the provider agent, the console's
// dispatch forward, the exchange) send records without `$type`. The
// reference PDS fills it in; a strictly-validating PDS rejects the write.
// The proxy must stamp `$type` = collection on every write it relays.
describe("$type framing (strict PDS)", () => {
  /** A PDS that, like a strictly-validating one, refuses a record whose
   *  `$type` is missing or doesn't name the collection. */
  function strictPds(seen: { path: string; record: Record<string, unknown> }[]) {
    return fakeOauth({
      reply: (path, payload) => {
        const p = payload as { collection: string; rkey?: string; record: Record<string, unknown> };
        seen.push({ path, record: p.record });
        if (p.record["$type"] !== p.collection) {
          return {
            status: 400,
            body: {
              error: "InvalidRecord",
              message: "Record missing required $type field",
            },
          };
        }
        return {
          status: 200,
          body: { uri: `at://${ALICE}/${p.collection}/${p.rkey ?? "rk"}`, cid: "bafycid" },
        };
      },
    });
  }

  it("stamps $type on createRecord / putRecord across every route", async () => {
    const seen: { path: string; record: Record<string, unknown> }[] = [];
    await withServer(strictPds(seen), async (base, secret) => {
      const writes: [string, Record<string, string>, unknown][] = [
        [
          "/pds/createRecord",
          { authorization: `Bearer ${secret}` },
          {
            collection: "dev.cocore.compute.paymentAuthorization",
            record: { scope: "singleJob" },
          },
        ],
        [
          "/pds/putRecord",
          { authorization: `Bearer ${secret}` },
          {
            collection: "dev.cocore.compute.provider",
            rkey: "self",
            record: { a: 1 },
          },
        ],
        [
          "/xrpc/dev.cocore.proxy.createRecord",
          { authorization: `Bearer ${secret}` },
          {
            collection: "dev.cocore.compute.receipt",
            record: { x: 1 },
          },
        ],
        [
          "/internal/pds/createRecord",
          { "x-cocore-internal-secret": INTERNAL_SECRET },
          {
            did: ALICE,
            collection: "dev.cocore.compute.job",
            record: { model: "m" },
          },
        ],
      ];
      for (const [path, headers, body] of writes) {
        const r = await fetch(`${base}${path}`, {
          method: "POST",
          headers: { "content-type": "application/json", ...headers },
          body: JSON.stringify(body),
        });
        expect(r.status, `${path}: ${await r.clone().text()}`).toBe(200);
      }
    });
    expect(seen.map((s) => s.record["$type"])).toEqual([
      "dev.cocore.compute.paymentAuthorization",
      "dev.cocore.compute.provider",
      "dev.cocore.compute.receipt",
      "dev.cocore.compute.job",
    ]);
  });

  it("leaves a caller-supplied $type untouched", async () => {
    const seen: { path: string; record: Record<string, unknown> }[] = [];
    await withServer(strictPds(seen), async (base, secret) => {
      const r = await post(base, "/pds/createRecord", secret, {
        collection: "dev.cocore.compute.termsAcceptance",
        record: { $type: "dev.cocore.compute.termsAcceptance", sig: "s" },
      });
      expect(r.status).toBe(200);
    });
    expect(seen[0]!.record).toEqual({ $type: "dev.cocore.compute.termsAcceptance", sig: "s" });
  });
});

// A write made through these routes has to show in the AppView's own index
// by the time the write answers. The routes used to ask the bridge to do
// that over HTTP with no credentials; the bridge has refused such calls
// since it began requiring the internal API key, and nothing else removed a
// deleted record's row, so it stayed in the index for good (seen on
// production 2026-12-28: a record deleted through `/api/pds/deleteRecord`
// was gone from its PDS and still served by `verifySettlement`).
//
// What the index follows is the caller's repo, not the PDS's answer. So
// these tests put a REAL signed repo behind the fake PDS and let the index
// read proofs from it, exactly as it reads them from a PDS in production.
describe("the index follows the write path", () => {
  const PROFILE = "dev.cocore.account.profile";
  const PROFILE_URI = `at://${ALICE}/${PROFILE}/self`;

  async function collect(chunks: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    for await (const chunk of chunks) parts.push(chunk);
    const out = new Uint8Array(parts.reduce((n, part) => n + part.byteLength, 0));
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.byteLength;
    }
    return out;
  }

  /** Alice's signed repo, the PDS routes that write to it, the proofs it
   *  serves, and an index that follows it. `answer` lets a test have the PDS
   *  say something other than what it did. */
  async function world(
    opts: {
      answer?: (path: string, payload: unknown, honest: PdsReply) => PdsReply | Promise<PdsReply>;
    } = {},
  ) {
    const keypair = await Secp256k1Keypair.create();
    const storage = new MemoryBlockstore();
    let repo = await Repo.create(storage, ALICE, keypair, []);
    const cidAt = async (collection: string, rkey: string) =>
      (await repo.data.get(`${collection}/${rkey}`))?.toString() ?? null;
    const put = async (collection: string, rkey: string, record: Record<string, unknown>) => {
      const action = (await cidAt(collection, rkey)) ? WriteOpAction.Update : WriteOpAction.Create;
      repo = await repo.applyWrites({ action, collection, rkey, record }, keypair);
      return (await cidAt(collection, rkey))!;
    };
    const remove = async (collection: string, rkey: string) => {
      repo = await repo.applyWrites({ action: WriteOpAction.Delete, collection, rkey }, keypair);
    };

    /** The PDS doing what it was asked. */
    const honest = async (path: string, payload: unknown): Promise<PdsReply> => {
      const p = payload as { collection: string; rkey?: string; record?: Record<string, unknown> };
      if (path.endsWith("deleteRecord")) {
        if (!(await cidAt(p.collection, p.rkey!))) {
          return {
            status: 400,
            body: { error: "InvalidRequest", message: "Could not locate record" },
          };
        }
        await remove(p.collection, p.rkey!);
        return { status: 200, body: {} };
      }
      const rkey = p.rkey ?? "rk";
      const cid = await put(p.collection, rkey, p.record!);
      return {
        status: 200,
        body: { uri: `at://${ALICE}/${p.collection}/${rkey}`, cid, commit: { cid: "c", rev: "r" } },
      };
    };
    const oauth = fakeOauth({
      reply: async (path, payload) => {
        const done = await honest(path, payload);
        return opts.answer ? opts.answer(path, payload, done) : done;
      },
    });

    const deps: IntakeDeps & { fetches: number } = {
      fetches: 0,
      resolveIdentity: async () => ({ pds: "https://pds.example.com", signingKey: keypair.did() }),
      fetchRecordProof: async (_pds: string, path: RecordPath) => {
        deps.fetches += 1;
        return collect(
          getRecords(storage, repo.cid, [{ collection: path.collection, rkey: path.rkey }]),
        );
      },
    };
    const store = new Store(":memory:");
    const indexer = new Indexer(store);
    // Retries a millisecond apart: a test of a PDS that stays down should
    // not take the seconds production allows it.
    const index = new WriteConfirmer(indexer, store, deps, { retryDelaysMs: [1, 1] });
    return { put, remove, cidAt, oauth, deps, store, indexer, index };
  }

  /** A world where Alice's profile is in her repo and in the index. */
  async function worldWithProfile(opts: Parameters<typeof world>[0] = {}) {
    const w = await world(opts);
    const record = { $type: PROFILE, displayName: "Alice" };
    const cid = await w.put(PROFILE, "self", record);
    w.indexer.ingest({
      uri: PROFILE_URI,
      cid,
      collection: PROFILE,
      repo: ALICE,
      rkey: "self",
      record,
    });
    expect(w.store.get(PROFILE_URI)).not.toBeNull();
    return w;
  }

  /** How each delete route is called: the bearer route, the deprecated alias
   *  of it, and the internal route the console forwards to. */
  const deleteRoutes: [string, (secret: string) => Record<string, string>, object][] = [
    ["/pds/deleteRecord", (secret) => ({ authorization: `Bearer ${secret}` }), {}],
    [
      "/api/xrpc/dev.cocore.proxy.deleteRecord",
      (secret) => ({ authorization: `Bearer ${secret}` }),
      {},
    ],
    [
      "/internal/pds/deleteRecord",
      () => ({ "x-cocore-internal-secret": INTERNAL_SECRET }),
      { did: ALICE },
    ],
  ];

  function deleteProfile(
    base: string,
    path: string,
    headers: Record<string, string>,
    extra: object = {},
  ): Promise<Response> {
    return fetch(`${base}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({ collection: PROFILE, rkey: "self", ...extra }),
    });
  }

  const notFollowed = async () =>
    (await Effect.runPromise(Metric.value(metrics.mirrorFailed))).count as number;

  it.each(deleteRoutes)(
    "a record deleted through %s is gone from the index when the delete answers",
    async (path, headers, extra) => {
      const w = await worldWithProfile();
      await withServer(
        w.oauth,
        async (base, secret) => {
          const r = await deleteProfile(base, path, headers(secret), extra);
          expect(r.status).toBe(200);
          // No waiting: the row is gone before the response is.
          expect(w.store.get(PROFILE_URI)).toBeNull();
        },
        w.index,
      );
    },
  );

  it("drops the row when the PDS says the record is already gone and the repo proves it", async () => {
    const w = await worldWithProfile();
    // Deleted somewhere else; the index has not heard.
    await w.remove(PROFILE, "self");
    await withServer(
      w.oauth,
      async (base, secret) => {
        const r = await deleteProfile(base, "/pds/deleteRecord", {
          authorization: `Bearer ${secret}`,
        });
        expect((await r.json()) as unknown).toMatchObject({ alreadyGone: true });
        expect(w.store.get(PROFILE_URI)).toBeNull();
      },
      w.index,
    );
  });

  // "Not found" is an answer anything on the way can give: a proxy in front
  // of the PDS, a PDS that is restarting, a route that moved. None of them
  // says the record is gone.
  it.each([
    ["a bare 404", 404, { error: "NotFound" }],
    ["a proxy's 404 page", 404, "<html>404 page not found</html>"],
    ["a 400 that says something else was not found", 400, { message: "Repo not found" }],
  ])("keeps the row on %s while the repo still holds the record", async (_what, status, body) => {
    const w = await worldWithProfile();
    const unreached = fakeOauth({ reply: () => ({ status, body }) });
    await withServer(
      unreached,
      async (base, secret) => {
        const r = await deleteProfile(base, "/pds/deleteRecord", {
          authorization: `Bearer ${secret}`,
        });
        // What the caller is told is unchanged: its dedup loop moves on.
        expect((await r.json()) as unknown).toMatchObject({ alreadyGone: true });
        expect(w.store.get(PROFILE_URI)).not.toBeNull();
      },
      w.index,
    );
  });

  it("keeps the row when a swap fails: the repo holds another version of the record", async () => {
    const w = await worldWithProfile();
    const pds = fakeOauth({
      reply: () => ({
        status: 400,
        body: { error: "InvalidSwap", message: "Record was at bafynewer" },
      }),
    });
    await withServer(
      pds,
      async (base, secret) => {
        const r = await deleteProfile(
          base,
          "/pds/deleteRecord",
          { authorization: `Bearer ${secret}` },
          { swapRecord: "bafyold" },
        );
        // The caller is still told the version it named is gone.
        expect((await r.json()) as unknown).toMatchObject({ alreadyGone: true });
        expect(w.store.get(PROFILE_URI)).not.toBeNull();
        // Nothing was even asked of the repo: there is no deletion to prove.
        expect(w.deps.fetches).toBe(0);
      },
      w.index,
    );
  });

  it("keeps the row when the PDS refuses the delete", async () => {
    const w = await worldWithProfile();
    const pds = fakeOauth({
      reply: () => ({ status: 500, body: { error: "InternalServerError" } }),
    });
    await withServer(
      pds,
      async (base, secret) => {
        const r = await deleteProfile(base, "/pds/deleteRecord", {
          authorization: `Bearer ${secret}`,
        });
        expect(r.status).toBe(502);
        expect(w.store.get(PROFILE_URI)).not.toBeNull();
        expect(w.deps.fetches).toBe(0);
      },
      w.index,
    );
  });

  it("indexes a created or replaced record when the write answers", async () => {
    const w = await world();
    await withServer(
      w.oauth,
      async (base, secret) => {
        const created = await post(base, "/pds/createRecord", secret, {
          collection: PROFILE,
          record: { displayName: "Alice" },
        });
        expect(created.status).toBe(200);
        expect(w.store.get(`at://${ALICE}/${PROFILE}/rk`)).toMatchObject({
          cid: await w.cidAt(PROFILE, "rk"),
          repo: ALICE,
          rkey: "rk",
          body: { $type: PROFILE, displayName: "Alice" },
        });

        const replaced = await post(base, "/pds/putRecord", secret, {
          collection: PROFILE,
          rkey: "rk",
          record: { displayName: "Alice B." },
        });
        expect(replaced.status).toBe(200);
        expect(w.store.get(`at://${ALICE}/${PROFILE}/rk`)).toMatchObject({
          cid: await w.cidAt(PROFILE, "rk"),
          body: { displayName: "Alice B." },
        });
      },
      w.index,
    );
  });

  it("indexes what the repo holds, not what the request carried", async () => {
    const w = await world();
    await withServer(
      w.oauth,
      async (base, secret) => {
        await post(base, "/pds/createRecord", secret, {
          collection: PROFILE,
          record: { displayName: "Alice" },
        });
        // Changed again, from somewhere else, before the next read.
        await w.put(PROFILE, "rk", { $type: PROFILE, displayName: "Alice, elsewhere" });
        const replaced = await post(base, "/pds/putRecord", secret, {
          collection: PROFILE,
          rkey: "rk",
          record: { displayName: "Alice B." },
        });
        expect(replaced.status).toBe(200);
        expect(w.store.get(`at://${ALICE}/${PROFILE}/rk`)?.cid).toBe(await w.cidAt(PROFILE, "rk"));
      },
      w.index,
    );
  });

  // The PDS is whatever server the caller's DID document names. What it
  // answers is not evidence of what any repo holds.
  it("indexes nothing for a write the PDS reports and the repo does not hold", async () => {
    const w = await world();
    // A real CID, so the only thing wrong with the answer is that it is untrue.
    const cid = await w.put(PROFILE, "elsewhere", { $type: PROFILE, displayName: "x" });
    const pds = fakeOauth({
      reply: (_path, payload) => {
        const p = payload as { collection: string; rkey?: string };
        return {
          status: 200,
          body: { uri: `at://${ALICE}/${p.collection}/${p.rkey ?? "rk"}`, cid },
        };
      },
    });
    await withServer(
      pds,
      async (base, secret) => {
        const created = await post(base, "/pds/createRecord", secret, {
          collection: PROFILE,
          record: { displayName: "Never written" },
        });
        expect(created.status).toBe(200);
        expect(w.store.get(`at://${ALICE}/${PROFILE}/rk`)).toBeNull();

        const replaced = await post(base, "/pds/putRecord", secret, {
          collection: PROFILE,
          rkey: "self",
          record: { displayName: "Never written" },
        });
        expect(replaced.status).toBe(200);
        expect(w.store.get(PROFILE_URI)).toBeNull();
      },
      w.index,
    );
  });

  describe("the address of a write is not the PDS's to choose", () => {
    const OTHER = "did:plc:other";
    const OTHER_URI = `at://${OTHER}/${PROFILE}/self`;

    it.each([
      ["another account's record", OTHER_URI],
      ["another collection in the caller's repo", `at://${ALICE}/dev.cocore.compute.job/rk`],
      ["a path below a record", `at://${ALICE}/${PROFILE}/rk/extra`],
      ["no record key", `at://${ALICE}/${PROFILE}/`],
      ["nothing at all", undefined],
    ])("createRecord answered with %s touches no row", async (_what, uri) => {
      const w = await world({
        answer: (_path, _payload, honest) => ({
          status: 200,
          body: { ...(honest.body as object), uri },
        }),
      });
      w.indexer.ingest({
        uri: OTHER_URI,
        cid: "bafyother",
        collection: PROFILE,
        repo: OTHER,
        rkey: "self",
        record: { $type: PROFILE, displayName: "Someone else" },
      });
      const before = await notFollowed();
      await withServer(
        w.oauth,
        async (base, secret) => {
          const r = await post(base, "/pds/createRecord", secret, {
            collection: PROFILE,
            record: { displayName: "Alice" },
          });
          // The PDS did write something for the caller, who is told what it said.
          expect(r.status).toBe(200);
        },
        w.index,
      );
      expect(w.store.get(OTHER_URI)).toMatchObject({ cid: "bafyother", repo: OTHER });
      expect(w.store.listByCollection(PROFILE).map((row) => row.uri)).toEqual([OTHER_URI]);
      // Not one proof was asked for: there is no path of the caller's to ask about.
      expect(w.deps.fetches).toBe(0);
      await vi.waitFor(async () => expect(await notFollowed()).toBe(before + 1));
    });

    it("putRecord follows the path it was asked to write, whatever URI comes back", async () => {
      const w = await world({
        answer: (_path, _payload, honest) => ({
          status: 200,
          body: { ...(honest.body as object), uri: OTHER_URI },
        }),
      });
      await withServer(
        w.oauth,
        async (base, secret) => {
          const r = await post(base, "/pds/putRecord", secret, {
            collection: PROFILE,
            rkey: "self",
            record: { displayName: "Alice" },
          });
          expect(r.status).toBe(200);
        },
        w.index,
      );
      expect(w.store.get(OTHER_URI)).toBeNull();
      expect(w.store.get(PROFILE_URI)).toMatchObject({
        repo: ALICE,
        body: { displayName: "Alice" },
      });
    });

    it("the dispatch route's writes are held to the same rule", async () => {
      const calls: RecordPath[] = [];
      const index: WriteIndex = {
        written: async (path) => {
          calls.push(path);
        },
        deleted: async () => {},
      };
      const JOB = "dev.cocore.compute.job";
      await followWritten(index, ALICE, JOB, { uri: `at://${OTHER}/${JOB}/j1`, cid: "bafyjob" });
      await followWritten(index, ALICE, JOB, {
        uri: `at://${ALICE}/${PROFILE}/self`,
        cid: "bafyjob",
      });
      await followWritten(index, ALICE, JOB, { uri: `at://${ALICE}/${JOB}/j1` });
      expect(calls).toEqual([]);
      await followWritten(index, ALICE, JOB, { uri: `at://${ALICE}/${JOB}/j1`, cid: "bafyjob" });
      expect(calls).toEqual([{ did: ALICE, collection: JOB, rkey: "j1" }]);
    });
  });

  it("holds a written record to the same validation as the wire intake", async () => {
    const w = await world();
    const dropped = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      await withServer(
        w.oauth,
        async (base, secret) => {
          // The PDS takes it (it does not know the lexicon); the index does not.
          const r = await post(base, "/pds/createRecord", secret, {
            collection: "dev.cocore.compute.receipt",
            record: { foo: 1 },
          });
          expect(r.status).toBe(200);
          expect(w.store.get(`at://${ALICE}/dev.cocore.compute.receipt/rk`)).toBeNull();
        },
        w.index,
      );
      expect(dropped.mock.calls.flat().join(" ")).toContain("structural-invalid");
    } finally {
      dropped.mockRestore();
    }
  });

  it.each([
    [
      "throws",
      {
        written: () => {
          throw new Error("database is locked");
        },
        deleted: () => {
          throw new Error("database is locked");
        },
      } satisfies WriteIndex,
    ],
    [
      "rejects",
      {
        written: () => Promise.reject(new Error("database is locked")),
        deleted: () => Promise.reject(new Error("database is locked")),
      } satisfies WriteIndex,
    ],
  ])(
    "counts and logs a write the index could not follow (it %s), and still reports the PDS write",
    async (_how, broken) => {
      const before = await notFollowed();
      // The warning goes out through Effect's logger, which writes to console.log.
      const logged = vi.spyOn(console, "log").mockImplementation(() => {});
      try {
        await withServer(
          undefined,
          async (base, secret) => {
            const deleted = await deleteProfile(base, "/pds/deleteRecord", {
              authorization: `Bearer ${secret}`,
            });
            // The record IS gone from the PDS; the caller must hear that.
            expect(deleted.status).toBe(200);

            const created = await post(base, "/pds/createRecord", secret, {
              collection: PROFILE,
              record: { displayName: "Alice" },
            });
            expect(created.status).toBe(200);
          },
          broken,
        );
        await vi.waitFor(async () => expect(await notFollowed()).toBe(before + 2));
        await vi.waitFor(() => {
          const lines = logged.mock.calls.flat().join("\n");
          expect(lines).toContain("appview index unpublish not confirmed");
          expect(lines).toContain("appview index publish not confirmed");
          expect(lines).toContain("database is locked");
        });
      } finally {
        logged.mockRestore();
      }
    },
  );

  it("counts and logs a delete the repo would not prove, and still reports the PDS write", async () => {
    const w = await worldWithProfile();
    w.deps.fetchRecordProof = async () => {
      throw new Error("connect ETIMEDOUT");
    };
    const before = await notFollowed();
    const logged = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      await withServer(
        w.oauth,
        async (base, secret) => {
          const r = await deleteProfile(base, "/pds/deleteRecord", {
            authorization: `Bearer ${secret}`,
          });
          expect(r.status).toBe(200);
          // Unproven, so the row waits for the wire intake.
          expect(w.store.get(PROFILE_URI)).not.toBeNull();
        },
        w.index,
      );
      await vi.waitFor(async () => expect(await notFollowed()).toBe(before + 1));
      await vi.waitFor(() => {
        const lines = logged.mock.calls.flat().join("\n");
        expect(lines).toContain("appview index unpublish not confirmed");
        expect(lines).toContain("connect ETIMEDOUT");
      });
    } finally {
      logged.mockRestore();
    }
  });

  it("answers without waiting on an index that is slow to follow", async () => {
    const never: WriteIndex = {
      written: () => new Promise(() => {}),
      deleted: () => new Promise(() => {}),
    };
    await withServer(
      undefined,
      async (base, secret) => {
        const started = Date.now();
        const created = await post(base, "/pds/createRecord", secret, {
          collection: PROFILE,
          record: { displayName: "Alice" },
        });
        const deleted = await deleteProfile(base, "/pds/deleteRecord", {
          authorization: `Bearer ${secret}`,
        });
        expect(created.status).toBe(200);
        expect(deleted.status).toBe(200);
        expect(Date.now() - started).toBeLessThan(1_500);
      },
      never,
      25,
    );
  });
});
