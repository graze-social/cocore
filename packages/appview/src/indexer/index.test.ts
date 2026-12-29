import { test } from "vitest";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Firehose } from "@cocore/sdk";
import { Store } from "../store.ts";
import { Indexer } from "./index.ts";

function newStore(): Store {
  const dir = mkdtempSync(join(tmpdir(), "cocore-test-"));
  return new Store(join(dir, "appview.db"));
}

/** A lexicon-valid receipt body (ingest structurally validates — H4). */
function receiptBody(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    job: { uri: "at://did:plc:p/dev.cocore.compute.job/1", cid: "jcid" },
    requester: "did:plc:r",
    model: "m",
    inputCommitment: "a".repeat(64),
    outputCommitment: "b".repeat(64),
    tokens: { in: 1, out: 1 },
    startedAt: "2026-05-07T12:00:00Z",
    completedAt: "2026-05-07T12:00:03Z",
    price: { amount: 50, currency: "USD" },
    attestation: { uri: "at://did:plc:p/dev.cocore.compute.attestation/1", cid: "acid" },
    enclaveSignature: "sig",
    ...extra,
  };
}

test("ingest stores cocore records", () => {
  const store = newStore();
  const idx = new Indexer(store);
  const ok = idx.ingest({
    uri: "at://did:plc:p/dev.cocore.compute.receipt/1",
    cid: "bafycid",
    collection: "dev.cocore.compute.receipt",
    repo: "did:plc:p",
    rkey: "1",
    record: receiptBody(),
  });
  assert.equal(ok, true);
  const got = store.get("at://did:plc:p/dev.cocore.compute.receipt/1");
  assert.ok(got);
  assert.equal(got.collection, "dev.cocore.compute.receipt");
});

test("ingest refuses a record whose uri is not the one its repo, collection and rkey spell", () => {
  const store = newStore();
  const idx = new Indexer(store);
  const other = "at://did:plc:other/dev.cocore.compute.receipt/1";
  assert.equal(
    idx.ingest({
      uri: other,
      cid: "bafyother",
      collection: "dev.cocore.compute.receipt",
      repo: "did:plc:other",
      rkey: "1",
      record: receiptBody(),
    }),
    true,
  );

  // Events whose repo, collection or rkey do not spell that uri.
  const shapes = [
    { repo: "did:plc:p", collection: "dev.cocore.compute.receipt", rkey: "1" },
    { repo: "did:plc:other", collection: "dev.cocore.compute.receipt", rkey: "2" },
    { repo: "did:plc:other", collection: "dev.cocore.compute.job", rkey: "1" },
  ];
  for (const shape of shapes) {
    assert.equal(
      idx.ingest({
        uri: other,
        cid: "bafymismatch",
        record: receiptBody({ model: "x" }),
        ...shape,
      }),
      false,
    );
  }
  const got = store.get(other);
  assert.ok(got);
  assert.equal(got.cid, "bafyother");
  assert.equal(got.repo, "did:plc:other");
});

test("ingest ignores non-cocore collections", () => {
  const store = newStore();
  const idx = new Indexer(store);
  const ok = idx.ingest({
    uri: "at://did:plc:p/app.bsky.feed.post/1",
    cid: "bafycid",
    collection: "app.bsky.feed.post",
    repo: "did:plc:p",
    rkey: "1",
    record: {},
  });
  assert.equal(ok, false);
  assert.equal(store.get("at://did:plc:p/app.bsky.feed.post/1"), null);
});

test("listByCollection returns inserted records", () => {
  const store = newStore();
  const idx = new Indexer(store);
  for (let i = 0; i < 3; i++) {
    idx.ingest({
      uri: `at://did:plc:p/dev.cocore.compute.receipt/${i}`,
      cid: `bafy${i}`,
      collection: "dev.cocore.compute.receipt",
      repo: "did:plc:p",
      rkey: String(i),
      record: receiptBody({ outputCommitment: String(i).repeat(64).slice(0, 64) }),
    });
  }
  const all = store.listByCollection("dev.cocore.compute.receipt");
  assert.equal(all.length, 3);
});

// ---- H4: ingest validation ----------------------------------------------

test("H4: ingest drops a receipt missing required lexicon fields", () => {
  const store = newStore();
  const idx = new Indexer(store);
  const uri = "at://did:plc:p/dev.cocore.compute.receipt/bad";
  const ok = idx.ingest({
    uri,
    cid: "bafybad",
    collection: "dev.cocore.compute.receipt",
    repo: "did:plc:p",
    rkey: "bad",
    // Missing job/attestation/inputCommitment/etc. — the pre-fix behavior
    // stored this verbatim and read APIs surfaced it as a canonical receipt.
    record: { model: "m", tokens: { in: 1, out: 1 } },
  });
  assert.equal(ok, false);
  assert.equal(store.get(uri), null);
});

test("H4: ingest drops a receipt whose field is the wrong type", () => {
  const store = newStore();
  const idx = new Indexer(store);
  const uri = "at://did:plc:p/dev.cocore.compute.receipt/typed";
  const ok = idx.ingest({
    uri,
    cid: "bafytyped",
    collection: "dev.cocore.compute.receipt",
    repo: "did:plc:p",
    rkey: "typed",
    // `model` is a lexicon string; a number is a type violation the structural
    // check catches (ref-typed fields like `tokens` are presence-checked only).
    record: receiptBody({ model: 123 }),
  });
  assert.equal(ok, false);
  assert.equal(store.get(uri), null);
});

test("H4: ingest drops an oversized record", () => {
  const store = newStore();
  const idx = new Indexer(store);
  const uri = "at://did:plc:p/dev.cocore.compute.receipt/big";
  const ok = idx.ingest({
    uri,
    cid: "bafybig",
    collection: "dev.cocore.compute.receipt",
    repo: "did:plc:p",
    rkey: "big",
    record: receiptBody({ model: "x".repeat(2 * 1024 * 1024) }),
  });
  assert.equal(ok, false);
  assert.equal(store.get(uri), null);
});

test("H4: ingest drops a record whose body.provider disagrees with its repo", () => {
  const store = newStore();
  const idx = new Indexer(store);
  // A hypothetical provider-bound record naming a different provider than the
  // signing repo is a forgery (defense-in-depth for a future NSID that
  // denormalizes provider). Use a provider record with an injected provider.
  const uri = "at://did:plc:attacker/dev.cocore.compute.provider/1";
  const ok = idx.ingest({
    uri,
    cid: "bafyforge",
    collection: "dev.cocore.compute.provider",
    repo: "did:plc:attacker",
    rkey: "1",
    record: {
      machineLabel: "MBP",
      chip: "M3",
      ramGB: 32,
      supportedModels: ["m"],
      priceList: [],
      encryptionPubKey: "E",
      attestationPubKey: "A",
      trustLevel: "self-attested",
      createdAt: "2026-05-07T12:00:00Z",
      provider: "did:plc:victim",
    },
  });
  assert.equal(ok, false);
  assert.equal(store.get(uri), null);
});

// ---- deletions ------------------------------------------------------------

function indexedReceipt(idx: Indexer, repo: string, rkey: string): string {
  const uri = `at://${repo}/dev.cocore.compute.receipt/${rkey}`;
  idx.ingest({
    uri,
    cid: `bafy${rkey}`,
    collection: "dev.cocore.compute.receipt",
    repo,
    rkey,
    record: receiptBody(),
  });
  return uri;
}

test("remove drops the row of a deleted record, and only that row", () => {
  const store = newStore();
  const idx = new Indexer(store);
  const gone = indexedReceipt(idx, "did:plc:p", "1");
  const kept = indexedReceipt(idx, "did:plc:p", "2");

  const removed = idx.remove({
    uri: gone,
    collection: "dev.cocore.compute.receipt",
    repo: "did:plc:p",
    rkey: "1",
  });

  assert.equal(removed, true);
  assert.equal(store.get(gone), null);
  assert.ok(store.get(kept));
});

test("remove is a no-op for a record that was never indexed", () => {
  const idx = new Indexer(newStore());
  const removed = idx.remove({
    uri: "at://did:plc:p/dev.cocore.compute.receipt/none",
    collection: "dev.cocore.compute.receipt",
    repo: "did:plc:p",
    rkey: "none",
  });
  assert.equal(removed, false);
});

test("remove ignores a deletion whose uri is not the one its repo and key spell", () => {
  const store = newStore();
  const idx = new Indexer(store);
  const victim = indexedReceipt(idx, "did:plc:victim", "1");

  // An event for the attacker's repo that names the victim's row.
  const removed = idx.remove({
    uri: victim,
    collection: "dev.cocore.compute.receipt",
    repo: "did:plc:attacker",
    rkey: "1",
  });

  assert.equal(removed, false);
  assert.ok(store.get(victim));
});

test("a deletion dispatched on the firehose removes the row from a subscribed indexer", async () => {
  const store = newStore();
  const idx = new Indexer(store);
  const firehose = new Firehose();
  const unsubscribe = idx.subscribe(firehose);
  const uri = indexedReceipt(idx, "did:plc:p", "1");
  const deletion = {
    uri,
    collection: "dev.cocore.compute.receipt",
    repo: "did:plc:p",
    rkey: "1",
  };

  await firehose.dispatchDelete(deletion);
  assert.equal(store.get(uri), null);

  // Unsubscribing stops deletions as well as records.
  indexedReceipt(idx, "did:plc:p", "1");
  unsubscribe();
  await firehose.dispatchDelete(deletion);
  assert.ok(store.get(uri));
});
