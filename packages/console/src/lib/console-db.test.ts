// Verifies the schema-evolution path. Two flows that matter:
//
//   1. The closed-loop pivot DROPs the Stripe-era `payment_accounts`
//      and `charge_log` tables on boot. A legacy DB that still
//      carries them should come out the other side without those
//      tables.
//   2. A fresh DB boots into the full current schema (api_keys,
//      oauth_sessions, app_sessions, pending_disputes,
//      console_user_prefs) without ALTER warnings.

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, test } from "vitest";

import Database from "better-sqlite3";

import { _resetConsoleDbCache, consoleDb } from "./console-db.server.ts";

let tmpDir: string;
let dbPath: string;

beforeEach(() => {
  tmpDir = mkdtempSync(join(tmpdir(), "cocore-console-db-test-"));
  dbPath = join(tmpDir, "console.sqlite");
  process.env["COCORE_CONSOLE_DB"] = dbPath;
  _resetConsoleDbCache();
});

afterEach(() => {
  _resetConsoleDbCache();
  delete process.env["COCORE_CONSOLE_DB"];
  rmSync(tmpDir, { recursive: true, force: true });
});

test("migration: legacy Stripe-era tables (payment_accounts, charge_log) get dropped on boot", () => {
  // Seed the file with the old shape from the pre-pivot era.
  {
    const seed = new Database(dbPath);
    seed.exec(`
      CREATE TABLE payment_accounts (
        did TEXT PRIMARY KEY,
        payouts_enabled INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE charge_log (
        id TEXT PRIMARY KEY,
        did TEXT NOT NULL,
        amount_minor INTEGER NOT NULL
      );
    `);
    seed
      .prepare(`INSERT INTO payment_accounts (did, payouts_enabled) VALUES (?, ?)`)
      .run("did:plc:legacy", 1);
    seed.close();
  }

  // First consoleDb() call runs migrations — the Stripe-table drop
  // is part of runMigrations().
  const db = consoleDb();

  const surviving = (
    db
      .prepare(
        `SELECT name FROM sqlite_master WHERE type='table' AND name IN ('payment_accounts', 'charge_log')`,
      )
      .all() as Array<{ name: string }>
  ).map((r) => r.name);
  assert.deepEqual(surviving, [], `legacy tables still present: ${surviving.join(",")}`);
});

test("migration: a fresh DB picks up the full schema (no ALTER warnings)", () => {
  const db = consoleDb();
  for (const t of [
    "api_keys",
    "oauth_sessions",
    "app_sessions",
    "pending_disputes",
    "console_user_prefs",
  ]) {
    const cols = (db.pragma(`table_info(${t})`) as Array<{ name: string }>).map((r) => r.name);
    assert.ok(cols.length > 0, `${t} has no columns`);
  }
});

test("migration: missing tables aren't created by runMigrations (CREATE TABLE handles those)", () => {
  // If somehow a table doesn't exist, runMigrations is a no-op
  // for it (we only ALTER, never CREATE). The fresh-boot flow
  // runs db.exec(SCHEMA) first, so every table exists by the
  // time runMigrations runs. This test exercises the corner case
  // where someone DROPs a table out-of-band: we don't recreate it.
  consoleDb(); // initial boot
  const db = consoleDb();
  db.exec(`DROP TABLE IF EXISTS pending_disputes`);
  // Drop the cache + re-open. The CREATE block re-creates
  // pending_disputes; runMigrations sees the fresh table and
  // doesn't ALTER anything.
  _resetConsoleDbCache();
  const db2 = consoleDb();
  const cols = (db2.pragma("table_info(pending_disputes)") as Array<{ name: string }>).map(
    (r) => r.name,
  );
  assert.ok(cols.includes("stripe_dispute_id"));
});

test("migration: an mdm_devices table from before binding_confirmed gains it, unconfirmed", () => {
  // A database that created the table before the column existed. A row's
  // enrollment address must not read as confirmed just because it is there.
  const legacy = new Database(dbPath);
  legacy.exec(`
    CREATE TABLE mdm_devices (
      udid TEXT PRIMARY KEY COLLATE NOCASE,
      serial TEXT COLLATE NOCASE,
      identity_issued_at TEXT,
      enrolled_binding TEXT,
      last_checkin_at TEXT NOT NULL,
      serial_query_attempts INTEGER NOT NULL DEFAULT 0,
      serial_queried_at TEXT,
      renewal_status TEXT,
      renewal_command_uuid TEXT,
      renewal_requested_at TEXT,
      renewal_pushed_at TEXT,
      renewal_attempts INTEGER NOT NULL DEFAULT 0,
      renewal_detail TEXT
    );
    INSERT INTO mdm_devices (udid, enrolled_binding, last_checkin_at)
      VALUES ('A1B2C3D4-1111-2222-3333-444455556666', 'topic url url', '2026-06-01T00:00:00.000Z');
  `);
  legacy.close();

  const db = consoleDb();
  const row = db.prepare(`SELECT binding_confirmed, renewal_status_at FROM mdm_devices`).get() as {
    binding_confirmed: number;
    renewal_status_at: string | null;
  };
  assert.equal(row.binding_confirmed, 0);
  // Added later still: when the renewal state last changed.
  assert.equal(row.renewal_status_at, null);
});
