// Durable record of the devices enrolled in Secure Mode's device management,
// one row per NanoMDM device enrollment id (the device's UDID). Backed by the
// console's SQLite database (console-db.server.ts).
//
// A row is written only from NanoMDM's own webhook events, so it records what
// the device actually did: when it last authenticated (the start of its current
// identity certificate), when it last checked in, the serial it reported, the
// address it enrolled at, and the state of an identity renewal in flight.
// mdm-identity-renewal.server.ts decides what to do with it; this module only
// reads and writes.
//
// SECURITY: nothing secret lives here. No key, no push token, no SCEP
// challenge and no raw check-in payload is stored.

import { consoleDb } from "@/lib/console-db.server.ts";

type RenewalStatus = "queued" | "error";

export interface MdmDevice {
  udid: string;
  /** The serial the device itself reported, or null until it has. */
  serial: string | null;
  /** When the device last sent Authenticate (its current certificate's start). */
  identityIssuedAt: string | null;
  /** Topic + URLs it enrolled against, or null when that is not known. */
  enrolledBinding: string | null;
  /** True when `enrolledBinding` was recorded as the device enrolled. False
   *  when it is what was configured the first time the device was heard from
   *  mid-life: an assumption, not something the device showed. */
  bindingConfirmed: boolean;
  lastCheckinAt: string;
  serialQueryAttempts: number;
  serialQueriedAt: string | null;
  renewalStatus: RenewalStatus | null;
  renewalCommandUuid: string | null;
  renewalRequestedAt: string | null;
  renewalPushedAt: string | null;
  /** Renewal commands queued since the last one that worked. */
  renewalAttempts: number;
  renewalDetail: string | null;
}

interface Row {
  udid: string;
  serial: string | null;
  identity_issued_at: string | null;
  enrolled_binding: string | null;
  binding_confirmed: number;
  last_checkin_at: string;
  serial_query_attempts: number;
  serial_queried_at: string | null;
  renewal_status: string | null;
  renewal_command_uuid: string | null;
  renewal_requested_at: string | null;
  renewal_pushed_at: string | null;
  renewal_attempts: number;
  renewal_detail: string | null;
}

const COLUMNS = `udid, serial, identity_issued_at, enrolled_binding, binding_confirmed,
  last_checkin_at, serial_query_attempts, serial_queried_at, renewal_status, renewal_command_uuid,
  renewal_requested_at, renewal_pushed_at, renewal_attempts, renewal_detail`;

function fromRow(r: Row): MdmDevice {
  return {
    udid: r.udid,
    serial: r.serial,
    identityIssuedAt: r.identity_issued_at,
    enrolledBinding: r.enrolled_binding,
    bindingConfirmed: r.binding_confirmed === 1 && r.enrolled_binding !== null,
    lastCheckinAt: r.last_checkin_at,
    serialQueryAttempts: r.serial_query_attempts,
    serialQueriedAt: r.serial_queried_at,
    renewalStatus:
      r.renewal_status === "queued" || r.renewal_status === "error" ? r.renewal_status : null,
    renewalCommandUuid: r.renewal_command_uuid,
    renewalRequestedAt: r.renewal_requested_at,
    renewalPushedAt: r.renewal_pushed_at,
    renewalAttempts: r.renewal_attempts,
    renewalDetail: r.renewal_detail,
  };
}

export function getMdmDevice(udid: string): MdmDevice | null {
  const row = consoleDb().prepare(`SELECT ${COLUMNS} FROM mdm_devices WHERE udid = ?`).get(udid) as
    | Row
    | undefined;
  return row ? fromRow(row) : null;
}

/** Devices that reported `serial`, most recently seen first. Normally one; a
 *  Mac that was erased and enrolled again can leave an older id behind. */
export function findMdmDevicesBySerial(serial: string, limit = 4): MdmDevice[] {
  const rows = consoleDb()
    .prepare(
      `SELECT ${COLUMNS} FROM mdm_devices WHERE serial = ?
       ORDER BY last_checkin_at DESC LIMIT ?`,
    )
    .all(serial, limit) as Row[];
  return rows.map(fromRow);
}

/** The device sent Authenticate: it has just started using a new identity
 *  certificate (first enrollment, a re-enrollment, or a renewal landing).
 *  Whatever renewal was in flight is over, and the serial-query and retry
 *  budgets start again. `serial` null keeps a serial already on record.
 *  `binding` is the address the caller has worked out the device is enrolled
 *  at; it replaces whatever was on record and counts as confirmed. */
export function noteDeviceAuthenticated(
  udid: string,
  serial: string | null,
  binding: string | null,
  nowIso: string,
): void {
  consoleDb()
    .prepare(
      `INSERT INTO mdm_devices
         (udid, serial, identity_issued_at, enrolled_binding, binding_confirmed,
          last_checkin_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(udid) DO UPDATE SET
         serial = COALESCE(excluded.serial, mdm_devices.serial),
         identity_issued_at = excluded.identity_issued_at,
         enrolled_binding = excluded.enrolled_binding,
         binding_confirmed = excluded.binding_confirmed,
         last_checkin_at = excluded.last_checkin_at,
         serial_query_attempts = 0,
         serial_queried_at = NULL,
         renewal_status = NULL,
         renewal_command_uuid = NULL,
         renewal_requested_at = NULL,
         renewal_pushed_at = NULL,
         renewal_attempts = 0,
         renewal_detail = NULL`,
    )
    .run(udid, serial, nowIso, binding, binding ? 1 : 0, nowIso);
}

/** Any other accepted check-in. Creates the row for a device that enrolled
 *  before we kept this table (its certificate age is then unknown). `serial`
 *  is set only when this check-in carried one.
 *
 *  `assumedBinding` is the address to take the device as enrolled at when the
 *  row has none, or null to leave that unknown. It never replaces an address
 *  already on record, so the assumption is made once and then stands. */
export function noteDeviceCheckin(
  udid: string,
  serial: string | null,
  assumedBinding: string | null,
  nowIso: string,
): void {
  consoleDb()
    .prepare(
      `INSERT INTO mdm_devices (udid, serial, enrolled_binding, last_checkin_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(udid) DO UPDATE SET
         serial = COALESCE(excluded.serial, mdm_devices.serial),
         enrolled_binding = COALESCE(mdm_devices.enrolled_binding, excluded.enrolled_binding),
         last_checkin_at = excluded.last_checkin_at`,
    )
    .run(udid, serial, assumedBinding, nowIso);
}

/** The device checked out (the owner removed the profile). */
export function forgetMdmDevice(udid: string): void {
  consoleDb().prepare(`DELETE FROM mdm_devices WHERE udid = ?`).run(udid);
}

/** Record that we are about to ask the device for its serial. */
export function claimSerialQuery(udid: string, nowIso: string): void {
  consoleDb()
    .prepare(
      `UPDATE mdm_devices
          SET serial_query_attempts = serial_query_attempts + 1, serial_queried_at = ?
        WHERE udid = ?`,
    )
    .run(nowIso, udid);
}

/** Record that a renewal command is about to be queued. Written BEFORE the
 *  network call so two triggers arriving together cannot both queue one. */
export function claimIdentityRenewal(udid: string, commandUuid: string, nowIso: string): void {
  consoleDb()
    .prepare(
      `UPDATE mdm_devices
          SET renewal_status = 'queued',
              renewal_command_uuid = ?,
              renewal_requested_at = ?,
              renewal_pushed_at = ?,
              renewal_attempts = renewal_attempts + 1,
              renewal_detail = NULL
        WHERE udid = ?`,
    )
    .run(commandUuid, nowIso, nowIso, udid);
}

export function noteRenewalPushed(udid: string, nowIso: string): void {
  consoleDb()
    .prepare(`UPDATE mdm_devices SET renewal_pushed_at = ? WHERE udid = ?`)
    .run(nowIso, udid);
}

/** The renewal command `commandUuid` could not be queued, or the device
 *  refused it. A no-op when that command is no longer the one in flight.
 *  Returns whether it applied. */
export function failIdentityRenewal(udid: string, commandUuid: string, detail: string): boolean {
  const res = consoleDb()
    .prepare(
      `UPDATE mdm_devices SET renewal_status = 'error', renewal_detail = ?
        WHERE udid = ? AND renewal_command_uuid = ? COLLATE NOCASE`,
    )
    .run(detail.slice(0, 400), udid, commandUuid);
  return res.changes > 0;
}

/** The device acknowledged renewal command `commandUuid`: the replacement
 *  profile is installed, so its identity certificate is new as of now. A
 *  no-op when that command is no longer the one in flight (the Authenticate
 *  the replacement triggers usually gets here first). Returns whether it
 *  applied. */
export function completeIdentityRenewal(
  udid: string,
  commandUuid: string,
  nowIso: string,
): boolean {
  const res = consoleDb()
    .prepare(
      `UPDATE mdm_devices
          SET identity_issued_at = ?,
              renewal_status = NULL,
              renewal_command_uuid = NULL,
              renewal_requested_at = NULL,
              renewal_pushed_at = NULL,
              renewal_attempts = 0,
              renewal_detail = NULL
        WHERE udid = ? AND renewal_command_uuid = ? COLLATE NOCASE`,
    )
    .run(nowIso, udid, commandUuid);
  return res.changes > 0;
}
