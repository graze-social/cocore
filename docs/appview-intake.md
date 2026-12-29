# AppView intake: relay or Jetstream

The AppView learns about `dev.cocore.*` records from a network stream. There
are two transports, chosen with `COCORE_INTAKE` on the `services` process.

| `COCORE_INTAKE`   | Feeds the indexer | Also running                      | Inbound traffic         |
| ----------------- | ----------------- | --------------------------------- | ----------------------- |
| `relay` (default) | relay firehose    | nothing                           | about 160 GiB/day       |
| `shadow`          | relay firehose    | Jetstream intake, compare-only    | relay + under 1 GiB/day |
| `jetstream`       | Jetstream intake  | nothing (relay is not subscribed) | under 1 GiB/day         |

Any other value refuses to boot, so a typo cannot silently fall back to the
full firehose.

## Why two

The relay sends every commit on the network and the AppView throws away
everything that is not `dev.cocore.*`. That is fine where inbound traffic is
free and expensive where it is metered (a cloud NAT gateway bills per GB).
Jetstream filters upstream and sends only our collections.

Jetstream is not an authenticated stream: it drops the signed commit and the
MST proof. So the Jetstream intake never indexes what Jetstream sends. Each
event is treated as a hint that a record exists; the intake then fetches a
proof for that one record from the author's own PDS
(`com.atproto.sync.getRecord`) and verifies it against the signing key in the
author's DID document, which is the same check the relay path runs on every
commit. A record is indexed only when that proof verifies, and it is decoded
from the verified block, so both transports index identical bytes. A
misbehaving Jetstream can withhold hints. It cannot make the AppView index a
record its author did not sign.

## Deletes

Both transports remove a record from the index when its author deletes it.

The relay delivers a delete as an op of a signed commit, checked the same way
as a create: the commit's tree must hold nothing at that path.

A Jetstream delete event is a hint, like every other Jetstream event. The
intake asks the author's PDS for the same proof and removes the row only when
the signed commit shows nothing at that path. `com.atproto.sync.getRecord`
answers a missing record with exactly that proof. So a forged delete event
cannot remove a record its author still holds. If the PDS serves no proof at
all (the repo is gone or taken down, or the PDS answers a missing record with
an error instead of a proof), the row is left in place and the hint is counted
as `unproven`.

Records written or deleted through the AppView's own write routes
(`/api/pds/*`) do not wait for either transport: the route updates the index
before it answers.

## Settings

| Variable                     | Meaning                                                                                                              |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `COCORE_INTAKE`              | `relay`, `shadow` or `jetstream`.                                                                                    |
| `COCORE_JETSTREAM_URL`       | Optional. Comma-separated Jetstream subscribe URLs, tried in rotation. Empty uses Bluesky's four public instances.   |
| `COCORE_RELAY_URL`           | Unchanged. Ignored in `jetstream` mode.                                                                              |
| `COCORE_ACCOUNT_SWEEP_HOURS` | Optional. Hours between sweeps of every served account's status (see Accounts). Default 24. `0` turns the sweep off. |

The Jetstream cursor (unix microseconds) is stored under its own key in the
AppView database, separate from the relay's sequence number. With no stored
cursor the intake replays the last hour, so a switch from the relay leaves no
gap. The cursor never moves past a record that is still being verified, and a
reconnect rewinds five seconds, so a restart or a slow PDS replays records
rather than dropping them.

## Accounts

Both transports also carry account events: an account was deleted, taken
down, suspended or deactivated, or is active again. The index follows them,
so it stops serving the records of an account its PDS no longer serves.

An account event is not signed on either transport, and it reports the
status at whichever host emitted it: a relay that takes an account down says
so while the account's PDS still serves it. So the event is only a hint to
go and look, and what it claims is never used. For an account the index
holds rows for, the AppView resolves the account's DID document, asks the
PDS named there for `com.atproto.sync.getRepoStatus`, and acts on that
answer:

| The PDS says                                | The index                                            |
| ------------------------------------------- | ---------------------------------------------------- |
| `active`                                    | serves the account's rows (set-aside rows come back) |
| `deactivated`, `suspended` or `takendown`   | sets the rows aside: kept, served by no read         |
| `deleted`, or it has no such repo           | deletes every row the account owns                   |
| anything else, or the PDS cannot be reached | changes nothing (retried for about 23 minutes)       |

The middle three can be undone at the PDS, and moving an account between
PDSes passes through `deactivated`. Nothing in the AppView can re-read a
whole repo, so those rows are set aside rather than deleted and come back
when the PDS says `active`. Records that arrive for a set-aside account are
set aside too. A deletion removes the rows the account owns. Records other
accounts wrote that mention it, such as the exchange's settlements, stay.
Set-aside accounts are asked again every six hours, so a missed "active
again" event is caught late rather than never.

Events alone miss two cases: an account that was already gone when the
AppView first followed accounts, and an event lost in a stream gap. So the
AppView also sweeps. At most once every `COCORE_ACCOUNT_SWEEP_HOURS` it asks
about every account it serves rows for, one at a time. The first look at
whether a sweep is due comes five minutes after boot, and the time of the
last sweep is stored, so a restart does not start another. A sweep costs one
DID lookup and one `getRepoStatus` per account, at about two accounts a
second, and an account event that arrives meanwhile waits behind one
request at most. Nothing announced what a sweep finds, so a sweep never
deletes on one answer: an account it finds deleted is set aside, and deleted
when the next six-hourly look agrees. A PDS it cannot reach is asked again
by the next sweep.

A forged or mistaken event costs one request to a PDS and changes nothing.
An event for an account the index holds nothing for costs nothing.

This check is weaker than a record proof. A record proof is signed with the
account's key and verifies offline. Hosting status has no signed form in the
protocol, so the answer is the PDS's unsigned word, trusted because it came
over TLS from the host the DID document names. Whoever controls that host,
or its DNS and certificate, can make the index drop an account's rows.
Whoever controls only Jetstream or the relay cannot.

The exchange resolves a receipt's job, payment authorization and
attestation from the index, then from the PDS. Set-aside and deleted rows
are in neither while the account is inactive, so a receipt that has not
settled waits. Once the account is active again the reconcile loop settles
it, if the payment authorization has not expired by then and the receipt is
still among the newest the loop scans (`COCORE_RECONCILE_BATCH_SIZE`). If
the account was deleted it never settles.

## Checking it

```bash
curl -s https://appview.cocore.dev/xrpc/dev.cocore.admin.pipelineState | jq .intake
```

- `jetstream.verified` counts records indexed (or, in shadow mode, that would
  have been).
- `jetstream.superseded` counts hints whose record was updated or deleted
  before the proof was fetched, and delete hints for a path that holds a
  record again. Small numbers are normal.
- `jetstream.deleted` counts delete hints that removed a record from the
  index (or, in shadow mode, that would have).
- `jetstream.unproven` counts delete hints that removed nothing because the
  PDS served no proof that the record is gone. Each writes an error line
  naming the record. A steady count from one PDS means records deleted there
  stay in the index.
- `jetstream.rejected`, `jetstream.dropped` and `jetstream.gaps` each mean a
  record was not indexed, or a deleted one not removed: a proof that did not
  verify, a PDS that stayed unreachable for about 23 minutes, or a stored
  cursor older than the instance retains. Each also writes an error line
  naming the record.
- `compare` (shadow mode only) counts records both transports delivered
  (`matched`) and records only one delivered (`onlyRelay`, `onlyJetstream`),
  with the most recent mismatches listed. `compare.superseded` counts
  versions the relay delivered that were replaced or deleted before the
  Jetstream intake fetched them. That is expected and the index ends in the
  same state, because the intake only ever indexes the version the author's
  repo currently holds.
- `accounts.setAside`, `accounts.restored` and `accounts.purged` count
  account checks that changed the index. `accounts.inactiveAccounts` is how
  many accounts have rows set aside right now. `accounts.dropped` counts
  checks given up on because the PDS stayed unreachable, with the account's
  rows left as they were. Each also writes a line naming the account.
- `accounts.sweep` says whether a sweep is running, how many accounts the
  latest one asked about (after a full sweep, how many accounts the index
  serves) and when one last finished.

The same numbers are exported as the `cocore.intake.records`,
`cocore.intake.compare` and `cocore.intake.accounts` counters.

## Switching

1. Set `COCORE_INTAKE=shadow` and let it run for at least a day that includes
   real jobs. `compare.onlyRelay` must stay at zero: each one is a record that
   would have gone missing.
2. Set `COCORE_INTAKE=jetstream`.
3. To go back, set `COCORE_INTAKE=relay`. The relay cursor is still stored
   and the relay resumes from it, or from the oldest position it still
   holds.
