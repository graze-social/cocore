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
(`/api/pds/*`) do not wait for either transport, and are held to the same
rule. Once the PDS has accepted the write, the route asks the caller's repo
for the proof the Jetstream intake uses and brings the index in line with it.
A create or update is indexed when the signed commit holds the reported CID
at the written path, and what is indexed is the record in that proof. A
delete removes the row when the signed commit shows nothing at that path. The
address of the row is always the caller's DID, the collection that was
written and the record key; a PDS's answer alone changes nothing in the
index.

The route waits up to two seconds for the proof before it answers; the write
is reported to the caller either way. A PDS that could not be asked is asked
twice more, one and five seconds later, unless the transport has brought the
row up to date in the meantime. If there is still no proof, or the proof does
not verify, the index is left as it was, a warning naming the collection and
repo is logged, the `cocore.mirror.failed` counter goes up, and the transport
delivers the change as it would for a write made anywhere else.

### What the exchange still reads after a delete

A job and its payment authorization are the two records the exchange reads
from a requester's repo when a provider's receipt for that job arrives, which
can be after the requester has deleted them. They leave the index like any
other deleted record: no list, page or lookup serves them. A copy of each is
kept where only the exchange's settlement lookup reads it, until the
authorization's `expiresAt` and never longer than seven days, so a receipt
for work already under way can still settle. The copy is dropped if the
record is written again, and when the account's data is wiped.

## Settings

| Variable               | Meaning                                                                                                            |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `COCORE_INTAKE`        | `relay`, `shadow` or `jetstream`.                                                                                  |
| `COCORE_JETSTREAM_URL` | Optional. Comma-separated Jetstream subscribe URLs, tried in rotation. Empty uses Bluesky's four public instances. |
| `COCORE_RELAY_URL`     | Unchanged. Ignored in `jetstream` mode.                                                                            |

The Jetstream cursor (unix microseconds) is stored under its own key in the
AppView database, separate from the relay's sequence number. With no stored
cursor the intake replays the last hour, so a switch from the relay leaves no
gap. The cursor never moves past a record that is still being verified, and a
reconnect rewinds five seconds, so a restart or a slow PDS replays records
rather than dropping them.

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

The same numbers are exported as the `cocore.intake.records` and
`cocore.intake.compare` counters.

## Switching

1. Set `COCORE_INTAKE=shadow` and let it run for at least a day that includes
   real jobs. `compare.onlyRelay` must stay at zero: each one is a record that
   would have gone missing.
2. Set `COCORE_INTAKE=jetstream`.
3. To go back, set `COCORE_INTAKE=relay`. The relay cursor is still stored
   and the relay resumes from it, or from the oldest position it still
   holds.
