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
record its author did not sign. If the PDS serves no proof at all, nothing is
indexed and the record's address is remembered (see "A write that could not
be proven").

## Deletes

Both transports remove a record from the index when its author deletes it.

The relay delivers a delete as an op of a signed commit, checked the same way
as a create: the commit's tree must hold nothing at that path.

A Jetstream delete event is a hint, like every other Jetstream event. The
intake asks the author's PDS for the same proof and removes the row only when
the signed commit shows nothing at that path. `com.atproto.sync.getRecord`
answers a missing record with exactly that proof. So a forged delete event
cannot remove a record its author still holds. If the PDS serves no proof at
all (the account is inactive, the repo is gone, or the PDS answers a missing
record with an error instead of a proof), the row is left in place, the hint
is counted as `unproven`, and the delete is remembered (see "A delete that
could not be proven").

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
delivers the change as it would for a write made anywhere else. A write or a
delete that ends that way is remembered, like one the intake could not prove.

### A delete that could not be proven

A delete can end with no answer either way: the PDS served no proof, served
one that does not verify, or stayed unreachable past the retries. The row
stays, because nothing is removed without proof. The usual reason is an
account that has just gone inactive: a PDS serves no record proof for an
account that is deactivated, suspended, taken down or deleted. Left at that,
a record deleted just before its account went inactive would be set aside
with the account's other rows and served again when the account returns (see
"Accounts").

So the address of such a row is kept in the database, for as long as the
index holds the row. Whenever the account's PDS next says the account is
active (on an account event, on the sweep, or on the six-hourly look at
set-aside accounts), the proof is asked for again for each delete remembered
for that account, before any of its set-aside rows are served again:

| The proof shows                       | The index                                                                          |
| ------------------------------------- | ---------------------------------------------------------------------------------- |
| nothing at that path                  | removes the row; a job or payment authorization is kept for the exchange, as below |
| a record at that path                 | keeps the row and forgets the delete                                               |
| no proof, or one that does not verify | keeps the row and asks again on a later look, three times at most                  |
| the PDS cannot be asked for it        | removes nothing and retries the look; set-aside rows wait, half an hour at most    |

That last case is a PDS that answers for the account and not for the record:
a 5xx or a 429 on the proof, or no answer in time. Its answer about the
account still counts. The account is held as `returning` from then on, which
ends a deleted account's count towards removal (see "Accounts"). Its rows
wait while the look is retried, and are served again when the look has no
retries left or thirty minutes after the PDS said `active`, whichever comes
first, with or without the proof. The row in question is then served with
the rest, because nothing has proved it gone. The delete stays remembered,
and the next look at the account asks again. A look that could not ask is
not counted towards the three.

A request that fails for one remembered delete does not hold up the others:
the look goes on to the rest and removes what the repo proves gone, so those
rows do not come back with the account. Once three requests have failed in
one pass it stops asking, because a PDS that fails that often is unwell or
limiting requests. A delete whose request fails on every look stays
remembered, and is asked about each time. A look that is retried asks about
every remembered delete again, because a row that is not proven gone comes
back with the account. A delete its PDS would not prove is counted once per
look, however often the look is retried.

This also covers an account that never went inactive: a delete whose proof
its PDS refused during an outage is asked about again by the next sweep,
where it used to stay in the index for good.

A remembered delete is forgotten when the record is written again, when the
row is removed on proof by anything else, and when the account's rows are
removed after the grace period or wiped. A PDS that answers a missing record
with an error never proves a delete: a record deleted there costs three more
requests and then stays in the index, as it did before.

### A write that could not be proven

A create or an update can end with no answer either way too: the PDS served
no proof, served one that does not verify, or stayed unreachable past the
retries. Nothing is indexed, because nothing is without proof. The usual
reason is the same: an account that has just gone inactive, whose PDS serves
no record proof for it. Left at that, a record written just before its
account went inactive would never be indexed, because nothing announces it a
second time when the account returns.

So the record's address is kept in the database, with the CID the hint
named. There is one entry per address. Whenever the account's PDS next says
the account is active, the index asks for the proof of what each remembered
address holds now:

| The proof shows                       | The index                                                           |
| ------------------------------------- | ------------------------------------------------------------------- |
| a record at that path                 | indexes that record, whichever CID the hint named                   |
| nothing at that path                  | indexes nothing and forgets the address                             |
| no proof, or one that does not verify | indexes nothing and asks again on a later look, three times at most |
| the PDS cannot be asked for it        | indexes nothing and retries the look                                |

What is indexed is what the signed repo holds when it is asked, not what the
hint said. Hints can be heard out of order, after a reconnect for one, and
this way the order cannot lose a write: a record that was replaced since is
indexed as its replacement.

A record read this way goes where one the intake proves goes: to the index
and to everything else that acts on a newly indexed record, so a receipt is
attempted for settlement like any other.

A write is asked about after the account's set-aside rows are served again,
and never holds them back: a record that is only late keeps nothing waiting.
As with deletes, a request that fails for one write does not hold up the
others, a pass stops asking once three have failed, and a look that could not
ask is not counted towards the three. A look that is retried asks only about
the writes that have had no answer yet, so a write is counted once per look.
When the last retry fails too, the look ends like any other: the answer
about the account was had and acted on, and the write is asked about on a
later look. A sweep's look is tried once.

A pass spends 30 seconds on an account's writes, plus the request in hand
when the time is up. Accounts are looked at one at a time, so after that the
accounts waiting behind it have their turn, and then the rest of its writes
are asked about. News about the account itself, an account event, does not
wait for a retry or for the rest of its writes: it is looked at next, as a
look of its own.

An answer settles an entry only if no hint for the address was heard while
the answer was on its way. The write such a hint is about may be newer than
the answer, even when it is of the same bytes, so the entry stays and is
asked about on the next look.

This also covers an account that never went inactive: a write whose proof
its PDS refused during an outage is indexed by the next sweep, where it used
to be lost. An account that has a remembered write and no rows left in the
index is not part of a sweep, and is asked about every six hours with the
set-aside accounts.

There is no row to tie such an entry to, so the list is bounded another way:

- An address is kept only for an account the index already holds rows for.
- At most 200 are kept for one account. Past that the hint is dropped, as
  every such hint was before, and a line says so once for the account.
- For an account that is not set aside, an entry is kept for seven days. One
  that is still unsettled by then is one whose PDS gave no usable answer all
  that time: it could not be reached, gave no status the index acts on, or
  failed the proof request every time. It is dropped, and a line says how
  many were. A hint that names another CID for the address starts the seven
  days again. An entry for a set-aside account waits for the account, and
  its seven days start when the account's rows are served again.

An entry also goes when the write it names is proven and indexed by anything
else, and when the account's rows are removed after the grace period or
wiped.

### What the exchange still reads after a delete

A job and its payment authorization are the two records the exchange reads
from a requester's repo when a provider's receipt for that job arrives, which
can be after the requester has deleted them. They leave the index like any
other deleted record: no list, page or lookup serves them. A copy of each is
kept where only the exchange's settlement lookup reads it, until the
authorization's `expiresAt` and never longer than seven days, so a receipt
for work already under way can still settle. The copy is dropped if the
record is written again, and when the account's data is wiped.

A record that is deleted while its account's rows are set aside (see
"Accounts") is treated the same way: it is removed from the set-aside rows,
so it does not come back with the account, and a job or payment
authorization is kept for the exchange as above. The copies of a deleted
account go when its rows do, at the end of the grace period.

## Settings

| Variable                           | Meaning                                                                                                              |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `COCORE_INTAKE`                    | `relay`, `shadow` or `jetstream`.                                                                                    |
| `COCORE_JETSTREAM_URL`             | Optional. Comma-separated Jetstream subscribe URLs, tried in rotation. Empty uses Bluesky's four public instances.   |
| `COCORE_RELAY_URL`                 | Unchanged. Ignored in `jetstream` mode.                                                                              |
| `COCORE_ACCOUNT_SWEEP_HOURS`       | Optional. Hours between sweeps of every served account's status (see Accounts). Default 24. `0` turns the sweep off. |
| `COCORE_ACCOUNT_DELETE_GRACE_DAYS` | Optional. Days an account's PDS must have said "deleted" before its rows are removed (see Accounts). Default 7.      |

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

| The PDS says                                | The index                                                                                   |
| ------------------------------------------- | ------------------------------------------------------------------------------------------- |
| `active`                                    | serves the account's rows (set-aside rows come back, minus any now proven deleted)          |
| `deactivated`, `suspended` or `takendown`   | sets the rows aside: kept, served by no read                                                |
| `deleted`, or it has no such repo           | sets the rows aside at once, and deletes them once the PDS has said so for the grace period |
| anything else, or the PDS cannot be reached | changes nothing (retried for about 23 minutes)                                              |

The middle three can be undone at the PDS, and moving an account between
PDSes passes through `deactivated`. Nothing in the AppView can re-read a
whole repo, so those rows are set aside rather than deleted and come back
when the PDS says `active`. Records that arrive for a set-aside account are
set aside too. A record the account deleted just before it went inactive
does not come back with the rest: see "A delete that could not be proven".
One it wrote just before it went inactive is indexed once it is back: see "A
write that could not be proven".

No answer deletes anything by itself. A PDS that was restored from an old
backup, or that answers for the wrong instance, says it has no such repo
about an account that still exists, and a deletion from the index cannot be
undone. So a deleted account's rows are set aside on the first such answer,
which already takes them out of every read, and are deleted only when the
PDS still says so `COCORE_ACCOUNT_DELETE_GRACE_DAYS` later (default 7). Any
other answer in between starts the count again, and `active` brings the rows
back. An `active` answer starts the count again even when the rows have to
wait for the proof of a delete first. With `0` the second look that agrees
deletes them; the first never does. A deletion removes the rows the account
owns. Records other accounts wrote that mention it, such as the exchange's
settlements, stay. "Wipe my data" does not wait: it removes the rows at
once, set-aside ones included.

Set-aside accounts are asked again every six hours, and so are accounts with
a write still to be proven and no rows left in the index. That is what
catches a missed "active again" event, what deletes a deleted account's rows
once the grace period is over, and what drops a remembered write after seven
days. The time of the last such look is stored, and a
process looks one minute after boot whether one is due, so an AppView that
is redeployed every few hours still gets to it.

The accounts the service itself writes as (the exchange's, the treasury's
and the autoresponder's provider account) are exempt. Whatever a PDS says about them, their rows stay
served, and the answer is logged as a line that starts `accounts: ALARM`
and counted in `accounts.ownAccountAlarms`. With the exchange's settlements
hidden, no receipt would verify as settled.

Events alone miss two cases: an account that was already gone when the
AppView first followed accounts, and an event lost in a stream gap. So the
AppView also sweeps. At most once every `COCORE_ACCOUNT_SWEEP_HOURS` it asks
about every account it serves rows for, one at a time. The first look at
whether a sweep is due comes five minutes after boot, and the time of the
last sweep is stored, so a restart does not start another. A sweep costs one
DID lookup and one `getRepoStatus` per account, at about two accounts a
second, and an account event that arrives meanwhile waits behind one
request at most. What a sweep finds is acted on like an event's answer. A
PDS it cannot reach is asked again by the next sweep.

A forged or mistaken event costs one request to a PDS and changes nothing.
An event for an account the index holds nothing for costs nothing.

This check is weaker than a record proof. A record proof is signed with the
account's key and verifies offline. Hosting status has no signed form in the
protocol, so the answer is the PDS's unsigned word, trusted because it came
over TLS from the host the DID document names. Whoever controls that host,
or its DNS and certificate, can make the index drop an account's rows.
Whoever controls only Jetstream or the relay cannot.

Settlement still works across this. The exchange resolves a receipt's job,
payment authorization and attestation from the index, then from the PDS,
and a PDS refuses the records of an inactive account. So the settlement
resolver, and nothing else, also reads rows that are set aside: a provider
is paid for work it did even when the requester deactivated, was taken down
or deleted the account right after dispatching. Once a deleted requester's
rows are removed after the grace period, a receipt of theirs that has not
settled by then never does: the copies kept after a delete (see "What the
exchange still reads after a delete") are removed with the rows, so they do
not stretch that limit.

The write routes meet this too. A write they prove for an account whose rows
are set aside joins those rows and is served when the account is. A proof
that was still on its way when a deleted account's rows were removed is not
applied.

A provider's own receipts are set aside with it, so they are not attempted
while it is inactive. They come back with the `indexed_at` they had, which
can put them outside the newest receipts the reconcile loop reads
(`COCORE_RECONCILE_BATCH_SIZE`). So each account whose rows come back is
listed in the database, and the next reconcile pass goes over all of its
receipts and attempts the ones with no settlement. Whether one then settles
depends on its payment authorization, as for any late receipt.

## Checking it

```bash
curl -s https://appview.cocore.dev/xrpc/dev.cocore.admin.pipelineState | jq .intake
```

- `jetstream.verified` counts records indexed (or, in shadow mode, that would
  have been).
- `jetstream.superseded` counts hints whose record was updated or deleted
  before the proof was fetched, record hints whose PDS served no proof at
  all, and delete hints for a path that holds a record again. Small numbers
  are normal.
- `jetstream.deleted` counts delete hints that removed a record from the
  index (or, in shadow mode, that would have).
- `jetstream.unproven` counts delete hints that removed nothing because the
  PDS served no proof that the record is gone. Each writes an error line
  naming the record, and is remembered to be asked about again. A steady
  count from one PDS means records deleted there stay in the index.
- `jetstream.rejected`, `jetstream.dropped` and `jetstream.gaps` each mean a
  record was not indexed, or a deleted one not removed: a proof that did not
  verify, a PDS that stayed unreachable for about 23 minutes, or a stored
  cursor older than the instance retains. Each also writes an error line
  naming the record. The first two are remembered to be asked about again.
- `compare` (shadow mode only) counts records both transports delivered
  (`matched`) and records only one delivered (`onlyRelay`, `onlyJetstream`),
  with the most recent mismatches listed. `compare.superseded` counts
  versions the relay delivered that were replaced or deleted before the
  Jetstream intake fetched them. That is expected and the index ends in the
  same state, because the intake only ever indexes the version the author's
  repo currently holds.
- `accounts.setAside`, `accounts.restored` and `accounts.purged` count
  account checks that changed the index. `accounts.inactiveAccounts` is how
  many accounts have rows set aside right now, and `accounts.deletedAccounts`
  how many of those are deleted at their PDS and waiting out the grace
  period. An account that is active again and waiting for the proof of a
  delete is among the first number for up to half an hour.
  `accounts.dropped` counts checks given up on because the PDS stayed
  unreachable, with the account's rows left as they were. Each also writes a
  line naming the account.
- `accounts.unprovenDeletes` is how many deletes that could not be proven
  are remembered right now. `accounts.deletesProven` counts the ones whose
  proof was served on a later look, each with a line naming the record that
  was removed. `accounts.deletesGivenUp` counts the ones still unproven after
  three more asks; each also writes a line, and a steady count is a PDS that
  cannot prove a record gone.
- `accounts.unprovenWrites` is how many writes that could not be proven are
  remembered right now. `accounts.writesProven` counts the ones whose address
  held a record on a later look, each with a line naming the record that was
  sent on to be indexed. `accounts.writesGivenUp` counts the ones still
  unproven after three more asks, each with a line, and the ones dropped
  after seven days, with one line for the lot. Those records are not
  indexed.
- `accounts.ownAccountAlarms` should be zero. Anything else means a PDS
  said one of the service's own accounts is inactive or deleted. Nothing
  was changed; look at that account.
- `accounts.lastRecheckAt` is when the set-aside accounts were last asked
  about again.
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
