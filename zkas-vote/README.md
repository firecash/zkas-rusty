# zkas-vote

Coin-holder voting on ZKas. No consensus change, no committee, no separate chain: a vote is a
proof that the voter held unspent coins at a snapshot block, published in ordinary transactions
and counted by a rule anyone can run against their own node.

The protocol lives in `kaspa_shielded_core::vote`. This crate is the part that talks to a node:
a library (`zkas_vote::Node`), the `zkas-vote` command, and `zkas-vote serve` (a running tally
over HTTP and an optional ballot relay). walletd builds ballots for the wallets it serves
(`/api/vote/*`); the browser engine builds them on the device (`Engine::prepare_ballot`).

## How it works

**Poll.** A poll names a snapshot block, the note tree after it (leaf count and root), the notes
spent by then (their count and a hash of the set), a window of DAA scores in which ballots count,
a minimum weight, a title and 2 to 32 choices. Its id is the hash of its canonical bytes, so
nothing about it can change. The snapshot facts are checkable by anyone with an archival node.
`create` takes a **checkpoint** block as the snapshot by default: a chain block whose DAA score is a
multiple of 1,000. Every node keeps the tree of those blocks for good once it has run through them,
so pruned nodes can check such a poll too (`--any-block` takes the last chain block instead; only
archival nodes can then check it). About 4 in 10 multiples of 1,000 carry a chain block, so the
snapshot usually lands a few thousand scores or less below the one asked for.

**Ballot.** An Orchard spend bundle that is never broadcast. It spends up to 4 of the voter's
notes against the snapshot root, pays zero to the voter, and declares the notes' total as its fee:
the public value balance is the ballot's weight. It is signed for the poll's own domain
(`BLAKE2b("zkas_vote_v1_dom", poll id)`) with the choice as context. The chain verifies every
transaction under its genesis hash, so a ballot can never be mined as a payment, and a ballot for
one poll or choice is invalid for any other.

**Posting.** The ballot (9 to 15 KB) is cut into 496-byte chunks. Each chunk is the memo of a
zero-value note sent to the **ballot box**: an Orchard account whose viewing key is a public
constant and whose spend key nobody has. The address of each note carries the hash of its chunk.
All chunks of a ballot go in one transaction (20 to 33 actions, 66 to 107 KB, 0.13 to 0.21 ZKAS at
the minimum relay fee). Anyone can post anyone's ballot: it is complete on its own.

**Tally.** Walk the selected chain through the poll's window. For each accepted transaction that
pays the ballot box, read the ballot and count it when:

1. the chain block that accepted it has a DAA score inside the window;
2. it parses, names a choice of the poll, has no burn, and is anchored at the snapshot block and root;
3. its weight is at least the poll's minimum;
4. its proof and signatures verify under the poll's domain and that choice;
5. none of its notes was already spent at the snapshot;
6. none of its notes is in a ballot counted earlier (the first ballot for a note wins).

The result is the weight per choice. It is final once the closing score is deeper than the
finality depth. `serve` then counts the poll once more from the opening and marks it final only
when that count reaches the close, so a reorganization after the close is never left in a final
result.

## What a ballot reveals

Its weight, its choice, and the real nullifiers of the notes it votes with. A later spend of one of
those notes can therefore be linked to the ballot, and notes voted in one ballot are shown to have
one owner. The voter's address and other notes stay hidden. Whoever builds the ballot (a wallet
service in the hosted flow) learns the vote before it is posted.

## Limits

- One ballot carries at most 4 notes; a wallet with more posts several. Holders of many small notes
  (miners) should merge them before the snapshot.
- A block holds one carrier, so the chain carries about one ballot per second.
- Counting needs the bodies of the carriers in the poll's window (pruned after 30 hours on ordinary
  nodes) and the spent set at the snapshot. `serve` keeps every carrier it reads in
  `DIR/carriers/`, and `tally --archive DIR` does the same, so a count can start again on a pruned
  node. A kept body is used only if it matches, action for action, the compact records the node
  keeps for good for that transaction; a damaged or altered archive cannot change a count. The set is rebuilt from a node that serves shielded
  history from genesis (`--archival`), or read from a file anyone can hand over
  (`create --spent-out`, `tally --spent-file`): the poll carries the set's hash, so a wrong file is
  refused. A node that no longer keeps the snapshot block's tree cannot check the poll's stated
  root itself and says so.
- A wallet service's live view no longer holds a note the wallet spent after the snapshot. Such a
  note still counts: `zkas-vote cast` replays the wallet to the snapshot and votes with it.

## Commands

```
zkas-vote -s HOST:PORT snapshot --below-daa N
zkas-vote create --title T --choice yes --choice no --snapshot-below-daa N [--any-block] --open-daa A --close-daa B [--min-weight SOMPI] [--text FILE] [--spent-out FILE]
zkas-vote show   --poll HEX|@FILE
zkas-vote announce --poll HEX --seed-stdin          # publish the definition on chain
zkas-vote polls  --since-daa N                      # definitions found on chain
zkas-vote weight --poll HEX --seed-stdin
zkas-vote cast   --poll HEX --choice yes --seed-stdin [--ballots K] [--out PREFIX]
zkas-vote post   --poll HEX --ballot FILE --seed-stdin
zkas-vote tally  --poll HEX [--spent-file FILE] [--archive DIR] [--verbose]
zkas-vote serve  --polls-dir DIR [--relay-seed-file FILE] [--list-unchecked]
```

A seed is always read from standard input, never from the command line.

`serve` lists the polls whose definitions (hex) are in `DIR/*.poll` and answers as below. A poll
whose snapshot this node cannot check (it no longer keeps that block's tree) is not listed: a poll
with a false root would count forged ballots. Check it on an archival node with `show`, then pass
`--list-unchecked`. Every node call is bounded to 60 seconds, so a stalled node delays a pass or a
request by that much at most.

```
GET  /health
GET  /polls
GET  /polls/:id
POST /polls/:id/ballot   {"ballot_hex": "..."}   ->   {"txid": "..."}
```

A refused ballot answers `{"error": "...", "code": "..."}` with `code` one of `no_relay` (post it
with a wallet), `not_open`, `already_voted` (a note of the ballot is in **another** ballot),
`spent_at_snapshot`, `not_posted` (the relay could not serve the request and sent nothing: hand
the same ballot in again later). A failure without a code may have come after the carrier went
out. The same ballot handed in again is not refused: the answer names the transaction that already
carries it, with `"already_posted": true`, whoever posted it. So a wallet whose answer was lost
hands the same ballot in again and learns where it is. Any origin may call the service.

The relay answers for a carrier it posted for 30 minutes, and from then on only if the count has
seen it or it still waits in the node's mempool. A carrier that was never mined is posted again
when its ballot is handed in again.

While a count starts again (after a reorganization or a failed node call), `/polls` keeps showing
the last good count, with `"recounting": true`, until the new count has caught up.

The relay posts only while the count is current (a pass finished without error in the last two
minutes, or four `--tick`s): a count that is behind does not know which notes have voted. `/polls`
shows `"current": false` and `"relay": false` meanwhile and a ballot is answered `not_posted`. Preparing a newly listed
poll's snapshot (minutes on mainnet) holds up the passes of the other polls for that long.

The relay pays the carrier fee from its own wallet. It posts only ballots that will count (it runs
the tally's checks first), of at least `--relay-min-weight`, at most `--relay-max-per-poll` per poll.
The checks that need no proof (shape, weight, spent and voted notes) come first; proofs are checked
two at a time, and a request that waits more than 10 seconds for its turn is told to retry. Put the
service behind a proxy with a per-address request limit before opening it to the public.
It cannot change a vote; it can decline to post one, and then any wallet can.

## Wallet service (walletd)

```
POST /api/vote/weight   {poll_hex}                               -> weight, groups of note positions (one per ballot)
POST /api/vote/prepare  {fvk_hex, poll_hex, choice, positions}   -> session, bundle_hex, spend_auth, prepared_ballot
POST /api/vote/finish   {session, sigs}                          -> ballot_hex
POST /api/vote/ballot   {poll_hex, choice, positions}            custodial wallets only -> ballot_hex
```

`positions` is one group from `/weight`. Positions never change, so the ballots of a wallet stay
disjoint while its notes come and go.

The device signs a prepared ballot with `zkas_signer::SoftwareSigner::sign_ballot`, which recomputes
the hash from the poll definition and refuses any other poll, choice, network or snapshot. The
daemon never posts a ballot and never spends for one.
