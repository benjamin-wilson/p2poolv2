# Bitcoin ancestry on a scheduled share chain

Proposal for [#653](https://github.com/p2poolv2/p2poolv2/issues/653).
This builds on the [payout design](mine-on-bitcoin-chain.md). Every
network leaves the fork unscheduled. The migration boundary and the
empty-window behavior below need explicit agreement before adoption.

## Which work earns weight

Let `N` be the activation share height. Below `N`, use the existing
payout calculation. Starting at `N`, walk the same mature PPLNS slots
as before. Use the Bitcoin chain ending at the **paying share's
Bitcoin parent**, even when the local node has a different tip. For a
local job, use the exact parent in the template.

A window entry earns weight if its Bitcoin parent or that parent's
parent is on this chain. A zero-weight share still occupies its slot.
An eligible uncle earns its usual 90%. Its nephew earns the remaining
10% only when both are eligible. An ineligible uncle earns neither
component.

With a shared Bitcoin ancestor `P` and two branches `A1 -> A2` and
`B1 -> B2 -> B3`, both starting at `P`, independent validators should
obtain this result.

| Payment builds on | P | A1 | A2 | B1 | B3 |
| --- | --- | --- | --- | --- | --- |
| A2 | paid | paid | paid | paid | zero |
| B3 | paid | paid | zero | paid | paid |

Missing evidence leaves the share retryable. When a nonempty window
has no eligible work, a received payout fails consensus validation and
the validator keeps running. A local builder in that state stops the
node. The ordinary chain bootstrap stays unchanged.

## Upgrading existing history

Anchor the local Bitcoin index to the block bundled with share genesis.
Verify its Merkle root and use the coinbase height, or zero for a Bitcoin
genesis block. The current mainnet fixture commits to Bitcoin block
949196. Its share header serializes 920527. Changing that field would
change the share-chain identity, so it stays untouched. See
[#1033](https://github.com/p2poolv2/p2poolv2/issues/1033).

A legacy share may refer to a Bitcoin orphan that Core never saw.
A fresh peer must be able to replay the same history as a migrated
store. This proposal keeps the previous acceptance rules for shares
that can never earn weight under the new payout rule.

The earliest protected non-genesis share height is

```text
max(1, N - (maturity - 1) - window - maximum_uncle_depth)
```

The production parameters give `max(1, N - 127010)`. The simulator
gives `max(1, N - 102)`. The boundary itself needs a verified Bitcoin
parent. The receiver derives share heights from locally indexed
parents and parent-first links, then checks again at insertion.
An unknown anchor cannot establish an exemption. All existing share
validation, including share proof of work, still applies.

Before adopting a schedule, check the required candidate and confirmed
history, including payable uncles. If a required header is unavailable,
leave the schedule unset. Retry when Core has the history, or sync a
fresh store from a scheduled peer that can supply the proof. A new
schedule cannot retroactively change already validated payments.

## Peer interoperability

With the setting absent, nodes continue to negotiate the existing
protocols. Scheduled nodes append `/bitcoin-ancestry/<N>` to the Noise
prologue, Identify, Kademlia and request-response names. `<N>` is
unsigned decimal. Request-response offers only `1.2.0` on this network.
Isolation starts on process startup, including before `N`.

Only `ShareBlock` and `ShareHeaders` extend the 1.1.0 payload. Append
one byte with a count in the low seven bits, followed by that many
80-byte Bitcoin headers in Bitcoin wire format. Bit 7 means resume
after the last whole share on a shortened, nonempty header page.
All other message layouts follow 1.1.0.
The maximum is 100 headers per message. The existing payload length,
checksum and 1 MiB limit include the trailer. Share hashes and stored
share encodings stay unchanged.

| Empty share header page | Complete frame in hex |
| --- | --- |
| 1.1.0 | `03000000c9d30567040000` |
| 1.2.0 | `04000000a14e289504000000` |
| Invalid empty continuation | `04000000f8b0413b04000080` |

Send deduplicated branch paths with parents first. Include intermediate
Bitcoin headers even if no share names them. A receiver checks linkage,
time, version, required bits and proof of work locally before publishing
a branch. A missing proof cannot permanently invalidate a share.
Successive pages can cover more than 100 headers. A single longer
branch still needs a common anchor within the proof budget. A receiver
without one must wait for history. Header verification does not
check transaction validity or the Signet challenge.

## Testing and rollback

Use isolated nodes, fresh data directories, disabled DNS seeds and
explicit loopback peers. A private test can set the same value on each
node, for example

```toml
[forks]
bitcoin_ancestry_height = 111
```

With simulator parameters this protects share 9 onward. At height
110 the previous payout rule applies. At 111 share 9 could first
contribute as an uncle of share 12. Share 8 is already out of range.

```sh
cargo nextest run --locked -p p2poolv2_lib bitcoin_chain:: accounting::payout
cargo nextest run --locked -p p2poolv2_lib --features sim bitcoin_chain:: accounting::payout
```

Check the two branches above with separate Bitcoin nodes and one
connected share chain. Restart a receiver without peers and compare
the exact positive coinbase outputs. Then rejoin the Bitcoin chains
and check those outputs again at the same share tip.

Keep a stopped, pre-upgrade database backup. The schedule and
verified headers are stored together. This build rejects changing or
disabling a pinned schedule. For a downgrade, restore the matching
backup in a separate directory. Older binaries cannot enforce the
pin. This implementation retains verified Bitcoin headers across
share pruning.
