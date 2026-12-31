# Audit Anchor Protocol

Version: 0.1 (design)

> **Status:** design, partly implemented. The Go package `internal/anchor` builds a batch, the on-chain record and a proof, and checks a proof against a receipt (steps 1 to 5 of [Verification](#verification), and the transaction ID of step 6). The command `freehold audit batch` closes a batch from the operator's audit record and saves it. Nothing submits an anchor, serves a proof or reads the chain yet.

## Purpose

A terms receipt ([`terms-receipt.md`](terms-receipt.md)) is an operator's signed statement about one request. Its signature shows who made it. Its `served_at` field does not show when, because whoever can forge the signature can write any time.

That matters when a signature algorithm is retired. [ADR-010](../../docs/decisions/010-cryptographic-suites.md) keeps a receipt verifiable after its suite stops being used for signing, provided the receipt is shown to predate the cutoff by something other than its own signature.

An **anchor** is that evidence. Once a day the operator computes one hash over that day's receipts and writes it to Cardano. A receipt that is covered by the hash existed no later than the block that carries it.

An anchor shows an upper bound on a receipt's age. It does not show that the receipt is valid, that the operator kept its conditions, or that the request happened when `served_at` says.

## Terms

- **Batch**: the receipts an operator recorded between two closes. The operator closes a batch once a day.
- **Leaf**: one 32-byte value in the batch's ordered list. A leaf stands for one receipt, or is padding.
- **Root**: the one hash that commits to the ordered list of leaves. It is the root of a Merkle tree, a tree of hashes in which one receipt can be checked against the root with a short list of other hashes.
- **Path**: that short list of hashes for one leaf.
- **Anchor**: the Cardano transaction that carries a root.
- **Proof**: what an end-user's agent keeps for one receipt, as [The proof](#the-proof) defines it.

## Pinned versions

Neither document this page builds on is final, so the page follows each at one fixed commit:

- CIP-0190 at [`58b4dd1`](https://github.com/cardano-foundation/CIPs/blob/58b4dd1417e139595dfabc92467d49bb3ffc0a07/CIP-0190/README.md) of `cardano-foundation/CIPs`.
- The inclusion certificate at [`a51bad8`](https://github.com/cardanowall/label-309/blob/a51bad8d31669ccbf533bac6ec8c39dd38ff0388/spec/inclusion-certificate.md) of `cardanowall/label-309`.

A later change to either document does not change this page. Following a newer commit is a change to this page, and it gets a new version when it changes what is written or accepted.

## The on-chain record

An anchor is a plain Cardano transaction. It uses no script. Its metadata carries one Proof of Existence record as [CIP-0190](https://cips.cardano.org/cip/CIP-0190) defines it, under metadata label 309.

The record is CIP-0190's list commitment with no other content:

```
{ "v": 1, "merkle": [ { "alg": "rfc9162-sha256", "root": h'<32 bytes>', "leaf_count": <n> } ] }
```

- The record has no `items`, no `uris`, no `sigs` and no `enc`.
- The body is canonical CBOR and travels as an array of byte strings of at most 64 bytes each, as CIP-0190 requires.
- A transaction carries one record, so one transaction anchors one batch.

CIP-0190 calls this a producer-only commitment: the list of leaves stays with the operator.

NOTE: A generic CIP-0190 verifier cannot confirm this record without the list of leaves. It reports the record as unverifiable, or as failed when it does not support list commitments. An end-user's agent checks one receipt with [Verification](#verification) below.

## The tree

The tree is `rfc9162-sha256`: the binary Merkle tree of [RFC 9162, section 2.1.1](https://www.rfc-editor.org/rfc/rfc9162#section-2.1.1) with SHA-256, over an ordered list of 32-byte leaves. CIP-0190 gives the construction and the inclusion check, `verify_inclusion`, in full. This page adds nothing to either.

### A receipt's leaf

The leaf for a receipt is the SHA-256 of the structure `spal/anchor-leaf/v1`, which [`preimage-encoding.md`](preimage-encoding.md) registers and encodes:

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/anchor-leaf/v1` |
| 1 | `salt` | fixed | 32 B | Random bytes the operator draws for this one leaf |
| 2 | `receipt` | var | — | The canonical bytes of the receipt, the bytes its signature covers |
| 3 | `signature` | var | — | The receipt's signature |

The operator names a receipt among its batches by the SHA-256 of the structure `spal/anchor-receipt/v1`, also registered there: the same receipt bytes and signature with no salt. The name is how the operator finds a receipt's leaf when a proof is asked for. It is never written on chain or put in a proof, because a name with no salt can be tested against a guessed receipt.

The salt stops a reader from testing guesses. A path contains hashes that cover other receipts in the batch, and a receipt for a refused or repeated request can be guessed. With a salt, a hash in a path reveals nothing about the receipt behind it.

### Padding

On chain, `leaf_count` is public. The operator hides the number of receipts by adding padding leaves.

- The list has `max(1024, p)` leaves, where `p` is the smallest power of two that is at least the number of receipts.
- The operator shuffles receipts and padding into a random order before it builds the tree. A leaf's position then reveals nothing about how many receipts the batch holds.
- A day with no receipts is anchored as 1,024 padding leaves.

A batch therefore reveals its size only as a power of two, and nothing below 1,024.

The operator draws 32 random bytes for each batch, the **batch secret**. The padding leaf at position `i` of the list is `HMAC-SHA-256(batch secret, i)`, with `i` as a 4-byte big-endian integer. Without the secret, a padding leaf cannot be told from a receipt's leaf.

An operator can later show that a batch held no more than a given number of receipts. It gives an auditor the batch secret and the ordered list of leaves. The auditor checks that the list gives the root on chain, recomputes the padding leaf for every position, and counts the positions that differ. That count is an upper bound, because a leaf that is not padding need not be a receipt. The list reveals nothing about any receipt, because each receipt's leaf is salted.

### What the operator keeps

The operator keeps, for every batch: the ordered list of leaves, the batch secret, the name, place and salt of each receipt's leaf, and the anchor's transaction. It writes these to disk before it submits the transaction.

NOTE: Without the ordered list, no path can be computed and the anchor proves nothing for any receipt. The operator must keep the list for as long as a receipt in it may need a proof, and for [Renewal](#renewal).

## Schedule

- The operator closes a batch once a day, at a time it chooses and keeps to.
- The operator writes every receipt it signs to a durable record of its own, and gives the receipt out only once it is there. A receipt that an end-user holds is therefore in that record.
- Every receipt in that record enters exactly one batch: the next one to close after the operator recorded it. Neither the moment of signing nor the receipt's `served_at` plays a part in this. Recording is the step the operator can show afterwards from its own record, and the moment of signing leaves no trace.
- The operator submits the anchor within 24 hours of the close.
- The operator anchors every day, with or without receipts.

A fixed schedule reveals that the operator is running, and nothing about its traffic.

The operator therefore submits a receipt's anchor within two days of recording the receipt, and so within two days of giving it out: at most one day until the batch closes, and at most one more until submission. The proof exists once the anchor's block is settled, which a failed submission delays. Until then, the end-user's agent has only its own storage as evidence of the receipt's age, which ADR-010 also accepts.

If a submission fails, the operator retries with the same list of leaves. A late anchor is still an anchor, and it shows the later block.

## The proof

A proof is a JSON object. It wraps an inclusion certificate, the format that the CIP-0190 tooling defines for showing that one leaf is under a root ([inclusion certificate](https://github.com/cardanowall/label-309/blob/a51bad8d31669ccbf533bac6ec8c39dd38ff0388/spec/inclusion-certificate.md), JSON form, `label-309-inclusion-certificate-v1`). It adds the three things a certificate does not carry.

| Field | What it says |
|---|---|
| `version` | `1` |
| `certificate` | An inclusion certificate with exactly one item, the leaf of this receipt |
| `salt` | The salt of this receipt's leaf, in hex |
| `transaction` | The anchor's complete transaction, as the CBOR bytes the network accepted, in hex |
| `block_hash` | The hash of the block that holds the transaction, in hex |

The certificate's optional `anchor.block_height` and `anchor.slot` are required here.

A tool that reads inclusion certificates can check the `certificate` field as it stands. It shows that the leaf is under the root and that the root is in the named transaction. It cannot show that the leaf stands for the receipt, which needs the salt, and it trusts an explorer for the transaction. The three added fields are what [Verification](#verification) needs to go further.

The operator serves a proof on request to the end-user's agent that holds the receipt. How the request travels is not specified yet (see [Open questions](#open-questions)). The agent stores the proof beside the receipt, under the same key.

## Verification

An end-user's agent accepts a proof for a receipt it holds only when all of the following hold. Names such as `merkle.root` are fields of the certificate.

1. `version` is `1`. The certificate's `format` is `label-309-inclusion-certificate-v1`, its `merkle.tree_alg` is `rfc9162-sha256`, its `anchor.chain` is `cardano`, its `anchor.metadata_label` is `309`, and it has exactly one item. The agent ignores a member that this page and the certificate's format do not define.
2. The agent computes the leaf from `salt`, the receipt's canonical bytes and its signature. The item's `leaf` equals it.
3. `verify_inclusion` over the leaf, the item's `index`, `merkle.tree_size` and the item's `proof` returns `merkle.root`. The agent ignores the item's `verified` field.
4. The transaction's metadata holds exactly one label-309 record. Read from the transaction's own bytes, the record is the one [The on-chain record](#the-on-chain-record) defines and nothing more: one `merkle` entry whose `alg` is `rfc9162-sha256`, whose `root` equals `merkle.root`, and whose `leaf_count` equals `merkle.tree_size`. A record has one canonical encoding, so the agent can compare bytes.
5. The record is in auxiliary data that the transaction commits to. Auxiliary data is the part of a transaction that holds its metadata, alone or beside scripts. The Blake2b-256 hash of the whole auxiliary data, over its bytes as the transaction gives them, equals the auxiliary data hash in the transaction body. The agent checks this hash before it reads the metadata.
6. The transaction's ID, the Blake2b-256 hash of its body, equals `anchor.tx_hash`. The transaction is in the block that `block_hash` and `anchor.block_height` name, on the network that `anchor.network` names.
7. The block is settled. The threshold is the agent's to choose and document. CIP-0190 recommends at least 15 blocks.

The receipt then existed no later than the block's time. The agent takes that time from the chain, and not from the certificate's `anchor.block_time`.

### What step 6 rests on

A Cardano block header holds one hash of the whole block body. It offers no short proof that one transaction is in a block ([CIP-0178](https://cips.cardano.org/cip/CIP-0178) proposes one). The agent therefore checks step 6 in one of two ways:

- It fetches the block from a node and hashes it. This trusts no one for the block's content.
- It asks one or more indexers. This trusts them.

Either way, the agent trusts its source for which chain is the real one. The proof keeps the block's height and hash so that the same check can be made later against a checkpoint the verifier trusts. ADR-010 records why that matters: Cardano's own move to post-quantum signatures is not settled.

## What an anchor reveals

To anyone who reads the chain:

- The wallet that pays for the anchors, and so that one party anchors daily.
- The size of each batch as a power of two, and nothing below 1,024.

To an end-user who holds a proof: nothing about any other receipt.

An anchor names no operator and no end-user, and carries nothing derived from a request.

## What an operator can and cannot do

- It cannot give a receipt an earlier date than its anchor. The block's time is an upper bound that the operator does not control.
- It can leave a receipt out of a batch, or refuse to serve a proof. The end-user's agent then has no proof for that receipt, can see that it has none, and falls back on its own storage.
- It can anchor receipts it never issued. That harms no one.
- It cannot pass a receipt off as padding to an auditor once it reveals the batch secret, so it cannot understate a batch. It can overstate one with leaves that are neither, and it can refuse to reveal the secret.

## Renewal

SHA-256 is the only tree hash CIP-0190 offers, and Cardano names every transaction and block by a 256-bit hash. An anchor is as strong as those hashes and no stronger.

When a stronger tree or a stronger chain commitment is available, the operator anchors again: a new anchor that covers each earlier batch's list of leaves and its earlier anchor. The earlier proof shows the receipt existed by the first block, and the new anchor carries that forward under the stronger hash. This must happen while the earlier hash is still trusted.

The format of a renewal anchor is not specified yet.

## Open questions

- **Transport for proofs.** How the end-user's agent asks the operator for a proof, and whether the operator can push one.
- **Identity transitions.** ADR-010, point 7, needs evidence of age for a record that moves an identity to a new suite. This page does not anchor those records.
- **Other records.** This page anchors receipts. The operator's record also holds refusals and failed requests, and the end-user's agent keeps its own record of each model call. CIP-0190 lets one record carry several list commitments, so these could be added without a second transaction. Step 4 of [Verification](#verification) refuses a record that holds more than the one commitment, so a proof for such a record needs a new `version`. This question must be settled before the check ships in the end-user's agent, because after that every agent has to be updated before an operator writes such a record.
- **Anchoring by the end-user's agent.** An end-user who anchors their own records does not depend on the operator, and needs a funded wallet.
- **Renewal format.**
- **CIP-0190 is a proposed standard with one implementation.** Its author confirmed in [cardano-foundation/CIPs#1379](https://github.com/cardano-foundation/CIPs/issues/1379) that version 1 fixes the root at 32 bytes, that no version 2 is scheduled, and that padding with random leaves is valid. The inclusion certificate is an informative companion document in the implementation's repository, and the CIP does not link it yet. If either changes before the standard is adopted, anchors already made still show age, because the evidence is the hash in the block.

## References

- [CIP-0190](https://github.com/cardano-foundation/CIPs/blob/58b4dd1417e139595dfabc92467d49bb3ffc0a07/CIP-0190/README.md): Proof of Existence Transaction Metadata, at the pinned commit
- [CIP-0010](https://cips.cardano.org/cip/CIP-0010): the metadata label registry, where label 309 is reserved
- [Inclusion certificate](https://github.com/cardanowall/label-309/blob/a51bad8d31669ccbf533bac6ec8c39dd38ff0388/spec/inclusion-certificate.md): the format a proof wraps, at the pinned commit
- [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162): the Merkle tree
- [ADR-010](../../docs/decisions/010-cryptographic-suites.md): suites, and how a record's age is shown
- [`terms-receipt.md`](terms-receipt.md) and [`preimage-encoding.md`](preimage-encoding.md)
