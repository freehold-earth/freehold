# ADR-010: Cryptographic Suites, and Paired Classical plus Post-Quantum Algorithms

**Status:** Accepted
**Date:** 2026-12-16
**Decision:** Freehold names its cryptography in numbered suites. Each suite is one fixed set of algorithms, and each signed structure version belongs to exactly one suite. Suite 1 is what exists today (Ed25519 with SHA-256). Suite 2 signs with a pair, ML-DSA-87 and ECDSA P-384, as RFC 10073 defines it. A suite can stop being used for signing while records already made under it stay verifiable, provided their age is shown by something other than their own signature. New key exchange is paired from its first version.

## Context

Every identity, authorization record, approval and terms receipt in Freehold is signed with Ed25519. Nothing in the specification says how that changes.

A large quantum computer would break Ed25519. Until December 2026 that was the whole concern, and published timetables gave years to act. Two statements changed the planning assumption:

- On 3 December 2026 NIST said it "will soon release a revised and more aggressive deprecation timeline" ([NIST](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)). The current one lists EdDSA as deprecated after 2030 and disallowed after 2035 ([IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)).
- On 5 December 2026 Anthropic and OpenAI said they had "found weaknesses in some of the cryptography that protects the internet" ([joint statement](https://www.anthropic.com/news/joint-statement-cryptography)). They named no algorithm. They said there is no immediate threat and that NIST's post-quantum standards are not affected.

Whether Ed25519 is affected is not known. This record therefore assumes that any single algorithm, classical or post-quantum, may have to be retired at short notice.

Three parts of the current design stand in the way:

- The [preimage specification](../../spec/protocols/preimage-encoding.md) says a retired registry entry "MUST NOT be produced or accepted by any implementation". Applied to a signature algorithm, that voids every receipt and authorization signed before the retirement.
- A `did:key` contains the whole public key. An ML-DSA-87 public key is 2,592 bytes, so the identifier would run to thousands of characters.
- The [federation protocol](../../spec/protocols/federation.md) has a `KeyExchange` step with no algorithm behind it.

## Decision

> **Amendment 2026-12-27 (#15):** Points 6 and 10 now say how a chain commitment is made. It is a daily Merkle root in a [CIP-0190](https://cips.cardano.org/cip/CIP-0190) record. The [audit anchor protocol](../../spec/protocols/audit-anchor.md) specifies this for terms receipts only. A chain commitment for an identity transition (point 7) is not designed yet, so the only evidence of a transition's age today is the verifier's own storage. Point 6 said each commitment "keeps its inclusion proof". That described one proof, and there are two links to show. Cardano offers a short proof for neither the second link nor a hash longer than 256 bits, so point 6 now states what is kept and point 10 states the hash.

1. **Suites are numbered and fixed.** A suite names a signature scheme and a hash. The domain separator of a signed structure, such as `spal/receipt/v1`, names the structure and, through the registry, its one suite. There is no algorithm field in a message and no negotiation. Moving a structure to another suite gives it a new version.

   | Suite | Signature | Hash for off-chain commitments | State |
   |-------|-----------|--------------------------------|-------|
   | 1 | Ed25519 | SHA-256 | active |
   | 2 | `id-MLDSA87-ECDSA-P384-SHA512` ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)) | SHA-384 | to be implemented |

   Stored encrypted data follows the same rule: each stored entry carries a format version, and each version means one fixed set of algorithms and parameters.

2. **The next signature is a pair, and both halves must verify.** Suite 2 uses the composite scheme of RFC 10073 unchanged, over the existing preimage bytes. A verifier never accepts one half alone. A key made for the pair is never used outside it.

3. **An end-user's identity is named by a hash of its keys.** A suite 2 root or ephemeral identity uses `did:peer` method 4, whose short form is a hash of a document that holds the public keys ([specification](https://identity.foundation/peer-did-method-spec/)). The long form carries the document and is sent on first contact. A verifier checks the hash before it uses any key in the document, bounds the document's size, and stores the document against the short form. `did:key` stays for suite 1.

   An operator or business publishes its suite 2 key in a `did:web` document instead. `did:peer` is meant for private relationships, and its specification says it is "not suitable for anywise use cases, which are usually public by intent". An operator with no domain can use it only where the end-user's agent is configured with the long form directly.

4. **A `did:peer` root identity also commits to an update key from a different family.** The update key is SLH-DSA, whose security rests only on hash functions ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)). Its public half is in the document that the identifier is a hash of, so it cannot be swapped later. These rules stop it from becoming an easier way in than the everyday key:

   - It signs one structure only, a transition record that names the old identity and its replacement. Every verifier refuses it for anything else. It decrypts nothing.
   - Until the everyday key's suite is refused, the update key moves nothing alone. Point 7 gives the rule for each state.
   - A verifier takes the suite's state from its own list. No message can change that list.
   - It never enters the vault, the agent's storage or a server. The agent creates it, hands it to the end-user once to keep offline, and erases its copy.
   - If a verifier sees two transitions from one identity to different replacements, it accepts neither and reports the conflict. The exception is a transition it accepted before the suite was refused, which stands.

   Ephemeral identities do not have an update key. Neither does a root that is an external account (`did:plc` or `did:web`, [ADR-009](009-atproto-root-identity.md)), because whoever controls that account can already replace the key it publishes. Such a root changes suite by publishing a new key binding.

5. **A suite has a signing state and an acceptance state.**

   | State | May sign | Existing signatures |
   |-------|----------|---------------------|
   | active | yes | accepted |
   | verify-only | only a transition signed with the update key as well (point 7) | accepted if the record is shown to predate the cutoff |
   | refused | no | not accepted |

   The specification records each suite's state and its cutoff date. An end-user or operator can configure a stricter state than the specification, never a looser one.

   A structure version that was replaced only to change suite follows its suite's state. The existing "MUST NOT be produced or accepted" rule still applies to a version that was replaced for any other reason, and to every entry that is retired today.

6. **A record's own signature and timestamp do not prove its age.** Two things do. The first is the verifier's own storage, when the verifier received and kept the record before the cutoff. The second is a commitment on a public chain (#15): a hash over a batch of records, written to Cardano in a transaction's metadata.

   Two links tie a record to a block, and the record's holder keeps the evidence for both. The first is the path from the record to the batch's hash. The second is the transaction itself, with the height and hash of its block. Cardano has no short proof that a transaction is in a block, so the second link is checked against the whole block, now or later against a checkpoint the verifier trusts.

   A commitment is renewed. Before its hash stops being trusted, the batch is committed again under a stronger one.

7. **An identity moves once, by a signed transition.** What a verifier needs depends on the state of the old identity's suite:

   | State of the old suite | Identity with an update key | Identity without one |
   |------------------------|-----------------------------|----------------------|
   | active | both signatures | everyday signature |
   | verify-only | both signatures | everyday signature, and the transition is shown to predate the cutoff |
   | refused | update signature | cannot move |

   After a verifier has accepted a transition, it refuses later signatures from the old identity, whatever the suite, unless point 6 shows that they predate the transition.

8. **Verification ships before signing.** Every verifier accepts suite 2 before any component produces it. Suite 1 becomes verify-only once the end-user's agent, the operator's proxy and the identity package all sign with suite 2, and a migration period announced in advance has passed. If Ed25519 is shown to be weak, the cutoff can come sooner.

9. **Key exchange is paired from its first version.** Federation and any later key wrapping use HPKE with `MLKEM1024-P384`. No classical-only version is defined. Network links follow #188.

10. **On-chain formats follow the chain.** A hash that a Cardano script recomputes stays at 256 bits, because Plutus offers nothing longer. Midnight's proofs and both chains' transaction signatures are outside Freehold's control. The hash of a chain commitment (point 6) is SHA-256 in every suite. Cardano names each transaction and block by a 256-bit hash, so a longer hash inside the commitment would not make the evidence stronger.

## Rationale

**Why a pair.** ML-DSA is young, and new results against structured lattices were published in November 2026. Classical signatures may be weaker than believed. A forger has to break both halves. Germany's BSI "recommends the use of a quantum-safe signature scheme only in combination with a classic signature scheme" ([TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.html), version 2026-01).

**Why ML-DSA-87.** It is the only ML-DSA size in the NSA's suite for national security systems, and one of the two that BSI recommends.

**Why P-384 and not Ed25519.** RFC 10073 defines no pair of ML-DSA-87 with Ed25519. It recommends the P-384 pair where only the highest NIST security level is allowed. P-384 is also in the NSA suite, and Ed25519 is not. Keeping Ed25519 would mean either a home-made combination or the smaller ML-DSA-65.

**Why no algorithm field.** A field in the message lets the sender influence how the message is checked. The domain separator already sits inside the signed bytes, so binding the suite to it adds no new parsing and leaves nothing to downgrade.

**Why `did:peer` for end-users.** [ADR-008](008-positioning-nightframes-passport.md) rules out a Freehold DID method. `did:peer` method 4 already gives a short, hash-based identifier that resolves without a network. It cannot be updated, which suits an identity that moves by a signed transition. It is not public, which suits a root that only chosen verifiers see.

**Why an update key.** Once a quantum computer exists, the P-384 half is gone and the pair rests on lattices alone. An update key from a third family lets an end-user move their identity even if both halves of the pair fail. KERI, an identity protocol, also commits to its [next keys in advance](https://trustoverip.github.io/kswg-keri-specification/). Input Output's chief scientist [recommends the same preparation](https://www.iog.io/news/threats-against-cryptography-and-the-case-for-agility): a separate key, "using a conservative signature scheme reserved only for authorizing updates".

## Alternatives Considered

### ML-DSA alone

Simpler, and one migration fewer. The UK's NCSC prefers a single move to post-quantum signatures. Rejected because a single break would expose every record, and the classical half adds only about 200 bytes to about 7,200.

### Two separate signatures with two credentials

The NSA prefers this for its own systems, and it lets old verifiers ignore the new signature. Rejected because a verifier that checks only one of the two would look correct, and the composite scheme makes that mistake impossible.

### SLH-DSA for everything

The most conservative choice. Rejected for everyday signing because the smallest signature is 7,856 bytes, and neither Go's standard library nor Python's `cryptography` package provides it.

### A `did:key` that holds the pair

Keeps the current format. Rejected for its size, and because no registered key code for this pair was found.

### An update key that can move an identity alone at any time

Simpler, and it would also help an end-user who lost the everyday key. Rejected because anyone who found the offline copy could take over the identity on any day, without attacking any cryptography.

### No update key

One key fewer to lose or steal. Rejected because the end-user would have no way to prove a move once the everyday key can be forged, and the commitment cannot be added after that.

### Wait for NIST's revised timetable

Rejected. No choice here depends on the date, and point 5 allows any date to be applied later.

## Consequences

### Positive

- An algorithm can be retired by changing its state, without voiding records that can still be trusted.
- Suite 2 needs no new dependency in Go 1.27, Python or Node 24. Each provides ML-DSA-87 and P-384.
- The vault (#187) and transport (#188) work have a rule to follow.

### Negative

- A signature grows from 64 bytes to about 4,700, and a public key from 32 to about 2,700. QR codes and HTTP headers cannot carry them.
- The composite is assembled from two library calls in three languages, so it needs the RFC's test vectors in all three.
- Browser support for ML-DSA has not been established. Suite 2 signing happens in the end-user's agent, and browser code that signs today has to move there.
- The classical half will itself be disallowed one day, which means a second migration.

### Risks

- **Cardano as evidence of age is incomplete.** [CIP PR #1371](https://github.com/cardano-foundation/CIPs/pull/1371), section 2.8, says a future attacker could forge old signatures "to construct a competing history". It says of the protections against this: "These mechanisms remain open work." Until that is settled, a chain commitment proves age only to a verifier that has a trusted checkpoint.
- **The chain commitment follows a proposed standard.** CIP-0190 has one implementation and is not yet adopted. A commitment made under it still shows age if the standard changes, because the evidence is the hash in the block. Other tools may then no longer read it.
- **If Ed25519 fails before suite 2 ships, there is nothing to move to.** Suite 2 verification is the first implementation step for this reason.
- **`did:peer` has little activity.** Its specification is a v1.0 draft whose repository last changed in May 2025. Only its hash construction is used, which a verifier can implement alone. That hash is fixed at SHA-256.
- **Paired HPKE is still a draft.** The [IETF draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) can still change its identifiers. Nothing in Freehold uses it yet.
- **A stolen update key becomes dangerous once the everyday key's suite is refused.** A thief could then race the owner to move the identity. The conflict rule turns that into a blocked identity, not a stolen one, for any verifier that sees both. The defense is to move while both keys still count.
- **A lost update key cannot be replaced.** The identity keeps working, but it cannot be moved, and its owner has to start a new one.
- **Today's identities have no update key.** Their move to suite 2 is signed by Ed25519 alone, so it has to happen before suite 1 becomes verify-only. An identity that misses the cutoff has to start again, and an early cutoff makes that more likely.
- **SLH-DSA support is uneven.** Node 24.8 and later has it built in. Go and Python would need a dependency to verify a transition record, and that choice is not made here.

## References

- [ADR-008](008-positioning-nightframes-passport.md) and [ADR-009](009-atproto-root-identity.md): identity decisions this one builds on
- [Preimage encoding](../../spec/protocols/preimage-encoding.md) and [terms receipt](../../spec/protocols/terms-receipt.md): the signed structures
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): ML-KEM and ML-DSA
- [Audit anchor protocol](../../spec/protocols/audit-anchor.md): how a chain commitment is made and checked
- [RFC 9955](https://www.rfc-editor.org/rfc/rfc9955.html): how paired signatures can fail
- freehold#186 (this decision), #15 (time record), #187 (vault), #188 (transport)
