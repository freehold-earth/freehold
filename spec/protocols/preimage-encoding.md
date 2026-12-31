# Canonical Preimage Encoding

Version: 1.9

## Changelog

- **1.9** — Added the audit anchor receipt name (`spal/anchor-receipt/v1`,
  #15): what an operator hashes to name one terms receipt among its batches.
  Two fields, the receipt's signed bytes and its signature: the leaf of
  structure 7 without the salt. It is hashed, not signed. Existing structures
  are unchanged; test vectors regenerated with one worked encoding for the new
  structure.
- **1.8** — Added the audit anchor leaf structure (`spal/anchor-leaf/v1`,
  #15): what an operator hashes to place one terms receipt in a daily batch
  whose root is written to Cardano. Four fields: a salt, the receipt's signed
  bytes and its signature. It is hashed, not signed; the protocol around it is
  `audit-anchor.md`. Existing structures are unchanged; test vectors
  regenerated with one worked encoding for the new structure.
- **1.7** — Added the terms receipt structure (`spal/receipt/v1`, #147): what
  an operator signs for one request it served under a terms hash, so the
  end-user has the operator's own commitment beside their own record. Twelve
  fields, among them a nonce the end-user's agent mints so a receipt covers one
  request and a keyed commitment to the request that only the end-user can
  open; the protocol around it is `terms-receipt.md`. Existing structures
  are unchanged; test vectors regenerated with two worked encodings for the
  new structure.
- **1.6** — Added the DID approval attestation structure
  (`spal/did-approval/v1`, #110): what an ephemeral DID's holder signs to
  approve one verification request, so an agent or verifier can check that
  whoever named the DID holds its key and bound it to that request. Three
  fields, all variable-length. Existing structures are unchanged; test vectors
  regenerated with one worked encoding for the new structure.
- **1.5** — Bumped the DID authorization record to `spal/did-authorization/v2`
  (#92): one field appended, `root_key_id`, naming the root key binding record
  the signing key was published under when the root DID is not a `did:key`
  (external roots such as `did:plc` or `did:web`); empty otherwise. The `/v1`
  entry is retired: it shipped in freehold-preimage 0.3.0 and identity 0.3.0,
  so records signed over it no longer verify. Test vectors regenerated; one
  vector added for an external root.
- **1.4** — Pinned how a text field becomes bytes (#83): UTF-8 as given, no
  byte-order mark, well-formed Unicode only, and no normalisation. Encoders
  reject a lone surrogate or a leading U+FEFF rather than repairing them. The
  reference encoder gains `encode_text` and `decode_text`; the vector file gains a validation
  entry and two authorization-record vectors whose purpose differs only in
  normalisation form. No structure or field order changed.
- **1.3** — Added the DID authorization record structure
  (`spal/did-authorization/v1`, #30): the record an identity layer signs to
  link an ephemeral DID to its root. Previously the identity package signed a
  JSON serialisation with no domain separator and no pinned canonical form.
  Existing structures are unchanged; test vectors regenerated with one worked
  encoding and a DID-boundary re-partitioning case for the new structure.
- **1.2** — Renamed the domain separators from the `PCI/` product namespace to
  the `spal/` protocol namespace (#55): `spal/commit/v1`, `spal/pubin/v2`,
  `spal/payment/v2` and `spal/did-envelope/v1`, with the retired `/v1`
  entries renamed the same way. Structures and field order are unchanged. The
  `PCI/` strings are retired: they shipped in freehold-preimage 0.2.0 and
  contracts 0.2.0 and MUST NOT be produced or accepted. Test vectors
  regenerated. The vector fixtures also moved off the retired `did:pci`
  method (#56): owners and senders are `did:key`, and policy ids take the
  `spal:{owner DID}:{name}` form, so the bytes of the commitment and envelope
  vectors and of the repartition case changed with their field values.
- **1.1** — Amended the S-PAL public-input and payment-commitment structures to
  match the deployed Cardano validator (pci-contracts PR #16): added
  `spend_ref_hash`, renamed `policy_hash` to `policy_content_hash` and pinned
  its Cardano profile, and made `currency` a variable-length chain-settlement
  field so Cardano native assets are expressible, with that field's internal
  layout pinned as a normative encoder rule. Both structures were bumped
  to `/v2` registry entries; the `/v1` entries are retired and were never
  implemented by any downstream repository.
- **1.0** — Initial version.

## Overview

Every signed or committed multi-field preimage in Freehold — S-PAL policy
commitments, zero-knowledge public inputs, and DID-signed request envelopes —
MUST use the canonical encoding defined here. The encoding guarantees
**injectivity**: no two distinct field tuples ever serialize to the same bytes.

This requirement comes from [ADR-007](https://github.com/freehold-earth/freehold/blob/main/docs/decisions/007-cardano-midnight-interop-path.md).
Its origin is the 21 July 2026 Wanchain `TreasuryCheck` exploit, in which
fourteen variable-length fields were raw-concatenated with no boundaries, so
distinct field tuples produced identical bytes, identical hashes, and reusable
signatures — re-partitioning an authorization for ~3,110 NIGHT into one for
203M+ with no key compromise.

An encoding is **non-injective** when two different field tuples serialize to
the same bytes. Concatenating variable-length fields without boundaries does
exactly this: `("alice", "bob123")` and `("aliceb", "ob123")` both yield
`alicebob123`. A signature over one authorizes the other.

Two properties are distinct and both required:

- **Domain separation** stops a commitment valid in one context being replayed
  in another. It does nothing about ambiguity *within* a context.
- **Injectivity** stops fields being re-partitioned within a context.

The domain separator is not exempt from injectivity: a variable-length
separator concatenated ahead of unprefixed fields is itself part of the
ambiguity. Under this spec the separator is simply the first length-prefixed
field, so it is covered by the same rule as everything else.

## The Encoding Rule

A preimage is the concatenation, in schema-defined order, of its fields:

1. **Variable-length field** — emitted as a **4-byte big-endian unsigned length
   prefix** followed by the raw field bytes:

   ```
   uint32_be(len(field)) || field
   ```

2. **Fixed-width field** — emitted raw, with no prefix, at the exact width
   pinned by the field's schema:

   ```
   field   // where len(field) == schema-defined width, always
   ```

3. **Domain separator** — the first field of every preimage. It is
   variable-length, so it is length-prefixed like any other variable-length
   field (rule 1).

That is the entire rule. There are no other cases.

### Why fixed-width fields need no prefix

A field whose width is fixed by the schema (a 28- or 32-byte hash, an 8-byte
integer) cannot be re-partitioned against its neighbours, because its boundary
is known from the schema rather than from the byte stream. Fixed-width fields
therefore concatenate injectively without a prefix.

This exemption is **schema-driven, never value-driven**. A field is fixed-width
only if this specification (or a downstream spec that owns it) pins its width.
An implementation MUST emit exactly that width and MUST reject any value of a
different width. "It happens to be 32 bytes this time" is not fixed-width.

### Length-prefix rules (normative)

- The length prefix is a **uint32 big-endian** integer.
- The maximum length of any variable-length field is `2^32 - 1` (4294967295)
  bytes.
- An encoder MUST reject a variable-length field longer than the maximum. It
  MUST NOT wrap, truncate, or otherwise coerce the length — doing so
  reintroduces the ambiguity this encoding exists to remove.
- An empty variable-length field is still emitted with its length prefix
  (`00000000`). Empty is a distinct, valid value; it is not the same as an
  absent field. All fields listed for a structure version are mandatory.

### Text fields (normative)

Several variable-length fields carry text: DIDs, policy ids, actions, context
scopes, purposes, and the authorization record's timestamps, which it
records as text (the request envelope's are fixed-width integers). A text
field's bytes are the
**UTF-8 encoding of the value as given**:

- **No byte-order mark.** An encoder MUST NOT prepend U+FEFF and MUST reject
  a value that begins with U+FEFF, because that character cannot be told apart
  from a byte-order mark. A decoder never strips one.
- **Well-formed only.** An encoder MUST reject a value that is not a sequence
  of Unicode scalar values (a lone UTF-16 surrogate), and a decoder reading a
  text field back MUST reject bytes that are not well-formed UTF-8 (an invalid
  sequence, a surrogate code point encoded as three bytes). Neither repairs by
  substitution: replacing with U+FFFD maps distinct inputs to the same bytes,
  which is the ambiguity this encoding exists to remove.
- **No normalisation.** An encoder MUST NOT apply NFC, NFD or any other
  Unicode normalisation, and a verifier compares bytes as given. Two values
  that look alike but differ in code points are different values and encode
  differently.

Normalisation is deliberately not this layer's job. A preimage must be
reproducible from its bytes alone: an on-chain validator compares bytes and
cannot normalise, and an encoder that rewrote its input would sign different
bytes from the ones it was shown. Where an identifier's equality should not
depend on normalisation form, the layer that defines the identifier constrains
or normalises it before it reaches the encoder. DID method-specific ids are
ASCII by DID Core, and policy owners are DIDs, so in practice only free-text
fields carry non-ASCII: the policy name part of a policy id, an envelope's
action, a record's purpose or verification type, a context scope. Those sign
as typed.

### What this spec does not pin

**Injectivity is a property of the encoding, not of the hash.** This
specification defines the encoding and deliberately does **not** choose a hash
function. ADR-005's reconstruction pattern uses `Blake2b-256`; BlockSec's
analysis of the Wanchain exploit recommends `Sha3_256`. Either preserves the
injectivity established here; switching between them changes nothing about it.
The hash choice belongs with the circuit and contract work, where
field-element widths and on-chain costs decide it, and is owned by the
downstream components (contracts, zkp).

## Domain-Separator Registry

The domain separator is a fixed ASCII namespace string with an embedded
version. The registry below is the single source of truth; a repository MUST
use one of these strings verbatim and MUST NOT invent its own.

| Domain separator | Structure | Status |
|------------------|-----------|--------|
| `spal/commit/v1` | S-PAL policy commitment | active |
| `spal/pubin/v2` | S-PAL zero-knowledge public input | active |
| `spal/did-envelope/v1` | DID-signed request envelope | active |
| `spal/did-authorization/v2` | DID authorization record | active |
| `spal/did-approval/v1` | DID approval attestation | active |
| `spal/receipt/v1` | Terms receipt | active |
| `spal/anchor-leaf/v1` | Audit anchor leaf | active |
| `spal/anchor-receipt/v1` | Audit anchor receipt name | active |
| `spal/payment/v2` | Payment commitment (nested in the public input) | active |
| `spal/did-authorization/v1` | superseded by `/v2` (#92), which appends `root_key_id`; shipped in freehold-preimage 0.3.0 and identity 0.3.0 | retired |
| `spal/pubin/v1` | reserved; this namespace's `/v1` was superseded by `/v2` (as `PCI/spal-pubin/v1`) before any implementation existed | retired |
| `spal/payment/v1` | reserved; this namespace's `/v1` was superseded by `/v2` (as `PCI/spal-payment/v1`) before any implementation existed | retired |
| `PCI/spal-commit/v1` | renamed `spal/commit/v1` (#55); shipped in freehold-preimage 0.2.0 | retired |
| `PCI/spal-pubin/v2` | renamed `spal/pubin/v2` (#55); shipped in freehold-preimage 0.2.0 and contracts 0.2.0 | retired |
| `PCI/spal-payment/v2` | renamed `spal/payment/v2` (#55); shipped in freehold-preimage 0.2.0 and contracts 0.2.0 | retired |
| `PCI/did-envelope/v1` | renamed `spal/did-envelope/v1` (#55); shipped in the 0.2.0 releases of freehold-preimage and freehold-agent | retired |

A registry entry is the whole string. The version suffix is a counter within
its namespace and carries no compatibility claim across namespaces:
`spal/pubin/v2` and `PCI/spal-pubin/v2` are distinct entries with no byte
relationship. A new context or a breaking change to an existing structure gets
a new registry entry (bump the version suffix), never a silent reuse. The one
exception on record is the one-time namespace migration from `PCI/` to `spal/`
(this document 1.2, #55), made in place because no chain deployment or signed
data existed; it does not license future in-place edits. A retired entry MUST
NOT be produced or accepted by any implementation, whether it shipped (the
`PCI/` strings) or was only ever reserved (the `spal/…/v1` strings).

## Structures in Scope

Field order below is normative — implementations MUST encode fields in the
order listed. The **Kind** column states whether a field is variable-length
(length-prefixed, per rule 1) or fixed-width (raw, per rule 2). The bolded
fields are variable-length: they are Freehold's actual exposure to re-partitioning,
and the reason this spec exists. The remaining fields are fixed-width and were
already injective under raw concatenation.

### 1. S-PAL policy commitment — `spal/commit/v1`

Binds a policy's identity to its content. Its `content_hash` member is the
same digest the zero-knowledge public input (structure 2) consumes as
`policy_content_hash`.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/commit/v1` |
| 1 | **`policy_id`** | var | — | S-PAL policy id (`spal:{owner DID}:{name}`) |
| 2 | **`owner_did`** | var | — | DID of the policy owner (any standard method, e.g. `did:key:…`) |
| 3 | `schema_version` | fixed | 2 B | uint16 BE; `0x0100` for S-PAL `1.0` |
| 4 | `content_hash` | fixed | 32 B | Digest of the policy body (see below) |

`content_hash` is a 32-byte digest of the policy body. pci-contracts owns the
body's committed form, because the on-chain `PolicyDatum` — not the full policy
JSON — is the structure actually committed. On Cardano the body digest is
computed over the canonical PlutusData CBOR of the `PolicyDatum`
(`SerialiseData`; see [Cardano Guidance](#cardano-guidance)) — pci-contracts
MUST pin the datum shape and every off-chain reproducer MUST serialise the
identical datum to identical CBOR. From the perspective of this spec,
`content_hash` is a fixed 32-byte input, and it is the same digest the
zero-knowledge public input (structure 2) consumes as `policy_content_hash`.

### 2. S-PAL zero-knowledge public input — `spal/pubin/v2`

The public input a policy-enforcement verifier reconstructs from trusted
context (per [ADR-005](https://github.com/freehold-earth/freehold/blob/main/docs/decisions/005-cardano-l1-vs-midnight-sidechain-for-zkp.md)),
rather than accepting from the prover. This is the byte-exact form of that
reconstruction. The single variable-length member, `context_scope`, is the
field that made the pattern forgeable when concatenated raw.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/pubin/v2` |
| 1 | `script_hash` | fixed | 28 B | Blake2b-224 hash of the Plutus V3 own-script |
| 2 | `spend_ref_hash` | fixed | 32 B | Digest of the spending output reference (see below) |
| 3 | `policy_content_hash` | fixed | 32 B | Digest of the committed policy body (structure 1's `content_hash`) |
| 4 | **`context_scope`** | var | — | Data scope path (e.g. `medical/diagnosis_codes`) |
| 5 | `required_proof_hash` | fixed | 32 B | Verifier binding, from `PolicyDatum` |
| 6 | `subject_hash` | fixed | 28 B | Blake2b-224 of the requester DID |
| 7 | `access_time` | fixed | 8 B | uint64 BE, canonicalised access time |
| 8 | `payment_commitment` | fixed | 32 B | Digest of the payment commitment (below) |

`spend_ref_hash` binds the public input to the specific UTxO being spent, so a
commitment produced for one spend cannot be replayed against another UTxO
carrying an identical policy and redeemer within the same deployment. On
Cardano it is the Blake2b-256 digest of the canonical PlutusData CBOR of the
spending `OutputReference` (transaction id and output index).

`policy_content_hash` is the digest of the committed policy body defined in
structure 1 (`content_hash`): on Cardano, the Blake2b-256 digest of the
canonical PlutusData CBOR of the on-chain `PolicyDatum`. The full identity
commitment (structure 1) additionally binds `policy_id` and `owner_did`, which
exist only off-chain; an on-chain verifier commits to the policy content it can
see, and the off-chain layer anchors that content to the policy identity.

The 28- and 32-byte widths follow Cardano's Blake2b-224 script/credential
hashes and Blake2b-256 digests; a downstream circuit that pins a different
fixed width (for example a different digest, or a BLS12-381 point) remains
injective, provided the width is fixed by its schema. The width, not the
specific value, is this spec's contract.

#### Payment commitment (nested) — `spal/payment/v2`

`payment_commitment` (field 8 above) is the digest of this nested preimage.
Every field is either fixed-width or length-prefixed, so the structure is
injective by construction; the separator makes it non-collidable with any
other context.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/payment/v2` |
| 1 | `currency` | var | — | Settlement currency encoding (see registry below) |
| 2 | `amount` | fixed | 8 B | uint64 BE, amount in the currency's smallest unit |

The `currency` field's internal layout is determined by its first byte, the
currency tag:

| Tag | Currency | Field bytes |
|-----|----------|-------------|
| `0x01` | `sats` | the tag byte only |
| `0x02` | `lovelace` | the tag byte only |
| `0x03` | `usd_cents` | the tag byte only |
| `0x04` | Cardano native asset | `0x04` ‖ minting policy id (exactly 28 B) ‖ asset name (0–32 B, terminal) |

Injectivity of the preimage does not depend on the internal layout — the whole
`currency` field is length-prefixed like any variable-length field. The
internal layout is itself unambiguous because the tag and policy id are
fixed-width and the asset name is terminal.

The layout is nonetheless normative, so that a malformed currency cannot be
committed to in the first place. An encoder MUST reject a `currency` field
that:

- is empty, so no tag determines a layout;
- carries a tag outside the registry above;
- carries a tag-only tag (`0x01`–`0x03`) followed by any further bytes;
- carries tag `0x04` with fewer than 28 bytes after the tag, so the minting
  policy id is not exactly 28 bytes; or
- carries tag `0x04` with an asset name longer than 32 bytes — that is, a
  field longer than 61 bytes in total.

A rejected `currency` MUST NOT be truncated, padded, or otherwise repaired.

### 3. DID-signed request envelope — `spal/did-envelope/v1`

The envelope an agent signs when making a request. The signer's DID cryptosuite
operates on the canonical preimage bytes; a suite that needs a digest hashes
them itself, and the signature is **not** part of the preimage.

> **Status:** implemented as specified by the agent's request-envelope module
> (`agent/src/freehold_agent/envelope.py`), which encodes this field list verbatim
> and is tested byte-for-byte against the vectors below. The field set is now
> fixed for `/v1`; any change to it is a new registry entry under a bumped
> version suffix within the namespace, never an edit in place. The registry
> string itself moved from `PCI/did-envelope/v1` in the 1.2 namespace
> migration (#55); the field set did not.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/did-envelope/v1` |
| 1 | **`sender_did`** | var | — | DID of the signing agent |
| 2 | **`recipient_did`** | var | — | DID of the target agent or service |
| 3 | **`action`** | var | — | Request action (e.g. `negotiate`, `proof.submit`) |
| 4 | **`policy_id`** | var | — | Related S-PAL policy id; may be empty |
| 5 | `nonce` | fixed | 16 B | Single-use random nonce (replay protection) |
| 6 | `issued_at` | fixed | 8 B | uint64 BE, unix seconds |
| 7 | `expires_at` | fixed | 8 B | uint64 BE, unix seconds |
| 8 | `body_hash` | fixed | 32 B | Digest of the request payload |

For `/v1`, `body_hash` is an opaque 32-byte input: the envelope binds it and a
verifier checks it for equality, nothing more. How a payload is canonicalised
into that digest belongs to the agent-to-agent commerce protocol
([freehold#7](https://github.com/freehold-earth/freehold/issues/7)) and is out of
scope here until that protocol lands.

### 4. DID authorization record — `spal/did-authorization/v2`

The record a root DID signs to authorise an ephemeral DID (identity privacy
model). It is stored locally and shown only when the end-user chooses to prove
the link, so its signature must be verifiable by any implementation from the
record's fields alone. The signer's DID cryptosuite operates on the canonical
preimage bytes; the signature is **not** part of the preimage.

> **Status:** implemented by the identity package (`identity/src/preimage.ts`),
> which encodes this field list verbatim and is tested byte-for-byte against the
> vectors below.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/did-authorization/v2` |
| 1 | **`ephemeral_did`** | var | — | The DID being authorised |
| 2 | **`root_did`** | var | — | The DID that signs the record |
| 3 | **`purpose`** | var | — | Human-readable purpose text |
| 4 | **`verification_type`** | var | — | Machine-readable verification type (e.g. `age_over_18`) |
| 5 | **`verifier_did`** | var | — | DID of the verifier the ephemeral DID is for; empty when none |
| 6 | **`policy_hash`** | var | — | Reference to the governing S-PAL policy, as recorded; empty when none |
| 7 | **`metadata`** | var | — | Additional context, as RFC 8785 canonical JSON; empty when none (absent or null) |
| 8 | **`issued_at`** | var | — | ISO 8601 timestamp text, as recorded |
| 9 | **`expires_at`** | var | — | ISO 8601 expiry text, as recorded; empty when none |
| 10 | **`root_key_id`** | var | — | CID of the root key binding record the signing key was published under, as text; empty for a `did:key` root or when no binding is named |

Every field is variable-length, so every field is length-prefixed. Text fields
are the UTF-8 bytes of the text as recorded; an implementation MUST sign and
verify the same text and MUST NOT reformat a timestamp or re-serialise the
metadata in any form other than RFC 8785 canonical JSON. Absent optional
fields are empty, not omitted: all eleven fields are present in every record.

`root_key_id` exists for roots whose identifier is not itself a key. A
`did:key` root is verified from the identifier, so the field is empty. A root
such as `did:plc` or `did:web` publishes its Freehold signing key as a record
in its atproto repository (the `earth.freehold.rootKey` lexicon), and the
field carries that record's CID so a verifier can check the signature against
the key that was current when the record was issued, even after the binding
has been replaced. The field is committed to by the signature like any other;
it does not by itself prove the binding exists, which is the verifier's job
(`docs/concepts/identity-privacy-model.md`, "External roots").

In the stored record (`identity/`, and the example in
`docs/concepts/identity-privacy-model.md`) fields 1 to 3 are `ephemeralDid`,
`rootDid` and `purpose`; fields 4 to 7 live under `context` as
`verificationType`, `verifierDid`, `policyHash` and `metadata`; field 8 is
`timestamp`, field 9 is `expiresAt` and field 10 is `rootKeyId`. Only these
fields are signed; a stored record's context carries nothing else.

### 5. DID approval attestation — `spal/did-approval/v1`

What the holder of an ephemeral DID signs when approving one verification
request. A verifier that sees the DID named on a proof otherwise learns only
that someone asserted it; the attestation shows the holder of the DID's key
did, and for this request alone, so the same attestation cannot be moved to
another request. The signer's DID cryptosuite operates on the canonical
preimage bytes; the signature is **not** part of the preimage.

> **Status:** implemented by the identity package (`identity/src/preimage.ts`)
> and checked by the agent (`agent/src/freehold_agent/attestation.py`), both
> encoding this field list verbatim and tested byte-for-byte against the vector
> below.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/did-approval/v1` |
| 1 | **`request_id`** | var | — | The verification request being approved, as the agent identifies it |
| 2 | **`requester_did`** | var | — | The ephemeral DID whose key signs; the DID the proof will name |

Both text fields are the UTF-8 bytes of the text as given. The request id is
opaque to this structure: the agent that issued it decides its form, and a
verifier compares it for equality with the request it holds, nothing more.
The attestation binds the DID to the request; it says nothing about the root
DID behind the ephemeral one, which the authorization record (structure 4)
covers and which the end-user keeps private.

The structure carries no audience, nonce or validity window of its own: the
request id is all three. That holds only while a request id is unpredictable
and minted by the party that checks the attestation, so a consumer MUST
accept an attestation only for a request it issued itself and still holds
open, and MUST NOT take the id from the attestation's presenter. The
attestation's lifetime is the request's.

Accepting means acting on the attestation: taking the DID it names as the
end-user's for that request and going on to approve. Verifying a stored
attestation afterwards, when reading a resolved request's history or
auditing it, is not acceptance and is not limited by the request being
closed; the request id still binds the attestation to that one request.

### 6. Terms receipt — `spal/receipt/v1`

What an operator signs for one request it served under a terms hash: which
terms, which request, when, and the conditions it commits to for that
request. The end-user's agent keeps it beside its own record of the call, so a
dispute can put the operator's signature next to the end-user's log. The
signer's DID cryptosuite operates on the canonical preimage bytes; the
signature is **not** part of the preimage. The protocol around the receipt,
who signs, how the end-user's agent verifies it and where it travels, is
[`terms-receipt.md`](terms-receipt.md).

> **Status:** specified here and in `terms-receipt.md`; encoded by the spec
> package (`spec/src/freehold_preimage`) and the identity package
> (`identity/src/preimage.ts`), both tested byte-for-byte against the vectors
> below. The spec package's generic encoder applies no field grammar; a caller
> runs `validate_fields` on a receipt's values first, which is where the
> integer bound is refused. The agent's verifier and storage are the second
> part of #147.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/receipt/v1` |
| 1 | **`operator_did`** | var | — | DID of the signing operator |
| 2 | `terms_hash` | fixed | 32 B | SHA-256 of the terms' canonical JSON (`policy-terms.md`) |
| 3 | `nonce` | fixed | 16 B | Minted by the end-user's agent for this one request and sent with it |
| 4 | `commitment` | fixed | 32 B | A keyed digest of the request under a key only the end-user has, computed by the end-user's agent and sent with the request; the operator signs it as given (`terms-receipt.md`) |
| 5 | **`request_id`** | var | — | The operator's own handle for the request; may be empty |
| 6 | `served_at` | fixed | 8 B | uint64 BE, unix seconds, at most 2^53 - 1 |
| 7 | **`custody`** | var | — | The custody level the operator ran at, as text: one of `device_only`, `owned_hardware`, `community_node`, `federated_operator`, `attested_enclave`, `any` |
| 8 | `retention_seconds` | fixed | 8 B | uint64 BE, at most 2^53 - 1: the longest the operator keeps what it was sent |
| 9 | **`training`** | var | — | The S-PAL `derivatives.training` value as text: `forbidden`, `allowed` or `requires_payment` |
| 10 | **`aggregation`** | var | — | The S-PAL `derivatives.aggregation` value as text: `forbidden`, `allowed` or `anonymized_only` |
| 11 | **`resale`** | var | — | The S-PAL `derivatives.resale` value as text: `forbidden`, `allowed` or `requires_consent` |

Text fields follow the text-field rule above. `terms_hash`, `nonce` and
`commitment` are opaque inputs to this structure: it binds them, and a
verifier compares each for equality with the value it holds, nothing more.
Nothing in the structure is derived from the request's content in a form a
reader could reverse; the commitment is keyed, and the key stays with the
end-user.
The two integers are carried at the full 8-byte width, as the encoding rule
requires, and are bounded at 2^53 - 1, the range every implementation holds
exactly: both reference encoders refuse a larger value, and a verifier
refuses a receipt that carries one. The conditions in fields 7 to 11 are the
operator's commitment for this one request; whether their values are in
their field's set and satisfy the end-user's rule is the verifier's judgement
(`terms-receipt.md`), not the encoding's.

### 7. Audit anchor leaf — `spal/anchor-leaf/v1`

What an operator hashes to place one terms receipt (structure 6) in a batch
whose root it writes to Cardano. The leaf is the SHA-256 of these bytes. The
structure is hashed and never signed. The protocol around it, the batch, the
tree and the proof an end-user's agent checks, is
[`audit-anchor.md`](audit-anchor.md).

> **Status:** encoded by the spec package (`spec/src/freehold_preimage`) and
> by the Go anchor package (`internal/anchor`), both tested byte-for-byte
> against the vector below.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/anchor-leaf/v1` |
| 1 | `salt` | fixed | 32 B | Random bytes the operator draws for this one leaf |
| 2 | **`receipt`** | var | — | The canonical bytes of the receipt: the whole preimage of structure 6, the bytes its signature covers |
| 3 | **`signature`** | var | — | The receipt's signature, as raw bytes |

`receipt` and `signature` are opaque inputs to this structure: it binds them
and checks neither. The signature is variable-length because its width
belongs to the receipt's suite and not to this structure. The salt keeps a
leaf from being matched against a guessed receipt (`audit-anchor.md`).

### 8. Audit anchor receipt name — `spal/anchor-receipt/v1`

What an operator hashes to name one terms receipt (structure 6) among its
batches. The name is the SHA-256 of these bytes. The operator keeps it beside
the place and the salt of the receipt's leaf, and finds the receipt by it when
a proof is asked for. The structure is hashed and never signed.

> **Status:** encoded by the spec package (`spec/src/freehold_preimage`) and
> by the Go anchor package (`internal/anchor`), both tested byte-for-byte
> against the vector below.

| # | Field | Kind | Width | Description |
|---|-------|------|-------|-------------|
| 0 | `domain_sep` | var | — | `spal/anchor-receipt/v1` |
| 1 | **`receipt`** | var | — | The canonical bytes of the receipt: the whole preimage of structure 6, the bytes its signature covers |
| 2 | **`signature`** | var | — | The receipt's signature, as raw bytes |

The name covers the same two inputs as the leaf of structure 7 and has no
salt, so anyone who holds the receipt can compute it, and two receipts have
one name only when they are the same receipt. A receipt's own `request_id`
cannot serve: it may be empty, and nothing makes it unique. Because the name
has no salt, a guessed receipt can be tested against it. It is therefore kept
by the operator and sent only by a party that holds the receipt, and it is
never written on chain or put in a proof.

## Cardano Guidance

On Cardano, the idiomatic way to construct an injective preimage is to hash
over `SerialiseData` (which serialises `PlutusData` to CBOR with self-describing
field boundaries) rather than over `AppendByteString` concatenation. This is
precisely the remedy BlockSec identified for the `TreasuryCheck` bug — and the
safe primitive Wanchain's own contract already had available but did not apply
on the signature path.

`SerialiseData` is guidance for producing Cardano-side preimages injectively; it
is **not** a second canonical wire format. Any preimage that crosses layers
(committed on one surface, verified on another) MUST use the length-prefixed
encoding defined above, so that both sides reconstruct identical bytes and
therefore identical hashes. Two encodings for one cross-layer preimage is a
correctness trap and is not permitted.

One carve-out follows from that same single-encoding principle: when the value
being digested **is itself a Plutus data structure** (a datum or a script-context
value such as an `OutputReference`), its canonical PlutusData CBOR is already
the one encoding both surfaces share — it is the bytes the chain itself
serialises — and re-encoding it under the length-prefix rule would create the
second format this section forbids. Digests of Plutus values
(`policy_content_hash`, `spend_ref_hash`) are therefore computed over canonical
PlutusData CBOR on both sides. The top-level preimage that combines such
digests with other fields still uses the length-prefixed rule.

## Test Vectors

Machine-readable test vectors are in
[`../schemas/encoding/v1.0/test-vectors.json`](../schemas/encoding/v1.0/test-vectors.json).
The directory name tracks the major version of this document; the file's
`version` field tracks the full document version.
They are **hash-agnostic**: every value is an *encoding* (the bytes that would
be hashed), never a digest. Fixed-width digest inputs use recognisable
placeholder byte patterns.

The vectors are generated — not hand-maintained — by the reference
implementation in [`../src/freehold_preimage`](../src/freehold_preimage)
(`python -m freehold_preimage.generate_vectors`), whose conformance suite also
round-trip decodes every vector back to its field tuple.

The file covers:

- One worked encoding per structure (including the nested payment commitment and
  an empty-but-present variable-length field).
- **Adversarial re-partitioning cases**, each showing that the raw concatenation
  collides while the canonical encoding stays distinct:
  - a boundary move between two variable-length fields
    (`("alice","bob123")` vs `("aliceb","ob123")`);
  - a **domain-separator** boundary move, proving the separator is not exempt;
  - a re-partition of a real S-PAL identifier pair — the Freehold-specific form of
    the Wanchain attack.
- The over-length-field rejection rule.
- **Malformed-currency rejection cases**, one per way a `currency` field can
  violate the layout its tag fixes.

## Reference Encoding (pseudocode)

```
function encode(fields):
    out = empty byte buffer
    for field in fields:            # in schema-defined order
        if field.kind == VARIABLE:
            assert len(field.bytes) <= 0xFFFFFFFF   # else reject
            out += uint32_be(len(field.bytes))
            out += field.bytes
        else:                       # FIXED
            assert len(field.bytes) == field.width  # else reject
            out += field.bytes
    return out
# The domain separator is the first field, with kind == VARIABLE.
```

## Security Considerations

- The length prefix is load-bearing: an implementation that accepts an
  over-length field and wraps its uint32 length reintroduces re-partitioning.
  Reject, never wrap.
- The fixed-width exemption is only safe while widths are enforced. A field
  documented as fixed but not width-checked at the boundary is a latent
  re-partitioning bug.
- Domain separation and injectivity defend against different attacks; this
  encoding provides both, but only because the separator is length-prefixed
  like every other field. Neither substitutes for the other.
- This encoding hardens the preimage. It does not replace signature
  verification, nonce/expiry replay checks, or the trusted-context
  reconstruction of public inputs (ADR-005) — those remain required.

## References

- [ADR-007: Cardano ↔ Midnight Interop Path](https://github.com/freehold-earth/freehold/blob/main/docs/decisions/007-cardano-midnight-interop-path.md) — the requirement this spec fulfils
- [ADR-005: Cardano L1 vs Midnight Sidechain for ZKP](https://github.com/freehold-earth/freehold/blob/main/docs/decisions/005-cardano-l1-vs-midnight-sidechain-for-zkp.md) — the public-input reconstruction pattern this hardens
- Downstream implementations: pci-contracts (S-PAL commitments, on-chain verifiers), pci-zkp (circuit public inputs), freehold-agent (DID-signed envelopes, [#7](https://github.com/peteski22/pci-agent/issues/7)), pci-identity, pci-demo
