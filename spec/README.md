# Freehold Specification

S-PAL schema, protocol specifications, and documentation for Personal Context Infrastructure.

## Overview

This repository contains the core specifications for Freehold:

- **S-PAL (Sovereign Privacy & Access Language)** - Machine-readable privacy policies with cryptographic enforcement
- **Protocol definitions** - Negotiation and federation protocols
- **API specifications** - OpenAPI specs for Freehold components

## Structure

```
schemas/
├── spal/
│   └── v1.0/
│       ├── schema.json       # JSON Schema for S-PAL policies
│       └── examples/         # Example policies
├── encoding/
│   └── v1.0/
│       └── test-vectors.json # Canonical preimage encoding test vectors
└── lexicons/
    └── earth.freehold.rootKey.json  # atproto record binding an account to its Freehold root key

protocols/
├── negotiation.md            # S-PAL negotiation protocol
├── federation.md             # Community federation protocol
├── preimage-encoding.md      # Canonical injective, domain-separated encoding
├── policy-terms.md           # What a policy's terms are, and their hash
├── terms-receipt.md          # The operator's signed receipt for a request served under terms
├── audit-anchor.md           # A daily hash of receipts on Cardano, as evidence of their age (design)
└── mcp-terms-extension.md    # Carrying terms and receipts over MCP (earth.freehold/spal)

api/
└── openapi/
    └── agent-api.yaml        # Personal Agent API spec

docs/
└── architecture.md           # High-level architecture overview
```

## S-PAL Quick Reference

S-PAL policies define:
- `context_scope` - Which data subset to access
- `identity_linkage` - Ephemeral DID requirements
- `proof_requirement` - Zero-knowledge proof claims
- `derivative_use` - Training/aggregation permissions
- `data_retention` - Cryptographic deletion timing
- `payment_protocol` - x402 micropayment requirements

## Canonical Preimage Encoding

Every signed or committed multi-field preimage in Freehold — S-PAL commitments, ZK
public inputs, DID-signed request envelopes, DID authorization records — uses a single injective,
domain-separated encoding so that distinct field tuples can never collide to the
same bytes. The rule, the domain-separator registry, the per-structure field
lists, and adversarial test vectors are in
[`protocols/preimage-encoding.md`](protocols/preimage-encoding.md). Downstream
repositories implement against it.

A dependency-free Python reference implementation lives in
[`src/freehold_preimage`](src/freehold_preimage): the canonical encoder, a round-trip
decoder that re-derives the field tuple for every vector, and the generator
that produces
[`schemas/encoding/v1.0/test-vectors.json`](schemas/encoding/v1.0/test-vectors.json)
— so the vectors are reproducible rather than trusted. Run the conformance
suite with `uv run pytest`; regenerate the vectors with
`uv run python -m freehold_preimage.generate_vectors`.

## Related Repositories

- [context-store](https://github.com/freehold-earth/freehold/tree/main/context-store) - Layer 1: Encrypted vault
- [agent](https://github.com/freehold-earth/freehold/tree/main/agent) - Layer 2: Local AI agent
- [contracts](https://github.com/freehold-earth/freehold/tree/main/contracts) - Layer 3: Smart contracts
- [zkp](https://github.com/freehold-earth/freehold/tree/main/zkp) - Layer 4: Zero-knowledge proofs
- [identity](https://github.com/freehold-earth/freehold/tree/main/identity) - Layer 5: DID management

## License

Apache 2.0
