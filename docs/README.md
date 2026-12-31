# Freehold Documentation

Design documents for Freehold - a five-layer architecture for data sovereignty.

## Concepts

| Document | Description |
|----------|-------------|
| [Manifesto](concepts/manifesto.md) | Vision and philosophy |
| [Executive Brief](concepts/executive-brief.md) | Business summary |
| [Trust Registry](concepts/trust-registry.md) | Prover registry design |
| [Identity](concepts/identity.md) | DID implementation (did:key today; Passport/did:midnight planned) |
| [Identity Privacy Model](concepts/identity-privacy-model.md) | Privacy-preserving identity linking |

## Operators

| Document | Description |
|----------|-------------|
| [Running the proxy](operators/proxy.md) | `freehold proxy`: an operator's key, configuration, audit record, and what the server behind must do. `freehold audit batch`: the daily batch of receipts |

## Architecture

| Document | Description |
|----------|-------------|
| [Technical Manifesto](architecture/technical-manifesto.md) | Technical overview |
| [Technical Appendix](architecture/technical-appendix.md) | Implementation details |
| [Diagrams](architecture/diagrams.md) | Visual architecture |
| [Encryption Spec](architecture/encryption-spec.md) | Vault encryption format, version 2 |

## Decisions

Architecture Decision Records (ADRs) documenting key technical choices.

| Decision | Description |
|----------|-------------|
| [001 - CRDT Framework Selection](decisions/001-crdt-framework-selection.md) | Choice of Yjs for local-first sync |
| [002 - Transaction Cost Management](decisions/002-transaction-cost-management.md) | Off-chain payment channels |
| [003 - Blockchain and ZKP Stack Selection](decisions/003-blockchain-zkp-stack-selection.md) | Cardano (L3) + Midnight (L4) |
| [004 - Infrastructure Philosophy](decisions/004-infrastructure-philosophy.md) | Distributed community infrastructure over hyperscalers; community-node hardware by silicon class; full node or gateway per chain under Leios and Midnight mainnet |
| [005 - Cardano L1 vs Midnight Sidechain for ZKP](decisions/005-cardano-l1-vs-midnight-sidechain-for-zkp.md) | When to run a verifier on Cardano L1 vs Midnight |
| [006 - Agent Runtime Targets and the Mobile Story](decisions/006-agent-runtime-targets-and-mobile-story.md) | Desktop/server/community-node for the Python agent; thin client and native on-device as parallel mobile tracks; llama.cpp default runtime (amended by ADR-008) |
| [008 - Positioning Relative to Midnight Nightframes and Passport](decisions/008-positioning-nightframes-passport.md) | Build on Passport/did:midnight; keep context store, S-PAL gate, community cloud, local-first inference; compute-locality as an S-PAL condition; rename to Freehold |
| [007 - Cardano ↔ Midnight Interop Path](decisions/007-cardano-midnight-interop-path.md) | No bridge in v1; native cNIGHT observation and DUST designation, single-chain settlement |
| [009 - An atproto Account as a Freehold Root Identity](decisions/009-atproto-root-identity.md) | did:plc / did:web roots bound to a locally held key via a published repository record; did:key stays the default |
| [010 - Cryptographic Suites](decisions/010-cryptographic-suites.md) | Numbered suites; ML-DSA-87 paired with P-384 next; retired suites stay verifiable when a record's age is shown independently |

## Key Technical Sections

### S-PAL (Sovereign Privacy & Access Language)
- [S-PAL Specification](architecture/technical-appendix.md#s-pal-specification)
- [S-PAL Negotiation Protocol](architecture/technical-appendix.md#s-pal-negotiation-protocol)

### Data Protection
- [Data Retention Enforcement](architecture/technical-appendix.md#data-retention-enforcement) - Cryptographic time-locks, on-chain audit trails, threshold decryption, economic incentives
- [Security Considerations](architecture/technical-appendix.md#security-considerations)

### Trust & Identity
- [Trust Registry](concepts/trust-registry.md) - On-chain prover registry
- [DID Implementation](architecture/technical-appendix.md#did-implementation)
- [Identity Package](concepts/identity.md) - W3C DID implementation details
- [Identity Privacy Model](concepts/identity-privacy-model.md) - Authorization records, Midnight shielded funding

### Implementation
- [Context Store](architecture/technical-appendix.md#layer-1-context-store)
- [Personal Agent](architecture/technical-appendix.md#layer-2-personal-agent)
- [Sovereignty Layer](architecture/technical-appendix.md#layer-3-sovereignty-layer)
- [Trust Bridge (ZKP)](architecture/technical-appendix.md#layer-4-trust-bridge)

## Related Repositories

- [demo](https://github.com/freehold-earth/freehold/tree/main/demo) - Interactive demo application
- [freehold-agent](https://github.com/freehold-earth/freehold/tree/main/agent) - Coordination service
- [zkp](https://github.com/freehold-earth/freehold/tree/main/zkp) - Zero-knowledge proof service
- [contracts](https://github.com/freehold-earth/freehold/tree/main/contracts) - Aiken smart contracts
- [context-store](https://github.com/freehold-earth/freehold/tree/main/context-store) - Encrypted local storage
- [identity](https://github.com/freehold-earth/freehold/tree/main/identity) - W3C DID implementation (did:key, ephemeral DIDs)
- [infra](https://github.com/freehold-earth/freehold/tree/main/infra) - Infrastructure orchestration for development and testing
- [spec](https://github.com/freehold-earth/freehold/tree/main/spec) - S-PAL schema, protocol specs, OpenAPI
