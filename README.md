# Neko Security Foundation

Cross-cutting security foundation for the Neko ecosystem (D / DUB, UIM Foundation). The first implemented capability is a defensive Zero Trust reference core. Experimental and not a production security boundary.

Repository and DUB package: `neko-security-foundation`. Existing D modules retain the `neko.security.*` namespace to avoid unnecessary import changes. UIM Foundation provides general programming primitives; Neko Security Foundation owns security-specific policy, evidence and enforcement contracts. Neko Platform provides deployment and integration, while applications retain responsibility for business authorization and domain invariants.

Planned extensions (not implemented): replicated and rollback-resistant state, external audit anchoring, device providers, gateway integration and federated operation.

- Policy engine: scoped, versioned RBAC/ABAC and default deny.
- Evidence collection: independent verifier ports and freshness checks; OpenSSL 3 client certificate binding and test-only device providers.
- Policy administrator: transactional publication, revision and grant lifecycle (memory or local SQLite).
- Application PEP: fixed-operation binding and atomic one-shot grant consumption.

- Audit: HMAC-SHA-256 records with stream binding and explicit trusted checkpoints.

See [integration contracts](docs/architecture/integration.md) and [architecture and limitations](docs/architecture/zero-trust-core.md). Run `dub test` with LDC/DUB and SQLite and OpenSSL 3 development libraries. Explicitly provision the local security database before use; no automatic recreation. No actual network gateway, certificate authority, device attestation, distributed revocation or production deployment is implemented.
