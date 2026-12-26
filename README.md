# Neko Security Foundation

Cross-cutting security foundation for the Neko ecosystem (D / DUB, UIM Foundation). The first implemented capability is a defensive Zero Trust reference core. Experimental and not a production security boundary.

Repository and DUB package: `neko-security-foundation`. Existing D modules retain the `neko.security.*` namespace to avoid unnecessary import changes. UIM Foundation provides general programming primitives; Neko Security Foundation owns security-specific policy, evidence and enforcement contracts. Neko Platform provides deployment and integration, while applications retain responsibility for business authorization and domain invariants.

Planned extensions (not implemented): durable security state, audit, verified identity/device adapters, gateway integration, security-domain and disconnected/federated operation.

- Policy engine: scoped, versioned RBAC/ABAC and default deny.
- Evidence collection: independent verifier ports and freshness checks; test-only providers.
- Policy administrator: process-local publication, revision and grant lifecycle.
- Application PEP: fixed-operation binding and atomic one-shot grant consumption.

See [architecture and limitations](docs/architecture/zero-trust-core.md). Run `dub test` with a supported D compiler. No actual network gateway, identity provider, device attestation, persistent revocation or production deployment is implemented.
