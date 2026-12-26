# Neko Security

Defensive Zero Trust reference components for the Neko ecosystem (D / DUB, UIM Foundation). Experimental and not a production security boundary.

- Policy engine: scoped, versioned RBAC/ABAC and default deny.
- Evidence collection: independent verifier ports and freshness checks; test-only providers.
- Policy administrator: process-local publication, revision and grant lifecycle.
- Application PEP: fixed-operation binding and atomic one-shot grant consumption.

See [architecture and limitations](docs/architecture/zero-trust-core.md). Run `dub test` with a supported D compiler. No actual network gateway, identity provider, device attestation, persistent revocation or production deployment is implemented.
