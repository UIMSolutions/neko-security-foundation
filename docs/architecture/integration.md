# Integration contracts

Build with LDC, UIM Foundation core [v0.3.0](https://github.com/UIMSolutions/uim-foundation/tree/v0.3.0),
SQLite and OpenSSL 3 on Linux. Use a single compatible UIM core version per DUB
dependency graph. Cache it before disconnecting. Run `dub test` at the root,
then `dub build` and `python3 check.py` in tests/peer.

## Identity and revocation

The TLS owner must authenticate client certificates with a dedicated trust
store, client purpose, configured revocation checks and the standard verifier.
Never override a validation error. Disable resumption and renegotiation. After
a successful full server handshake call PeerIdentity.capture with the live
OpenSSL SSL pointer. It borrows that pointer during the call only.
See [OpenSSL verification](https://docs.openssl.org/3.0/man3/SSL_get_verify_result/)
and [peer certificates](https://docs.openssl.org/3.0/man3/SSL_get_peer_certificate/).

Resolve PeerLease from a trusted local registry for this installation, tenant
and audience. Use uppercase hexadecimal SHA-256 of the DER leaf. Set checkedAt
to the actual last revocation check and validUntil strictly before leaf expiry.
Do not refresh checkedAt from request time. Offline use stops at lease expiry
or the 300-second evidence age limit, whichever comes first. This code does
not fetch CRLs, check OCSP, validate intermediate lifetimes after the handshake
or persist the revocation feed. The registry must bound leases accordingly.

Keep one verifier and collector per connection. Only that connection can use
the internal mtls proof marker. A marker alone conveys no identity. Serialize
all access. On disconnect or revocation, invalidate the registry mapping,
call revoke on the handle and close the connection. Invalidate outstanding
grants in the shared administrator as well. A live guard is checked immediately
before consumption. Never substitute another verifier to consume a grant.
Replace certificates with a new registry entry and a new connection.
Device attestation and complete authorization attributes remain separate inputs.

## Audit

sealAudit accepts a dedicated 32-byte secret and the preceding cursor. Use
a unique stream name per tenant, domain and key generation. Append only
canonical metadata. Persist each entry and atomically advance a trusted external
checkpoint. verifyAudit compares an ordered segment with its independently
retained start and end cursors. Keep keys outside the log and close a stream
before rotating keys. Durable append, key custody, checkpoint delivery and
reconciliation after a crash belong to the caller. A shared secret does not
provide non-repudiation. Rolling back both log and checkpoint defeats detection.
Existing JSONL logs are not automatically authenticated.

## Consumers

- Neko Services tests its embedded ProtectedPublisher against this core.
  The HTTP event server still has its own token and lease enforcement.
- Neko Platform must resolve authenticated tenant and application before
  selecting a domain-scoped administrator. Keep distinct policy IDs, resources
  and storage per tenant. Do not select any of them from untrusted input.
- Neko ERP must enforce application permissions and business invariants
  in addition to the fixed operation decision. Do not replay a failed posting
  without reconciling its business key.

These are integration instructions. Platform and ERP are not wired by this change.
