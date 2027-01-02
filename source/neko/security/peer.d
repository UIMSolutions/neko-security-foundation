// SPDX-License-Identifier: Apache-2.0
module neko.security.peer;

import neko.security.domain : SecurityContext, SubjectKind, tryAccessRequest;
import neko.security.policy : AccessRequest, validToken, maxEvidenceAgeSeconds;
import neko.security.evidence : ITrustedClock, ILiveIdentity, IIdentityEvidenceVerifier, SourceObservation;
import core.stdc.time : time_t;
import std.digest : toHexString;

private extern(C) {
    int SSL_is_server(const void*);
    int SSL_is_init_finished(const void*);
    int SSL_session_reused(const void*);
    int SSL_get_verify_mode(const void*);
    long SSL_get_verify_result(const void*);
    void* SSL_get0_peer_certificate(const void*);
    const(void)* X509_get0_notAfter(const void*);
    const(void)* X509_get0_notBefore(const void*);
    int X509_cmp_time(const void*, time_t*);
    const(void)* EVP_sha256();
    int X509_digest(const void*, const void*, ubyte*, uint*);
}

/// Provisioned by the trusted local registry after checking revocation data.
/// A new authorization window requires a new instance and fresh TLS handshake.
struct PeerLease {
    string service, domain, device, fingerprint;
    long checkedAt, validUntil;
}

/// Single connection, single owner. Never accept peer metadata from request
/// headers. The runtime must use strict certificate validation and bind this
/// object exclusively to the socket on which the operation arrived.
final class PeerIdentity : IIdentityEvidenceVerifier, ILiveIdentity {
    private PeerLease lease;
    private ITrustedClock clock;
    private long highWater;
    private bool closed;
    private this() @safe {}

    /// ssl is a live OpenSSL 3 server SSL*. Borrowed only for this call,
    /// immediately after a complete, non-resumed client-auth handshake.
    static PeerIdentity capture(void* ssl, PeerLease binding, ITrustedClock clock) @system {
        long now;
        if (ssl is null || clock is null || !clock.tryNow(now) ||
            !validToken(binding.service) || !validToken(binding.domain) ||
            !validToken(binding.device) || binding.checkedAt <= 0 ||
            binding.checkedAt > now || binding.validUntil <= now ||
            now - binding.checkedAt >= maxEvidenceAgeSeconds ||
            SSL_is_server(ssl) != 1 || SSL_is_init_finished(ssl) != 1 ||
            SSL_session_reused(ssl) != 0 || (SSL_get_verify_mode(ssl) & 3) != 3 ||
            SSL_get_verify_result(ssl) != 0) return null;
        auto cert = SSL_get0_peer_certificate(ssl);
        if (cert is null) return null;
        time_t start = cast(time_t) now, end = cast(time_t) binding.validUntil;
        if (start != now || end != binding.validUntil ||
            X509_cmp_time(X509_get0_notBefore(cert), &start) != -1 ||
            X509_cmp_time(X509_get0_notAfter(cert), &end) != 1) return null;
        ubyte[32] digest;
        uint length;
        if (X509_digest(cert, EVP_sha256(), digest.ptr, &length) != 1 ||
            length != digest.length || toHexString(digest) != binding.fingerprint) return null;
        auto result = new PeerIdentity;
        result.lease = binding;
        result.clock = clock;
        result.highWater = now;
        return result;
    }

    /// The connection owner invalidates the handle on disconnect or revocation.
    void revoke() @safe { closed = true; }

    bool stillBound(const ref AccessRequest request, long now) @safe {
        if (closed || now < highWater || now >= lease.validUntil ||
            now - lease.checkedAt >= maxEvidenceAgeSeconds) {
            revoke();
            return false;
        }
        highWater = now;
        return request.subjectId == lease.service && request.deviceId == lease.device &&
            request.securityDomain == lease.domain;
    }

    bool verifyIdentity(const ref SecurityContext context, string proof,
                        out SourceObservation observation) @safe {
        AccessRequest request;
        if (closed || proof != "mtls" || context.subject.kind != SubjectKind.service ||
            !tryAccessRequest(context, request) || request.subjectId != lease.service ||
            request.securityDomain != lease.domain || request.deviceId != lease.device)
            return false;
        long now;
        if (!clock.tryNow(now) || !stillBound(request, now)) return false;
        observation = SourceObservation(request, lease.checkedAt, lease.validUntil);
        return true;
    }
}
