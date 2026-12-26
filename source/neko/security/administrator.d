module neko.security.administrator;

import neko.security.policy : AccessRequest, Decision, validToken, sameRequest, maxEvidenceAgeSeconds;
import neko.security.domain : SecurityContext, SubjectKind, ResourceKind, PolicyDecision,
    DecisionReason, tryAccessRequest;
import neko.security.authorization : AuthorizationRule, PolicySnapshot, PolicyRequirement,
    AuthorizationEvidence, validSnapshot, evaluateSnapshot;
import neko.security.evidence : EvidenceCollector, EvidenceStatus, ITrustedClock, PresentedProofs;

/// Internal metadata only; not a credential, bearer token or network session.
/// Never expose it as a grant that can be presented by an untrusted client.
struct AccessGrant {
    AccessRequest request;
    SubjectKind subjectKind;
    ResourceKind resourceKind;
    string policyId;
    ulong revision;
    long issuedAt;
    long expiresAt;
}

enum PublicationStatus : ubyte {
    unavailable, published, invalidPolicy, wrongScope, invalidClock, nonIncreasingRevision
}

enum maxTrackedRequests = 4096;

private struct StoredGrant {
    AccessGrant grant;
    bool revoked;
}

/// Deep-copy nested rule arrays so callers cannot change published policy
/// content by mutating their input array. Strings are already immutable.
private PolicySnapshot copySnapshot(const ref PolicySnapshot snapshot) @safe {
    PolicySnapshot result = PolicySnapshot(snapshot.policyId, snapshot.revision,
        snapshot.securityDomain, snapshot.validFrom, snapshot.validUntil, []);
    foreach (ref rule; snapshot.rules)
        result.rules ~= AuthorizationRule(rule.ruleId, rule.subjectId, rule.roleId,
            rule.resourceId, rule.action, rule.effect, rule.conditions.dup);
    return result;
}

private bool activeAt(const ref PolicySnapshot snapshot, long now) @safe pure nothrow @nogc {
    return now >= snapshot.validFrom && now < snapshot.validUntil;
}

/// Single-process reference Policy Administrator for one explicitly configured
/// security domain and logical policy ID. Trusted composition must authenticate
/// administrative callers and resolve contexts; do not expose this object over
/// an unrestricted API. State transitions use a monitor, without invoking
/// external providers or performing network I/O while holding that monitor.
/// A durable transactional adapter is required before production deployment.
final class PolicyAdministrator {
    private string policyId, securityDomain;
    private EvidenceCollector collector;
    private ITrustedClock clock;
    private size_t capacity;
    private bool configured, enabled;
    private PolicySnapshot active;
    private StoredGrant[string] issued;
    private long clockHighWater;

    this(string policyId, string securityDomain, EvidenceCollector collector,
         ITrustedClock clock, size_t capacity = maxTrackedRequests) @safe {
        this.policyId = policyId;
        this.securityDomain = securityDomain;
        this.collector = collector;
        this.clock = clock;
        this.capacity = capacity;
        configured = validToken(policyId) && validToken(securityDomain) &&
            collector !is null && clock !is null && capacity > 0 && capacity <= maxTrackedRequests;
    }

    private bool readNow(out long now) @safe {
        return configured && clock.tryNow(now) && now > 0;
    }

    // Only called within the monitor. Concurrent outdated readings may fail
    // closed; backward readings cannot reactivate an expired stored grant.
    private bool acceptClock(long now) @safe {
        if (now <= 0 || now < clockHighWater)
            return false;
        clockHighWater = now;
        return true;
    }

    /// Privileged configuration path (admin authentication/approval is a
    /// separate adapter concern). No rollback, including after disable().
    /// Caller must own or synchronize candidate arrays until copied.
    PublicationStatus publish(const ref PolicySnapshot candidate) @safe {
        if (!configured)
            return PublicationStatus.unavailable;
        if (!validSnapshot(candidate))
            return PublicationStatus.invalidPolicy;
        if (candidate.policyId != policyId || candidate.securityDomain != securityDomain)
            return PublicationStatus.wrongScope;

        try {
            auto snapshot = copySnapshot(candidate);
            if (!validSnapshot(snapshot))
                return PublicationStatus.invalidPolicy;
            if (snapshot.policyId != policyId || snapshot.securityDomain != securityDomain)
                return PublicationStatus.wrongScope;
            long now;
            if (!readNow(now))
                return PublicationStatus.invalidClock;
            synchronized (this) {
                if (!acceptClock(now))
                    return PublicationStatus.invalidClock;
                if (!activeAt(snapshot, now))
                    return PublicationStatus.invalidPolicy;
                if (snapshot.revision <= active.revision)
                    return PublicationStatus.nonIncreasingRevision;
                active = snapshot;
                enabled = true;
                // Old grants are implicitly invalid by revision mismatch;
                // their request IDs remain reserved for this instance.
                return PublicationStatus.published;
            }
        } catch (Exception) {
            return PublicationStatus.unavailable;
        }
    }

    /// Emergency administrative disable. Preserve revision high-water and
    /// request-ID tombstones. Only a strictly newer policy can re-enable.
    void disable() @safe {
        synchronized (this) enabled = false;
    }

    /// Read a snapshot under the monitor. Published arrays are privately owned,
    /// never mutated after publication, and never returned to external callers.
    private bool readPolicy(out PolicySnapshot snapshot) @safe {
        synchronized (this) {
            if (!configured || !enabled)
                return false;
            snapshot = active;
            return true;
        }
    }

    /// Authoritative issuance path: obtain fresh evidence, evaluate the current
    /// policy, and atomically compare the active revision before reserving the
    /// request ID and returning a grant. No fallback to legacy evaluators.
    PolicyDecision issue(const ref SecurityContext context, const ref PresentedProofs proofs,
                         out AccessGrant grant) @safe {
        grant = AccessGrant.init;
        if (!configured)
            return PolicyDecision(Decision.deny, DecisionReason.administrationUnavailable);
        AccessRequest request;
        if (!tryAccessRequest(context, request) || request.securityDomain != securityDomain)
            return PolicyDecision(Decision.deny, DecisionReason.invalidContext);

        try {
            PolicySnapshot snapshot;
            if (!readPolicy(snapshot))
                return PolicyDecision(Decision.deny, DecisionReason.administrationUnavailable);

            AuthorizationEvidence evidence;
            long evaluatedAt, now;
            if (collector.collect(context, proofs, evidence, evaluatedAt) != EvidenceStatus.collected ||
                !readNow(now) || now < evaluatedAt)
                return PolicyDecision(Decision.deny, DecisionReason.invalidEvidence);

            auto required = PolicyRequirement(policyId, snapshot.revision);
            auto decision = evaluateSnapshot(context, evidence, snapshot, required, now);
            if (decision.effect != Decision.grant)
                return decision;

            // Limit the lease by provider expiry, policy expiry and freshness.
            long expiresAt = evidence.trust.expiresAt;
            if (snapshot.validUntil < expiresAt)
                expiresAt = snapshot.validUntil;
            const observedAt = evidence.trust.observedAt;
            const freshnessEnd = observedAt > long.max - maxEvidenceAgeSeconds ?
                long.max : observedAt + maxEvidenceAgeSeconds;
            if (freshnessEnd < expiresAt)
                expiresAt = freshnessEnd;
            if (expiresAt <= now)
                return PolicyDecision(Decision.deny, DecisionReason.invalidEvidence);

            auto record = AccessGrant(request, context.subject.kind, context.resource.kind,
                snapshot.policyId, snapshot.revision, now, expiresAt);
            synchronized (this) {
                if (!acceptClock(now))
                    return PolicyDecision(Decision.deny, DecisionReason.invalidEvidence);
                // No TOCTOU grant from a policy replaced during collection.
                if (!enabled || active.revision != snapshot.revision || !activeAt(active, now))
                    return PolicyDecision(Decision.deny, DecisionReason.policyMismatch);
                if (request.requestId in issued)
                    return PolicyDecision(Decision.deny, DecisionReason.replayRejected);
                // Never evict tombstones to silently permit ID reuse. An
                // exhausted reference store denies new issuance.
                if (issued.length >= capacity)
                    return PolicyDecision(Decision.deny, DecisionReason.capacityExceeded);
                issued[request.requestId] = StoredGrant(record, false);
                grant = record;
                return decision;
            }
        } catch (Exception) {
            return PolicyDecision(Decision.deny, DecisionReason.administrationUnavailable);
        }
    }

    /// Privileged explicit revocation of a known request-bound grant.
    /// No clock needed to revoke. Unknown IDs return false, not success.
    bool revoke(string requestId) @safe {
        if (!validToken(requestId))
            return false;
        synchronized (this) {
            if (auto entry = requestId in issued) {
                entry.revoked = true;
                return true;
            }
            return false;
        }
    }

    /// Check only a previously authenticated server-side connection/context
    /// bound to the exact grant. This does not authenticate a fresh request.
    /// Fail closed if policy, time, identity scope or revocation is inconsistent.
    bool isActive(const ref SecurityContext context) @safe {
        return checkGrant(context, false);
    }

    /// Atomically consume a grant for one protected operation. A matching
    /// grant is invalidated before returning true. This is a linearization
    /// point, not cancellation of work after the point has been reached.
    bool consume(const ref SecurityContext context) @safe {
        return checkGrant(context, true);
    }

    private bool checkGrant(const ref SecurityContext context, bool consumeGrant) @safe {
        AccessRequest request;
        if (!configured || !tryAccessRequest(context, request) ||
            request.securityDomain != securityDomain)
            return false;
        try {
            long now;
            if (!readNow(now))
                return false;
            synchronized (this) {
                if (!acceptClock(now) || !enabled || !activeAt(active, now))
                    return false;
                if (auto entry = request.requestId in issued) {
                    const ref record = entry.grant;
                    const valid = !entry.revoked && record.revision == active.revision &&
                        record.policyId == active.policyId && sameRequest(request, record.request) &&
                        record.subjectKind == context.subject.kind &&
                        record.resourceKind == context.resource.kind &&
                        now >= record.issuedAt && now < record.expiresAt;
                    if (valid && consumeGrant)
                        entry.revoked = true;
                    return valid;
                }
                return false;
            }
        } catch (Exception) {
            return false;
        }
    }
}

@safe unittest {
    import neko.security.domain : Subject, SubjectId, Resource, ResourceId, Device, DeviceId,
        SecurityDomain, SecurityDomainId, ActionId, RequestId;
    import neko.security.authorization : Attribute, AttributeSource, AttributeCondition;
    import neko.security.evidence : IIdentityEvidenceVerifier, IDeviceEvidenceVerifier,
        IAuthorizationEvidenceProvider, SourceObservation, AuthorizationObservation;

    class FixtureClock : ITrustedClock {
        long current = 1100;
        bool available = true;
        bool tryNow(out long now) @safe {
            now = current;
            return available;
        }
    }
    class FixtureProviders : IIdentityEvidenceVerifier, IDeviceEvidenceVerifier,
                             IAuthorizationEvidenceProvider {
        bool accepted = true;
        // Test a publication interleaving from outside the administrator lock.
        PolicyAdministrator publishDuringCollection;
        PolicySnapshot replacement;
        PublicationStatus replacementStatus;
        bool verifyIdentity(const ref SecurityContext context, string proof,
                            out SourceObservation observation) @safe {
            AccessRequest request;
            if (!accepted || proof != "fixture" || !tryAccessRequest(context, request))
                return false;
            observation = SourceObservation(request, 1000, 1300);
            return true;
        }
        bool verifyDevice(const ref SecurityContext context, string proof,
                          out SourceObservation observation) @safe {
            return verifyIdentity(context, proof, observation);
        }
        bool resolveAuthorization(const ref SecurityContext context,
                                  out AuthorizationObservation observation) @safe {
            AccessRequest request;
            if (!tryAccessRequest(context, request))
                return false;
            if (publishDuringCollection !is null) {
                auto admin = publishDuringCollection;
                publishDuringCollection = null;
                replacementStatus = admin.publish(replacement);
            }
            observation = AuthorizationObservation(SourceObservation(request, 1000, 1300),
                true, ["logistics"], [Attribute(AttributeSource.subject, "unit", "supply")]);
            return true;
        }
    }

    auto clock = new FixtureClock;
    auto sources = new FixtureProviders;
    auto collector = new EvidenceCollector(clock, sources, sources, sources);
    auto admin = new PolicyAdministrator("transport-policy", "domain-a", collector, clock, 3);
    auto domain = SecurityDomainId.fromValue("domain-a");
    auto ctx = SecurityContext(Subject(SubjectId.fromValue("alice"), domain, SubjectKind.human),
        Resource(ResourceId.fromValue("transport"), domain, ResourceKind.api),
        Device(DeviceId.fromValue("device-a"), domain), SecurityDomain(domain),
        ActionId.fromValue("read"), RequestId.fromValue("req-1"));
    auto proofs = PresentedProofs("fixture", "fixture");
    auto rule = AuthorizationRule("read-grant", "", "logistics", "transport", "read",
        Decision.grant, [AttributeCondition(AttributeSource.subject, "unit", "supply")]);
    auto snapshot = PolicySnapshot("transport-policy", 1, "domain-a", 900, 1180, [rule]);
    AccessGrant grant;
    assert(admin.issue(ctx, proofs, grant).effect == Decision.deny);
    assert(admin.publish(snapshot) == PublicationStatus.published);
    assert(admin.publish(snapshot) == PublicationStatus.nonIncreasingRevision);
    auto wrong = snapshot;
    wrong.securityDomain = "domain-b";
    wrong.revision = 2;
    assert(admin.publish(wrong) == PublicationStatus.wrongScope);
    // Mutating nested input after publication cannot change authorization.
    snapshot.rules[0].conditions[0].expectedValue = "different";
    assert(admin.issue(ctx, proofs, grant).effect == Decision.grant);
    assert(grant.revision == 1 && grant.expiresAt == 1180 && admin.isActive(ctx));
    assert(admin.issue(ctx, proofs, grant).reason == DecisionReason.replayRejected);
    assert(grant.revision == 0);
    auto other = ctx;
    other.device.id = DeviceId.fromValue("device-b");
    assert(!admin.isActive(other));
    other = ctx;
    other.subject.kind = SubjectKind.workload;
    assert(!admin.isActive(other));
    assert(!admin.consume(other) && admin.isActive(ctx));
    assert(admin.revoke("req-1") && !admin.isActive(ctx));
    assert(!admin.revoke("unknown"));
    assert(admin.issue(ctx, proofs, grant).reason == DecisionReason.replayRejected);

    snapshot.rules[0].conditions[0].expectedValue = "supply";
    snapshot.revision = 2;
    snapshot.validUntil = 1500;
    assert(admin.publish(snapshot) == PublicationStatus.published);
    ctx.requestId = RequestId.fromValue("req-2");
    assert(admin.issue(ctx, proofs, grant).effect == Decision.grant);
    assert(grant.expiresAt == 1300); // evidence expiry/freshness, not policy expiry
    assert(admin.isActive(ctx));

    // Revision replacement invalidates prior grants, and stale evaluations
    // cannot reserve a grant. The rejected request can be evaluated anew.
    auto replacement = snapshot;
    replacement.revision = 3;
    sources.replacement = replacement;
    sources.publishDuringCollection = admin;
    other = ctx;
    other.requestId = RequestId.fromValue("req-3");
    assert(admin.issue(other, proofs, grant).reason == DecisionReason.policyMismatch);
    assert(sources.replacementStatus == PublicationStatus.published);
    assert(!admin.isActive(ctx));
    assert(admin.issue(other, proofs, grant).effect == Decision.grant);
    assert(grant.revision == 3 && admin.isActive(other));

    // Bounded store fails closed, does not evict prior request IDs.
    ctx.requestId = RequestId.fromValue("req-4");
    assert(admin.issue(ctx, proofs, grant).reason == DecisionReason.capacityExceeded);
    clock.available = false;
    assert(!admin.isActive(other));
    clock.available = true;
    clock.current = 1300;
    assert(!admin.isActive(other)); // expiry is exclusive
    clock.current = 1100;
    assert(!admin.isActive(other)); // known clock rollback cannot revive it
    clock.current = 1300;
    admin.disable();
    assert(!admin.isActive(other));
    assert(admin.publish(replacement) == PublicationStatus.nonIncreasingRevision);
    replacement.revision = 4;
    assert(admin.publish(replacement) == PublicationStatus.published);
    assert(!admin.isActive(other));
}
