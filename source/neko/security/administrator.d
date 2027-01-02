module neko.security.administrator;

import neko.security.policy : AccessRequest, Decision, validToken, sameRequest, maxEvidenceAgeSeconds;
import neko.security.domain : SecurityContext, SubjectKind, ResourceKind, PolicyDecision, DecisionReason, tryAccessRequest;
import neko.security.authorization : PolicySnapshot, PolicyRequirement, AuthorizationEvidence,
    validSnapshot, evaluateSnapshot;
import neko.security.evidence : EvidenceCollector, EvidenceStatus, ITrustedClock, PresentedProofs;
public import neko.security.state : AccessGrant, maxTrackedRequests;
import neko.security.state : ISecurityStateStore, MemorySecurityStateStore, SecurityState,
    StoredGrant, copySnapshot, acceptClock;

enum PublicationStatus : ubyte {
    unavailable, published, invalidPolicy, wrongScope, invalidClock, nonIncreasingRevision
}

private bool activeAt(const ref PolicySnapshot snapshot, long now) @safe pure nothrow @nogc {
    return now >= snapshot.validFrom && now < snapshot.validUntil;
}

/// Trusted composition chooses the store. Only its committed transactions
/// may authorize issuance, consumption, publication or revocation.
final class PolicyAdministrator {
    private string policyId, securityDomain;
    private EvidenceCollector collector;
    private ITrustedClock clock;
    private ISecurityStateStore store;
    private bool configured;

    /// Compatibility/test constructor: explicitly NON-persistent.
    this(string policyId, string securityDomain, EvidenceCollector collector,
         ITrustedClock clock, size_t capacity = maxTrackedRequests) @safe {
        this(policyId, securityDomain, collector, clock,
            new MemorySecurityStateStore(policyId, securityDomain, capacity));
    }

    this(string policyId, string securityDomain, EvidenceCollector collector,
         ITrustedClock clock, ISecurityStateStore store) @safe {
        this.policyId = policyId;
        this.securityDomain = securityDomain;
        this.collector = collector;
        this.clock = clock;
        this.store = store;
        configured = validToken(policyId) && validToken(securityDomain) &&
            collector !is null && clock !is null && store !is null;
    }

    private bool readNow(out long now) @safe {
        return configured && clock.tryNow(now) && now > 0;
    }

    private bool scopeMatches(const ref SecurityState state) @safe {
        return state.policyId == policyId && state.securityDomain == securityDomain;
    }

    PublicationStatus publish(const ref PolicySnapshot candidate) @safe {
        if (!configured) return PublicationStatus.unavailable;
        if (!validSnapshot(candidate)) return PublicationStatus.invalidPolicy;
        if (candidate.policyId != policyId || candidate.securityDomain != securityDomain)
            return PublicationStatus.wrongScope;
        try {
            auto snapshot = copySnapshot(candidate);
            if (!validSnapshot(snapshot)) return PublicationStatus.invalidPolicy;
            if (snapshot.policyId != policyId || snapshot.securityDomain != securityDomain)
                return PublicationStatus.wrongScope;
            long now;
            if (!readNow(now)) return PublicationStatus.invalidClock;
            auto status = PublicationStatus.unavailable;
            if (!store.transact((ref SecurityState state) @safe {
                if (!scopeMatches(state)) return;
                if (!acceptClock(state, now)) { status = PublicationStatus.invalidClock; return; }
                if (!activeAt(snapshot, now)) { status = PublicationStatus.invalidPolicy; return; }
                if (snapshot.revision <= state.active.revision) {
                    status = PublicationStatus.nonIncreasingRevision; return;
                }
                state.active = snapshot;
                state.enabled = true;
                status = PublicationStatus.published;
            })) return PublicationStatus.unavailable;
            return status;
        } catch (Exception) {
            return PublicationStatus.unavailable;
        }
    }

    /// False means emergency disable was NOT confirmed committed. The
    /// administrative caller must treat it as a failure and isolate/retry.
    bool disable() @safe {
        if (!configured) return false;
        try {
            bool accepted;
            auto committed = store.transact((ref SecurityState state) @safe {
                if (!scopeMatches(state)) return;
                state.enabled = false;
                accepted = true;
            });
            return committed && accepted;
        } catch (Exception) { return false; }
    }

    private bool readPolicy(out PolicySnapshot snapshot) @safe {
        PolicySnapshot result;
        bool found;
        if (!configured || !store.transact((ref SecurityState state) @safe {
            if (!scopeMatches(state) || !state.enabled) return;
            result = copySnapshot(state.active);
            found = true;
        }) || !found) return false;
        snapshot = result;
        return true;
    }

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

            long expiresAt = evidence.trust.expiresAt;
            if (snapshot.validUntil < expiresAt) expiresAt = snapshot.validUntil;
            const observedAt = evidence.trust.observedAt;
            const freshnessEnd = observedAt > long.max - maxEvidenceAgeSeconds ?
                long.max : observedAt + maxEvidenceAgeSeconds;
            if (freshnessEnd < expiresAt) expiresAt = freshnessEnd;
            if (expiresAt <= now)
                return PolicyDecision(Decision.deny, DecisionReason.invalidEvidence);

            auto record = AccessGrant(request, context.subject.kind, context.resource.kind,
                snapshot.policyId, snapshot.revision, now, expiresAt);
            auto outcome = PolicyDecision(Decision.deny, DecisionReason.administrationUnavailable);
            if (!store.transact((ref SecurityState state) @safe {
                if (!scopeMatches(state)) return;
                long finalNow;
                if (!readNow(finalNow) || finalNow < now || !acceptClock(state, finalNow) ||
                    finalNow >= expiresAt) {
                    outcome = PolicyDecision(Decision.deny, DecisionReason.invalidEvidence); return;
                }
                if (!state.enabled || state.active.revision != snapshot.revision ||
                    !activeAt(state.active, finalNow)) {
                    outcome = PolicyDecision(Decision.deny, DecisionReason.policyMismatch); return;
                }
                if (request.requestId in state.issued) {
                    outcome = PolicyDecision(Decision.deny, DecisionReason.replayRejected); return;
                }
                if (state.issued.length >= state.capacity) {
                    outcome = PolicyDecision(Decision.deny, DecisionReason.capacityExceeded); return;
                }
                record.issuedAt = finalNow;
                state.issued[request.requestId] = StoredGrant(record, false);
                outcome = decision;
            })) return PolicyDecision(Decision.deny, DecisionReason.administrationUnavailable);
            if (outcome.effect == Decision.grant) grant = record;
            return outcome;
        } catch (Exception) {
            return PolicyDecision(Decision.deny, DecisionReason.administrationUnavailable);
        }
    }

    bool revoke(string requestId) @safe {
        if (!configured || !validToken(requestId)) return false;
        try {
            bool found;
            auto committed = store.transact((ref SecurityState state) @safe {
                if (!scopeMatches(state)) return;
                if (auto entry = requestId in state.issued) {
                    entry.revoked = true;
                    found = true;
                }
            });
            return committed && found;
        } catch (Exception) { return false; }
    }

    bool isActive(const ref SecurityContext context) @safe {
        return checkGrant(context, false);
    }

    bool consume(const ref SecurityContext context) @safe {
        return checkGrant(context, true);
    }

    private bool checkGrant(const ref SecurityContext context, bool consumeGrant) @safe {
        AccessRequest request;
        if (!configured || !tryAccessRequest(context, request) ||
            request.securityDomain != securityDomain) return false;
        try {
            const subjectKind = context.subject.kind;
            const resourceKind = context.resource.kind;
            bool valid;
            auto committed = store.transact((ref SecurityState state) @safe {
                long now;
                if (!scopeMatches(state) || !readNow(now) || !acceptClock(state, now) || !state.enabled ||
                    !activeAt(state.active, now)) return;
                if (auto entry = request.requestId in state.issued) {
                    const record = entry.grant;
                    valid = !entry.revoked && record.revision == state.active.revision &&
                        record.policyId == state.active.policyId && sameRequest(request, record.request) &&
                        record.subjectKind == subjectKind && record.resourceKind == resourceKind &&
                        now >= record.issuedAt && now < record.expiresAt;
                    if (valid && !collector.stillBound(request, now)) valid = false;
                    if (valid && consumeGrant) entry.revoked = true;
                }
            });
            return committed && valid;
        } catch (Exception) { return false; }
    }
}

@safe unittest {
    import neko.security.domain : Subject, SubjectId, Resource, ResourceId, Device, DeviceId,
        SecurityDomain, SecurityDomainId, ActionId, RequestId;
    import neko.security.authorization : Attribute, AttributeSource, AttributeCondition, AuthorizationRule;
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
    assert(admin.disable());
    assert(!admin.isActive(other));
    assert(admin.publish(replacement) == PublicationStatus.nonIncreasingRevision);
    replacement.revision = 4;
    assert(admin.publish(replacement) == PublicationStatus.published);
    assert(!admin.isActive(other));
    // Reopen the durable adapter through independent administrators.
    import neko.security.sqlite_store : SQLiteSecurityStateStore;
    import std.file : tempDir, mkdir, rmdirRecurse, remove;
    import std.path : buildPath;
    import std.uuid : randomUUID;
    import std.conv : to;
    auto dir = buildPath(tempDir(), "neko-admin-" ~ randomUUID().to!string);
    mkdir(dir);
    scope(exit) rmdirRecurse(dir);
    auto path = buildPath(dir, "security.db");
    assert(SQLiteSecurityStateStore.provision(path, "transport-policy", "domain-a", 3));
    auto durable = new PolicyAdministrator("transport-policy", "domain-a", collector, clock,
        new SQLiteSecurityStateStore(path));
    clock.current = 1100;
    assert(durable.publish(snapshot) == PublicationStatus.published);
    ctx.requestId = RequestId.fromValue("durable-1");
    assert(durable.issue(ctx, proofs, grant).effect == Decision.grant);
    auto reopened = new PolicyAdministrator("transport-policy", "domain-a", collector, clock,
        new SQLiteSecurityStateStore(path));
    assert(reopened.publish(snapshot) == PublicationStatus.nonIncreasingRevision);
    assert(reopened.consume(ctx) && !durable.consume(ctx));
    assert(reopened.issue(ctx, proofs, grant).reason == DecisionReason.replayRejected);
    ctx.requestId = RequestId.fromValue("durable-2");
    assert(durable.issue(ctx, proofs, grant).effect == Decision.grant);
    assert(reopened.revoke("durable-2") && !durable.isActive(ctx));
    clock.current = 1300;
    assert(!reopened.isActive(ctx));
    clock.current = 1100;
    assert(reopened.publish(replacement) == PublicationStatus.invalidClock);
    clock.current = 1300;
    assert(reopened.disable());
    assert(durable.publish(snapshot) == PublicationStatus.nonIncreasingRevision);
    assert(durable.issue(ctx, proofs, grant).effect == Decision.deny);
    remove(path);
    assert(!reopened.disable() && !reopened.consume(ctx));
    assert(reopened.issue(ctx, proofs, grant).effect == Decision.deny);
    assert(grant.revision == 0);

    // A negative transaction result must never leak a callback decision.
    class FailedCommit : ISecurityStateStore {
        SecurityState initial;
        this(PolicySnapshot active) @safe {
            initial = SecurityState(active.policyId, active.securityDomain, 3,
                true, copySnapshot(active), null, 1100);
        }
        size_t calls;
        bool transact(scope void delegate(ref SecurityState) @safe change) @safe {
            auto candidate = initial;
            change(candidate);
            // Permit the initial policy read; withhold commit confirmation on issuance.
            return ++calls == 1;
        }
    }
    clock.current = 1100;
    auto failing = new PolicyAdministrator("transport-policy", "domain-a", collector, clock,
        new FailedCommit(snapshot));
    ctx.requestId = RequestId.fromValue("failed-commit");
    assert(failing.issue(ctx, proofs, grant).reason == DecisionReason.administrationUnavailable);
    assert(grant.revision == 0);

}
