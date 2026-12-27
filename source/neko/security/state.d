module neko.security.state;

import neko.security.policy : AccessRequest, validRequest, validToken;
import neko.security.domain : SubjectKind, ResourceKind;
import neko.security.authorization : AuthorizationRule, PolicySnapshot, validSnapshot;

/// Internal metadata, never a credential or bearer token.
struct AccessGrant {
    AccessRequest request;
    SubjectKind subjectKind;
    ResourceKind resourceKind;
    string policyId;
    ulong revision;
    long issuedAt;
    long expiresAt;
}

enum maxTrackedRequests = 4096;

struct StoredGrant {
    AccessGrant grant;
    bool revoked;
}

/// One state per configured logical policy and security domain.
struct SecurityState {
    string policyId, securityDomain;
    size_t capacity;
    bool enabled;
    PolicySnapshot active;
    StoredGrant[string] issued;
    long clockHighWater;
}

bool validState(const ref SecurityState state) @safe {
    if (!validToken(state.policyId) || !validToken(state.securityDomain) ||
        state.capacity == 0 || state.capacity > maxTrackedRequests ||
        state.issued.length > state.capacity || state.clockHighWater < 0)
        return false;
    if (state.active.revision == 0)
        return !state.enabled && state.issued.length == 0 &&
            state.active.policyId.length == 0 && state.active.securityDomain.length == 0 &&
            state.active.validFrom == 0 && state.active.validUntil == 0 &&
            state.active.rules.length == 0;
    if (!validSnapshot(state.active) || state.active.policyId != state.policyId ||
        state.active.securityDomain != state.securityDomain ||
        state.clockHighWater < state.active.validFrom)
        return false;
    foreach (id, ref entry; state.issued) {
        const ref grant = entry.grant;
        if (id != grant.request.requestId || !validRequest(grant.request) ||
            grant.request.securityDomain != state.securityDomain ||
            grant.policyId != state.policyId || grant.revision == 0 ||
            grant.revision > state.active.revision ||
            grant.issuedAt <= 0 || grant.issuedAt > state.clockHighWater ||
            grant.expiresAt <= grant.issuedAt ||
            (grant.subjectKind != SubjectKind.human && grant.subjectKind != SubjectKind.workload &&
             grant.subjectKind != SubjectKind.service && grant.subjectKind != SubjectKind.agent) ||
            (grant.resourceKind != ResourceKind.application && grant.resourceKind != ResourceKind.api &&
             grant.resourceKind != ResourceKind.data && grant.resourceKind != ResourceKind.service))
            return false;
    }
    return true;
}

PolicySnapshot copySnapshot(const ref PolicySnapshot snapshot) @safe {
    PolicySnapshot result = PolicySnapshot(snapshot.policyId, snapshot.revision,
        snapshot.securityDomain, snapshot.validFrom, snapshot.validUntil, []);
    foreach (ref rule; snapshot.rules)
        result.rules ~= AuthorizationRule(rule.ruleId, rule.subjectId, rule.roleId,
            rule.resourceId, rule.action, rule.effect, rule.conditions.dup);
    return result;
}

private SecurityState copyState(const ref SecurityState source) @safe {
    auto result = SecurityState(source.policyId, source.securityDomain, source.capacity,
        source.enabled, copySnapshot(source.active), null, source.clockHighWater);
    foreach (id, ref record; source.issued)
        result.issued[id] = record;
    return result;
}

/// Trusted outbound transaction port. Invoke the synchronous non-reentrant
/// callback once on isolated state. Commit ALL changes atomically or return
/// false; no positive result can escape a failed/ambiguous commit. No callback
/// may retain references into state. Stores must reject absent or malformed data.
interface ISecurityStateStore {
    bool transact(scope void delegate(ref SecurityState) @safe change) @safe;
}

/// Reference memory adapter only. No durability or cross-process protection.
final class MemorySecurityStateStore : ISecurityStateStore {
    private SecurityState state;
    this(string policyId, string domain, size_t capacity = maxTrackedRequests) @safe {
        state = SecurityState(policyId, domain, capacity);
    }

    bool transact(scope void delegate(ref SecurityState) @safe change) @safe {
        if (change is null) return false;
        try {
            synchronized (this) {
                if (!validState(state)) return false;
                auto candidate = copyState(state);
                change(candidate);
                if (!validState(candidate)) return false;
                state = copyState(candidate);
                return true;
            }
        } catch (Exception) {
            return false;
        }
    }
}

/// Clock high-water lives in the same transaction as the policy and grants.
bool acceptClock(ref SecurityState state, long now) @safe {
    if (now <= 0 || now < state.clockHighWater) return false;
    state.clockHighWater = now;
    return true;
}
