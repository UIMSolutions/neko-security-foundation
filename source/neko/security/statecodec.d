module neko.security.statecodec;

import neko.security.state : SecurityState, StoredGrant, AccessGrant, validState, maxTrackedRequests;
import neko.security.policy : AccessRequest, Decision;
import neko.security.domain : SubjectKind, ResourceKind;
import neko.security.authorization : AuthorizationRule, AttributeCondition, AttributeSource,
    PolicySnapshot, maxRules, maxConditions;
import std.conv : to;
import std.string : indexOf;
import std.array : join;

enum maxStateBytes = 32 * 1024 * 1024;

/// Versioned internal format with strict canonical tokens. No proofs/secrets.
/// Not a public wire format nor a signature or MAC.
string encodeState(const ref SecurityState state) @safe {
    if (!validState(state)) throw new Exception("Invalid security state");
    string[] lines = ["neko-security-state-1", state.policyId, state.securityDomain,
        to!string(state.capacity), state.enabled ? "1" : "0", to!string(state.clockHighWater),
        state.active.policyId, state.active.securityDomain, to!string(state.active.revision),
        to!string(state.active.validFrom), to!string(state.active.validUntil),
        to!string(state.active.rules.length)];
    foreach (ref rule; state.active.rules) {
        lines ~= [rule.ruleId, rule.subjectId, rule.roleId, rule.resourceId, rule.action,
            to!string(cast(ubyte) rule.effect), to!string(rule.conditions.length)];
        foreach (ref condition; rule.conditions)
            lines ~= [to!string(cast(ubyte) condition.source), condition.name, condition.expectedValue];
    }
    lines ~= to!string(state.issued.length);
    foreach (id, ref entry; state.issued) {
        const ref g = entry.grant;
        lines ~= [id, g.request.subjectId, g.request.resourceId, g.request.action,
            g.request.securityDomain, g.request.deviceId, g.request.requestId,
            to!string(cast(ubyte) g.subjectKind), to!string(cast(ubyte) g.resourceKind),
            g.policyId, to!string(g.revision), to!string(g.issuedAt), to!string(g.expiresAt),
            entry.revoked ? "1" : "0"];
    }
    auto encoded = lines.join("\n") ~ "\n";
    if (encoded.length > maxStateBytes) throw new Exception("Security state too large");
    return encoded;
}

SecurityState decodeState(string data) @safe {
    if (data.length == 0 || data.length > maxStateBytes)
        throw new Exception("Invalid security state size");
    string remaining = data;
    string take() @safe {
        auto end = remaining.indexOf('\n');
        if (end < 0 || end > 256) throw new Exception("Invalid security field");
        auto value = remaining[0 .. end];
        remaining = remaining[end + 1 .. $];
        return value;
    }
    T number(T)() @safe {
        auto token = take();
        auto value = to!T(token);
        if (to!string(value) != token) throw new Exception("Noncanonical security number");
        return value;
    }
    bool flag() @safe {
        auto token = take();
        if (token == "0") return false;
        if (token == "1") return true;
        throw new Exception("Invalid security flag");
    }

    if (take() != "neko-security-state-1") throw new Exception("Unknown security state format");
    SecurityState state;
    state.policyId = take();
    state.securityDomain = take();
    state.capacity = number!size_t();
    state.enabled = flag();
    state.clockHighWater = number!long();
    state.active.policyId = take();
    state.active.securityDomain = take();
    state.active.revision = number!ulong();
    state.active.validFrom = number!long();
    state.active.validUntil = number!long();
    auto ruleCount = number!size_t();
    if (ruleCount > maxRules) throw new Exception("Too many security rules");
    foreach (i; 0 .. ruleCount) {
        AuthorizationRule rule;
        rule.ruleId = take();
        rule.subjectId = take();
        rule.roleId = take();
        rule.resourceId = take();
        rule.action = take();
        rule.effect = cast(Decision) number!ubyte();
        auto count = number!size_t();
        if (count > maxConditions) throw new Exception("Too many conditions");
        foreach (j; 0 .. count)
            rule.conditions ~= AttributeCondition(cast(AttributeSource) number!ubyte(), take(), take());
        state.active.rules ~= rule;
    }
    auto count = number!size_t();
    if (count > maxTrackedRequests || count > state.capacity)
        throw new Exception("Too many stored requests");
    foreach (i; 0 .. count) {
        auto id = take();
        if (id in state.issued) throw new Exception("Duplicate request");
        AccessGrant grant;
        grant.request = AccessRequest(take(), take(), take(), take(), take(), take());
        grant.subjectKind = cast(SubjectKind) number!ubyte();
        grant.resourceKind = cast(ResourceKind) number!ubyte();
        grant.policyId = take();
        grant.revision = number!ulong();
        grant.issuedAt = number!long();
        grant.expiresAt = number!long();
        state.issued[id] = StoredGrant(grant, flag());
    }
    if (remaining.length || !validState(state)) throw new Exception("Invalid security state");
    return state;
}

@safe unittest {
    import std.exception : assertThrown;
    auto state = SecurityState("p", "d", 3);
    auto text = encodeState(state);
    auto decoded = decodeState(text);
    assert(decoded.policyId == "p" && decoded.capacity == 3 && !decoded.enabled);
    assertThrown(decodeState(text ~ "unexpected\n"));
    assertThrown(decodeState("unknown\n"));
    assertThrown(decodeState(text[0 .. $ - 1]));
    state.capacity = 0;
    assertThrown(encodeState(state));
}
