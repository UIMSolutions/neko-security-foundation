// SPDX-License-Identifier: Apache-2.0
module neko.security.audit;

import neko.security.policy : validToken;
import std.digest.hmac : hmac;
import std.digest.sha : SHA256;
import std.string : representation;
import std.json : J = JSONValue;
import std.exception : enforce;

@safe:

/// Persist the most recent cursor outside the log's rollback domain.
struct AuditCursor {
    ulong sequence;
    ubyte[32] tag;
}

struct AuditEntry {
    string stream;
    string requestId;
    string operation;
    string outcome;
    long timestamp;
    AuditCursor cursor;
}

/// Only canonical metadata enters the record. Never supply credentials,
/// client proofs, raw payloads or untrusted display names here.
AuditEntry sealAudit(scope const(ubyte)[] key, AuditCursor previous, string stream,
                     string requestId, string operation, string outcome, long timestamp) {
    enforce(key.length == 32 && previous.sequence < long.max && timestamp > 0 &&
        validToken(stream) && validToken(requestId) && validToken(operation) &&
        validToken(outcome), "Invalid audit metadata");
    auto next = AuditCursor(previous.sequence + 1);
    auto body = J([J("neko.audit.v1"), J(stream), J(cast(long)next.sequence),
        J(requestId), J(operation), J(outcome), J(timestamp)]).toString();
    next.tag = hmac!SHA256(key).put(previous.tag[]).put(body.representation).finish();
    return AuditEntry(stream, requestId, operation, outcome, timestamp, next);
}

private extern(C) int CRYPTO_memcmp(const void*, const void*, size_t);
private bool same(AuditCursor a, AuditCursor b) @trusted {
    return a.sequence == b.sequence && CRYPTO_memcmp(a.tag.ptr, b.tag.ptr, a.tag.length) == 0;
}

/// Verify a complete segment between two independently trusted cursors.
bool verifyAudit(scope const(ubyte)[] key, string stream, AuditCursor before,
                 scope const(AuditEntry)[] entries, AuditCursor expected) {
    if (key.length != 32 || !validToken(stream)) return false;
    try {
        foreach (ref row; entries) {
            if (row.stream != stream) return false;
            auto computed = sealAudit(key, before, stream, row.requestId, row.operation,
                row.outcome, row.timestamp);
            if (!same(computed.cursor, row.cursor)) return false;
            before = computed.cursor;
        }
        return same(before, expected);
    } catch (Exception) { return false; }
}

unittest {
    ubyte[32] key = 17;
    auto first = sealAudit(key, AuditCursor.init, "site.a", "1", "publish", "attempt", 12);
    auto last = sealAudit(key, first.cursor, "site.a", "1", "publish", "completed", 13);
    auto entries = [first, last];
    bool verify(AuditEntry[] rows) {
        return verifyAudit(key, "site.a", AuditCursor.init, rows, last.cursor);
    }
    assert(verify(entries));
    assert(!verify([first]));
    assert(!verify([last, first]));
    assert(!verify([first, first, last]));
    assert(!verifyAudit(key, "site.b", AuditCursor.init, entries, last.cursor));
    entries[1].outcome = "denied";
    assert(!verify(entries));
    key[0]++;
    assert(!verify([first, last]));
}
