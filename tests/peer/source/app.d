module app;
import neko.security.peer;
import neko.security.domain;
import neko.security.evidence;
import neko.security.administrator;
import neko.security.authorization;
import neko.security.policy : Decision, AccessRequest;
import std.conv : to;
import std.datetime : Clock;
import std.exception : enforce;

extern(C) {
    void* TLS_server_method();
    void* SSL_CTX_new(void*);
    void SSL_CTX_free(void*);
    int SSL_CTX_use_certificate_file(void*, const char*, int);
    int SSL_CTX_use_PrivateKey_file(void*, const char*, int);
    int SSL_CTX_load_verify_locations(void*, const char*, const char*);
    void SSL_CTX_set_verify(void*, int, void*);
    void* SSL_new(void*);
    void SSL_free(void*);
    int SSL_set_fd(void*, int);
    int SSL_accept(void*);
}

final class TestClock : ITrustedClock {
    long time;
    bool tryNow(out long now) @safe { now = time; return true; }
}

// Trusted test doubles only for the two non-TLS evidence sources.
final class LocalSources : IDeviceEvidenceVerifier, IAuthorizationEvidenceProvider {
    long time;
    bool verifyDevice(const ref SecurityContext ctx, string proof, out SourceObservation obs) @safe {
        AccessRequest request;
        if (proof != "fixture" || !tryAccessRequest(ctx, request)) return false;
        obs = SourceObservation(request, time, time + 120);
        return true;
    }
    bool resolveAuthorization(const ref SecurityContext ctx, out AuthorizationObservation obs) @safe {
        SourceObservation source;
        if (!verifyDevice(ctx, "fixture", source)) return false;
        obs = AuthorizationObservation(source, true, [], []);
        return true;
    }
}

void main(string[] args) {
    auto server = SSL_CTX_new(TLS_server_method());
    enforce(server !is null);
    scope(exit) SSL_CTX_free(server);
    enforce(SSL_CTX_use_certificate_file(server, "server.pem", 1) == 1);
    enforce(SSL_CTX_use_PrivateKey_file(server, "server.key", 1) == 1);
    enforce(SSL_CTX_load_verify_locations(server, "ca.pem", null) == 1);
    SSL_CTX_set_verify(server, 3, null);
    auto session = SSL_new(server);
    enforce(session !is null);
    scope(exit) SSL_free(session);
    enforce(SSL_set_fd(session, args[1].to!int) == 1);
    auto clock = new TestClock;
    clock.time = Clock.currTime().toUnixTime();
    auto binding = PeerLease("worker", "blue", "device", args[2], clock.time, clock.time + 60);
    enforce(PeerIdentity.capture(session, binding, clock) is null);
    auto handshake = SSL_accept(session);
    if (args[3] == "absent") {
        enforce(handshake != 1);
        return;
    }
    enforce(handshake == 1);
    auto peer = PeerIdentity.capture(session, binding, clock);
    if (args[3] == "wrong") {
        enforce(peer is null);
        return;
    }
    enforce(peer !is null);
    auto domain = SecurityDomainId.fromValue("blue");
    auto ctx = SecurityContext(Subject(SubjectId.fromValue("worker"), domain, SubjectKind.service),
        Resource(ResourceId.fromValue("transport"), domain, ResourceKind.api),
        Device(DeviceId.fromValue("device"), domain), SecurityDomain(domain),
        ActionId.fromValue("publish"), RequestId.fromValue("r1"));
    SourceObservation observation;
    enforce(peer.verifyIdentity(ctx, "mtls", observation));
    auto other = ctx;
    other.subject.id = SubjectId.fromValue("different");
    enforce(!peer.verifyIdentity(other, "mtls", observation));
    enforce(!peer.verifyIdentity(ctx, "header", observation));
    auto sources = new LocalSources;
    sources.time = clock.time;
    auto collector = new EvidenceCollector(clock, peer, sources, sources);
    auto admin = new PolicyAdministrator("events", "blue", collector, clock);
    auto rule = AuthorizationRule("writer", "worker", "", "transport", "publish", Decision.grant, []);
    auto snapshot = PolicySnapshot("events", 1, "blue", clock.time, clock.time + 120, [rule]);
    enforce(admin.publish(snapshot) == PublicationStatus.published);
    auto proofs = PresentedProofs("mtls", "fixture");
    AccessGrant grant;
    enforce(admin.issue(ctx, proofs, grant).effect == Decision.grant);
    enforce(admin.isActive(ctx));
    if (args[3] == "expired") clock.time += 60;
    else if (args[3] == "rollback") clock.time--;
    else peer.revoke();
    enforce(!admin.consume(ctx));
    enforce(!peer.verifyIdentity(ctx, "mtls", observation));
    clock.time = binding.checkedAt;
    enforce(!peer.verifyIdentity(ctx, "mtls", observation));
}
