module neko.security.enforcement;

import neko.security.administrator : AccessGrant, PolicyAdministrator;
import neko.security.domain : SecurityContext, ResourceKind, tryAccessRequest;
import neko.security.evidence : PresentedProofs;
import neko.security.policy : AccessRequest, Decision, validToken;

/// Static route/resource binding, supplied exclusively by trusted composition.
/// No URL, upstream host or handler is selected by an untrusted caller.
struct OperationScope {
    string securityDomain;
    string resourceId;
    ResourceKind resourceKind;
    string action;
}

/// A trusted local implementation of one protected operation. It must not
/// dispatch to a different resource/action based on client-submitted fields.
/// false/exception means operation outcome is unsuccessful or indeterminate;
/// side effects may already have occurred. Callers must not retry blindly.
interface IProtectedOperation {
    bool perform(const ref SecurityContext context) @safe;
}

enum EnforcementStatus : ubyte {
    denied, completed, operationFailed
}

/// Reference application-layer Policy Enforcement Point, not a network proxy.
/// One fixed operation; fresh evidence and policy decision on each invocation.
/// Only authenticated, locally resolved contexts may reach this entry point.
/// No direct access to the protected handler may exist on other user paths.
final class OperationEnforcementPoint {
    private OperationScope binding;
    private PolicyAdministrator administrator;
    private IProtectedOperation operation;
    private bool configured;

    this(OperationScope binding, PolicyAdministrator administrator,
         IProtectedOperation operation) @safe {
        this.binding = binding;
        this.administrator = administrator;
        this.operation = operation;
        configured = administrator !is null && operation !is null &&
            validToken(binding.securityDomain) && validToken(binding.resourceId) &&
            validToken(binding.action) &&
            (binding.resourceKind == ResourceKind.application ||
             binding.resourceKind == ResourceKind.api ||
             binding.resourceKind == ResourceKind.data ||
             binding.resourceKind == ResourceKind.service);
    }

    /// The caller cannot supply a grant or choose the handler. Ordinary
    /// authorization/infrastructure failures produce denied without diagnostics.
    /// The final atomic consumption checks current revision, lease, exact
    /// binding and revocation immediately before invoking the trusted handler.
    /// Revocation after consumption cannot cancel/roll back an in-flight call.
    EnforcementStatus execute(SecurityContext context, PresentedProofs proofs) @safe {
        AccessRequest request;
        if (!configured || !tryAccessRequest(context, request) ||
            request.securityDomain != binding.securityDomain ||
            request.resourceId != binding.resourceId ||
            context.resource.kind != binding.resourceKind ||
            request.action != binding.action)
            return EnforcementStatus.denied;

        AccessGrant grant;
        try {
            if (administrator.issue(context, proofs, grant).effect != Decision.grant)
                return EnforcementStatus.denied;
            // Do not leave an active grant on failure of final validation.
            if (!administrator.consume(context)) {
                administrator.revoke(request.requestId);
                return EnforcementStatus.denied;
            }
        } catch (Exception) {
            if (grant.revision != 0)
                administrator.revoke(request.requestId);
            return EnforcementStatus.denied;
        }

        // No monitor held while invoking a protected operation. Never retry
        // here and do not expose exception messages or internal policy IDs.
        try {
            return operation.perform(context) ? EnforcementStatus.completed :
                EnforcementStatus.operationFailed;
        } catch (Exception) {
            return EnforcementStatus.operationFailed;
        }
    }
}

@safe unittest {
    import neko.security.domain : Subject, SubjectId, SubjectKind, Resource, ResourceId,
        Device, DeviceId, SecurityDomain, SecurityDomainId, ActionId, RequestId;
    import neko.security.evidence : EvidenceCollector, ITrustedClock, IIdentityEvidenceVerifier,
        IDeviceEvidenceVerifier, IAuthorizationEvidenceProvider, SourceObservation,
        AuthorizationObservation;
    import neko.security.authorization : AuthorizationRule, PolicySnapshot;
    import neko.security.administrator : PublicationStatus;

    class FixtureClock : ITrustedClock {
        long current = 1100;
        size_t calls, expireAtCall;
        bool tryNow(out long now) @safe {
            ++calls;
            if (expireAtCall != 0 && calls >= expireAtCall)
                current = 1300;
            now = current;
            return true;
        }
    }
    class FixtureSources : IIdentityEvidenceVerifier, IDeviceEvidenceVerifier,
                           IAuthorizationEvidenceProvider {
        bool verifyIdentity(const ref SecurityContext context, string proof,
                            out SourceObservation observation) @safe {
            AccessRequest request;
            if (proof != "fixture" || !tryAccessRequest(context, request))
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
            SourceObservation bound;
            if (!verifyIdentity(context, "fixture", bound))
                return false;
            observation = AuthorizationObservation(bound, true, [], []);
            return true;
        }
    }
    class FixtureOperation : IProtectedOperation {
        size_t calls;
        bool result = true, throws = false;
        PolicyAdministrator administrator;
        bool perform(const ref SecurityContext context) @safe {
            ++calls;
            // The one-shot grant is already spent inside the operation.
            assert(!administrator.isActive(context));
            if (throws)
                throw new Exception("fixture operation failure");
            return result;
        }
    }

    auto clock = new FixtureClock;
    auto sources = new FixtureSources;
    auto collector = new EvidenceCollector(clock, sources, sources, sources);
    auto admin = new PolicyAdministrator("transport-policy", "domain-a", collector, clock);
    auto handler = new FixtureOperation;
    handler.administrator = admin;
    auto binding = OperationScope("domain-a", "transport", ResourceKind.api, "read");
    auto pep = new OperationEnforcementPoint(binding, admin, handler);
    auto domain = SecurityDomainId.fromValue("domain-a");
    auto context = SecurityContext(Subject(SubjectId.fromValue("alice"), domain, SubjectKind.human),
        Resource(ResourceId.fromValue("transport"), domain, ResourceKind.api),
        Device(DeviceId.fromValue("device-a"), domain), SecurityDomain(domain),
        ActionId.fromValue("read"), RequestId.fromValue("req-1"));
    auto proofs = PresentedProofs("fixture", "fixture");
    auto rule = AuthorizationRule("read-grant", "alice", "", "transport", "read",
        Decision.grant, []);
    auto snapshot = PolicySnapshot("transport-policy", 1, "domain-a", 900, 1500, [rule]);

    assert(EnforcementStatus.init == EnforcementStatus.denied);
    assert(pep.execute(context, proofs) == EnforcementStatus.denied);
    assert(handler.calls == 0);
    assert(admin.publish(snapshot) == PublicationStatus.published);
    auto broken = new OperationEnforcementPoint(binding, admin, null);
    assert(broken.execute(context, proofs) == EnforcementStatus.denied);
    auto other = context;
    other.action = ActionId.fromValue("write");
    assert(pep.execute(other, proofs) == EnforcementStatus.denied);
    other = context;
    other.resource.id = ResourceId.fromValue("inventory");
    assert(pep.execute(other, proofs) == EnforcementStatus.denied);
    other = context;
    other.resource.kind = ResourceKind.data;
    assert(pep.execute(other, proofs) == EnforcementStatus.denied);
    other = context;
    auto otherDomain = SecurityDomainId.fromValue("domain-b");
    other.domain.id = otherDomain;
    other.subject.domain = otherDomain;
    other.resource.domain = otherDomain;
    other.device.domain = otherDomain;
    assert(pep.execute(other, proofs) == EnforcementStatus.denied);
    assert(pep.execute(context, PresentedProofs("invalid", "fixture")) == EnforcementStatus.denied);
    assert(handler.calls == 0);
    assert(pep.execute(context, proofs) == EnforcementStatus.completed);
    assert(handler.calls == 1 && !admin.isActive(context));
    assert(pep.execute(context, proofs) == EnforcementStatus.denied);
    assert(handler.calls == 1);

    // Check atomic use directly: wrong binding cannot consume a valid grant,
    // a matching grant can be consumed once only.
    context.requestId = RequestId.fromValue("req-2");
    AccessGrant grant;
    assert(admin.issue(context, proofs, grant).effect == Decision.grant);
    other = context;
    other.device.id = DeviceId.fromValue("device-b");
    assert(!admin.consume(other));
    assert(admin.isActive(context));
    assert(admin.consume(context));
    assert(!admin.consume(context) && !admin.isActive(context));

    // Handler failures are not retried, and the request ID remains reserved.
    context.requestId = RequestId.fromValue("req-3");
    handler.result = false;
    assert(pep.execute(context, proofs) == EnforcementStatus.operationFailed);
    assert(pep.execute(context, proofs) == EnforcementStatus.denied);
    context.requestId = RequestId.fromValue("req-4");
    handler.throws = true;
    assert(pep.execute(context, proofs) == EnforcementStatus.operationFailed);
    assert(pep.execute(context, proofs) == EnforcementStatus.denied);
    assert(handler.calls == 3);

    // The final consumption clock is the seventh reading after the start of
    // execute (four evidence readings, two issuance, one consumption).
    context.requestId = RequestId.fromValue("req-5");
    clock.expireAtCall = clock.calls + 7;
    assert(pep.execute(context, proofs) == EnforcementStatus.denied);
    assert(handler.calls == 3 && !admin.isActive(context));
    clock.expireAtCall = 0;
    clock.current = 1100;
    assert(pep.execute(context, proofs) == EnforcementStatus.denied);
    assert(handler.calls == 3);
}
