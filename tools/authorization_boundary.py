from dataclasses import dataclass

from tools.identity_boundary import NormalizedIdentity


class AuthorizationRejected(RuntimeError): pass


@dataclass(frozen=True)
class CoarseAuthorizationDecision:
    allowed: bool
    decision_code: str
    capability_id: str
    required_scope: str


class GatewayAuthorizationBoundary:
    """Coarse Gateway enforcement only; fine-grained grants remain owner-local."""

    def authorize(self, identity: NormalizedIdentity, capability_id: str, required_scope: str,
                  *, installation=None, ths=False) -> CoarseAuthorizationDecision:
        if not capability_id or not required_scope:
            raise AuthorizationRejected("CAPABILITY_CONTRACT_INVALID")
        if not identity.tenant_id:
            raise AuthorizationRejected("TENANT_CONTEXT_MISSING")
        if identity.actor_type not in {"HUMAN", "SERVICE", "AI_AGENT"}:
            raise AuthorizationRejected("ACTOR_TYPE_INVALID")
        if any(value.startswith(("ouf.operations.updates.", "ouf.updates."))
               for value in (required_scope, capability_id)):
            settings = (installation or {}).get("updates")
            confirm = capability_id == "ouf.updates.confirm"
            scope = "ouf.updates.confirm" if confirm else "ouf.updates.read"
            allowed = ({"ouf.updates.read", "ouf.updates.confirm"} if ths else
                       {"ouf.operations.updates." + suffix for suffix in ("list", "read", "review.prepare")})
            if (not settings or capability_id not in allowed or required_scope != scope
                    or identity.actor_type != "HUMAN" or identity.tenant_id != settings["tenantId"]
                    or identity.issuer != installation["issuerUrl"]
                    or installation["gatewayAudience"] not in identity.audience
                    or settings["confirmRole" if confirm else "readRole"] not in identity.external_roles
                    or confirm and ("ouf.updates.read" not in identity.scopes
                                    or settings["readRole"] not in identity.external_roles)
                    or ths and identity.service_principal_id != settings["thsClient"]):
                return CoarseAuthorizationDecision(False, "UPDATE_ACCESS_DENIED", capability_id, required_scope)
        if required_scope not in identity.scopes:
            return CoarseAuthorizationDecision(False, "SCOPE_MISSING", capability_id, required_scope)
        return CoarseAuthorizationDecision(True, "ALLOW_COARSE", capability_id, required_scope)
