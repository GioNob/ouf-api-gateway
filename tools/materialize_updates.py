"""Opt-in D-163 APISIX routes. THS session, CSRF and live grants belong to Onboarding."""
import argparse
from copy import deepcopy
import json
from pathlib import Path

from tools.apply_installation_projection import apply_projection, update_routes_enabled
from tools.compile_config import ROOT, compile_config
from tools.delegation_functions import function
from tools.materialize_apisix_execute_runtime import materialize as execute
from tools.materialize_apisix_internal_m2m_routes import materialize_route as service_route
from tools.materialize_managed_file_ths import materialize as picker
from tools.materialize_onboarding_review import UUID, review_page
from tools.mcp_dispatch_contract import EXECUTE_PATH, capability_contracts


def technical_routes(template, installation, oidc_ref):
    """Fixed owner paths only. Neither technical client gets a THS session."""
    settings = installation["updates"]
    guard = (ROOT / "tools/lua/update_service.lua").read_text()
    for operation in ("notices", "outbox", "reserve", "unobserved", "run", "authorize", "consume", "receipt"):
        publish = operation == "notices"
        client = settings.get("updateProducer" if publish else "updateRelease")
        if not client:
            continue
        scope = "ouf.updates.publish" if publish else "ouf.updates.release"
        path = "/api/internal/v1/onboarding/updates/" + ("" if publish else "release/") + operation
        binding = deepcopy(template)
        binding.update(id="internal-updates-" + operation, uri=path,
                       methods=["GET" if operation == "outbox" else "POST"])
        binding["x-ouf-backend-binding"]["path"] = path
        binding["x-ouf-capability"].update(capabilityId=scope, toolEligible=False)
        binding["x-ouf-policy"].update(allowedServiceIdentities=[client], allowedActorTypes=["SERVICE"],
                                      requiredScope=scope)
        route = service_route(binding, installation, oidc_ref)
        route["labels"].update({"ouf-update-client": client, "ouf-update-tenant": settings["tenantId"]})
        plugins = route["plugins"]
        plugins["client-control"] = {"max_body_size": 65536}
        plugins["openid-connect"].update(set_access_token_header=False, set_userinfo_header=False,
                                         set_id_token_header=False)
        plugins["openid-connect"]["claim_validator"]["issuer"] = {"valid_issuers": [installation["issuerUrl"].rstrip("/")]}
        plugins["serverless-post-function"]["functions"] = [guard]
        route["upstream"].update(retries=0, timeout={"connect":3, "send":3, "read":3})
        yield route


def materialize(projection, oidc_ref, delegation_env, owner_env):
    runtime = apply_projection(compile_config(ROOT / "ouf-config", update_routes=update_routes_enabled(projection)), projection)
    installation = runtime["x-ouf-installation"]
    settings = installation.get("updates")
    result = execute(runtime, oidc_ref, delegation_env)
    if not settings:
        return result
    if delegation_env == owner_env:
        raise ValueError("distinct receipt and delegation keys required")
    labels = {"ouf-update-tenant": settings["tenantId"], "ouf-update-reader": settings["readRole"]}
    ingress, = (r for r in result["routes"] if r["id"] == "public-mcp-endpoint")
    ingress["labels"].update(labels)
    template, = (r for r in result["routes"] if r["uri"] == EXECUTE_PATH)
    page, login = picker(runtime)["routes"]
    result["routes"].append(login)
    bindings = {r["id"]: r for r in runtime["routes"]}
    for mode in ("list", "read", "review-prepare"):
        binding = bindings["mcp-updates-" + mode]
        cap = "ouf.operations.updates." + mode.replace("-", ".")
        contract = capability_contracts()[cap]
        path = "/api/internal/v1/onboarding/updates/" + mode
        metadata = binding["x-ouf-capability"]
        policy = binding["x-ouf-policy"]
        if (binding["uri"] != EXECUTE_PATH + "/" + cap or binding["methods"] != ["POST"]
                or binding["labels"]["exposure"] != "internal"
                or metadata["capabilityId"] != cap or metadata["owner"] != "onboarding"
                or metadata["operationType"] != contract["operationClass"]
                or not metadata["toolEligible"] or metadata["humanRequired"]
                or policy["requiredScope"] != contract["requiredScope"] or policy["identity"] != "M2M"
                or policy["allowedServiceIdentities"] != [installation["mcpServiceIdentity"]]
                or policy["allowedActorTypes"] != ["HUMAN"] or policy["maxRequestBytes"] != 65536
                or binding["x-ouf-backend-binding"]["path"] != path):
            raise ValueError("updates execute binding mismatch")
        route = execute_route(template, binding, installation, delegation_env, owner_env)
        route["labels"].update(labels)
        result["routes"].append(route)
    for mode, method in (("read", "GET"), ("confirm", "POST")):
        binding = bindings["trusted-human-updates-" + mode]
        metadata = binding["x-ouf-capability"]
        scope = "ouf.updates." + mode
        if (binding["uri"] != "/trusted-human/updates/*" or binding["methods"] != [method]
                or metadata["capabilityId"] != scope or metadata["toolEligible"] or not metadata["humanRequired"]
                or metadata["owner"] != "onboarding" or binding["labels"]["exposure"] != "public"
                or binding["x-ouf-policy"]["identity"] != "OIDC"
                or binding["x-ouf-backend-binding"] != {"service":"ouf-onboarding", "port":8080, "path":binding["uri"]}
                or binding["x-ouf-policy"]["requiredScope"] != scope
                or binding["x-ouf-policy"]["allowedActorTypes"] != ["HUMAN"]):
            raise ValueError("updates HUMAN binding mismatch")
        route = review_page(page, "updates")
        route.update(id=binding["id"], methods=[method])
        if method == "POST":
            route["vars"] = [["uri", "~~", "^/trusted-human/updates/api/" + UUID + "$"]]
        route["labels"]["ouf-capability"] = scope
        route["plugins"]["limit-count"] = binding["plugins"]["limit-count"]
        result["routes"].append(route)
    result["routes"].extend(technical_routes(bindings["mcp-updates-list"], installation, oidc_ref))
    return result


def execute_route(template, binding, installation, delegation_env, owner_env):
    cap = binding["x-ouf-capability"]["capabilityId"]
    route = deepcopy(template)
    route.update(id=binding["id"], uri=binding["uri"])
    route["labels"].update({"ouf-mediation": "updates-v1", "ouf-capability": cap})
    plugins = route["plugins"]
    for key in ("request-validation", "proxy-rewrite", "limit-count"):
        plugins[key] = binding["plugins"][key]
    plugins["client-control"] = {"max_body_size": 65536}
    plugins["serverless-post-function"]["functions"] = [
        function("execute_managed_file", installation, delegation_env, owner_env, update_binding=cap)]
    backend = binding["x-ouf-backend-binding"]
    if backend["service"] != "ouf-onboarding" or backend["port"] != 8080:
        raise ValueError("unqualified updates transport")
    route["upstream"]["nodes"] = {f"{backend['service']}:{backend['port']}": 1}
    route["upstream"]["retries"] = 0
    return route


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--projection", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--oidc-ref", required=True)
    parser.add_argument("--delegation-env", required=True)
    parser.add_argument("--owner-env", required=True)
    args = parser.parse_args()
    output = materialize(json.loads(args.projection.read_bytes()), args.oidc_ref, args.delegation_env, args.owner_env)
    args.output.write_text(json.dumps(output, indent=2) + "\n")
