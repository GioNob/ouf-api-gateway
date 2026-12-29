#!/usr/bin/env python3
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.oidc_availability import oidc_options
from tools.public_mcp_scopes import published_tools, scope_guard, supported_scopes

class MaterializationError(RuntimeError):
    pass

SECRET_REF_PREFIXES = ("$ENV://", "$secret://")
PROTECTED_RESOURCE_METADATA_PATH = "/.well-known/oauth-protected-resource"
PROTECTED_RESOURCE_ROUTE_ID = "public-mcp-oauth-protected-resource"


def require_text(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise MaterializationError(f"missing or invalid {key}")
    return value.strip()


def require_https_url(obj, key, *, origin_only=False):
    value = require_text(obj, key).rstrip("/")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or (origin_only and parsed.path not in ("", "/"))
    ):
        raise MaterializationError(f"{key} must be a canonical HTTPS URL")
    return value


def lua_quote(value):
    return json.dumps(value)


def trusted_pre_function(headers):
    quoted = ",".join(lua_quote(h) for h in headers)
    return (
        "return function(conf, ctx) "
        f"local headers={{{quoted}}}; "
        "for _,name in ipairs(headers) do ngx.req.clear_header(name) end "
        "end"
    )


def trusted_post_function(allowed_actors):
    allowed = ",".join(f"[{lua_quote(a)}]=true" for a in allowed_actors)
    return (
        "return function(conf, ctx) "
        "local cjson=require('cjson.safe'); "
        "local auth=ngx.var.http_authorization; "
        "if not auth then return ngx.exit(401) end; "
        "local token=auth:match('^[Bb]earer%s+(.+)$'); "
        "if not token then return ngx.exit(401) end; "
        "local payload=token:match('^[^.]+%.([^.]+)%.[^.]+$'); "
        "if not payload then return ngx.exit(401) end; "
        "payload=payload:gsub('-','+'):gsub('_','/'); "
        "local rem=#payload%4; if rem>0 then payload=payload..string.rep('=',4-rem) end; "
        "local decoded=ngx.decode_base64(payload); "
        "local claims=decoded and cjson.decode(decoded) or nil; "
        "if type(claims)~='table' then return ngx.exit(401) end; "
        f"local allowed={{{allowed}}}; "
        "local actor=claims['ouf_actor_type']; "
        "if type(actor)~='string' or not allowed[actor] then return ngx.exit(403) end; "
        "local required={'sub','tenant_id','acr','iss','scope'}; "
        "for _,k in ipairs(required) do if claims[k]==nil or tostring(claims[k])=='' then return ngx.exit(401) end end; "
        "local aud=claims['aud']; if type(aud)=='table' then aud=table.concat(aud,' ') end; "
        "if aud==nil or tostring(aud)=='' then return ngx.exit(401) end; "
        "local sp=claims['azp'] or claims['client_id'] or ''; "
        "ngx.req.set_header('X-OUF-Gateway-Verified','true'); "
        "ngx.req.set_header('X-OUF-Service-Principal',tostring(sp)); "
        "ngx.req.set_header('X-OUF-Principal-ID',tostring(claims['sub'])); "
        "ngx.req.set_header('X-OUF-Tenant-ID',tostring(claims['tenant_id'])); "
        "ngx.req.set_header('X-OUF-Actor-Type',tostring(actor)); "
        "ngx.req.set_header('X-OUF-Authentication-Context-Ref',tostring(claims['acr'])); "
        "ngx.req.set_header('X-OUF-Token-Issuer',tostring(claims['iss'])); "
        "ngx.req.set_header('X-OUF-Token-Audience',tostring(aud)); "
        "ngx.req.set_header('X-OUF-Granted-Scopes',tostring(claims['scope'])); "
        "ngx.req.clear_header('Authorization'); "
        "end"
    )


def oauth_response_values(installation, required_scope, *, tools=None):
    issuer = require_https_url(installation, "issuerUrl")
    origin = require_https_url(installation, "publicApiBaseUrl", origin_only=True)
    scopes = supported_scopes(required_scope, published_tools() if tools is None else tools)
    requested = " ".join(scopes)
    challenge = f'Bearer resource_metadata="{origin}{PROTECTED_RESOURCE_METADATA_PATH}", scope="{requested}"'
    metadata = {
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "resource": origin + "/mcp",
        "resource_name": "OUF MCP Server",
        "scopes_supported": scopes,
    }
    return challenge, json.dumps(metadata, sort_keys=True, separators=(",", ":"))


def materialize_mcp_route(route, installation, oidc_secret_ref, *, tools=None):
    if route.get("uri") != "/mcp":
        raise MaterializationError("MCP endpoint materializer only accepts /mcp")
    if route.get("methods") != ["POST"]:
        raise MaterializationError("/mcp must be POST-only")

    policy = route.get("x-ouf-policy")
    trusted = route.get("x-ouf-trusted-identity")
    backend = route.get("x-ouf-backend-binding")
    if not isinstance(policy, dict) or not isinstance(trusted, dict) or not isinstance(backend, dict):
        raise MaterializationError("missing governed MCP route metadata")

    identity = require_text(policy, "identity")
    if identity != "OIDC":
        raise MaterializationError("/mcp requires OIDC")
    audience = require_text(policy, "requiredAudience")
    required_scope = require_text(policy, "requiredScope")
    allowed_actors = policy.get("allowedActorTypes")
    if not isinstance(allowed_actors, list) or not allowed_actors or not all(
        isinstance(v, str) and v for v in allowed_actors
    ):
        raise MaterializationError("missing MCP allowedActorTypes")

    issuer = require_https_url(installation, "issuerUrl")
    tools = published_tools() if tools is None else tools
    challenge, _ = oauth_response_values(installation, required_scope, tools=tools)
    service = require_text(backend, "service")
    port = backend.get("port")
    path = require_text(backend, "path")
    if path != "/mcp":
        raise MaterializationError("MCP backend path must remain /mcp")
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise MaterializationError("invalid MCP backend port")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", service):
        raise MaterializationError("invalid MCP backend service")

    stripped = trusted.get("stripClientHeaders")
    if not isinstance(stripped, list) or not stripped:
        raise MaterializationError("trusted header strip list is required")
    expected_injected = trusted.get("injectAfterVerification")
    if expected_injected != {"X-OUF-Gateway-Verified": "true"}:
        raise MaterializationError("Gateway verified marker contract changed")

    if not oidc_secret_ref.startswith(SECRET_REF_PREFIXES):
        raise MaterializationError("OIDC client secret must be an APISIX secret reference")

    plugins = {
        "request-id": route.get("plugins", {}).get("request-id", {}),
        "limit-count": route.get("plugins", {}).get("limit-count", {}),
        "request-validation": {
            "max_req_body_size": int(policy.get("maxRequestBytes", 1048576)),
            "body_schema": {
                "anyOf": [
                    {"type": "object"},
                    {"type": "array"}
                ]
            }
        },
        "client-control": {"max_body_size": int(policy.get("maxRequestBytes", 1048576))},
        "proxy-rewrite": {"uri": "/mcp"},
        "serverless-pre-function": {
            "phase": "rewrite",
            "functions": [trusted_pre_function(sorted(set(stripped)))],
        },
        "openid-connect": {
            **oidc_options(),
            "client_id": audience,
            "client_secret": oidc_secret_ref,
            "discovery": issuer + "/.well-known/openid-configuration",
            "bearer_only": True,
            "unauth_action": "deny",
            "use_jwks": True,
            "ssl_verify": True,
            # Bearer only. The access guard enforces connect and per-call scopes
            # together so an early generic OIDC 403 cannot swallow the challenge.
            "scope": " ".join(supported_scopes(required_scope, tools)),
            "claim_validator": {
                "audience": {
                    "required": True,
                    "match_with_client_id": True,
                }
            },
        },
        "response-rewrite": {
            "headers": {
                "set": {
                    "WWW-Authenticate": challenge
                }
            },
            "vars": [["status", "==", 401]],
        },
        "serverless-post-function": {
            "phase": "access",
            "functions": [scope_guard(required_scope, tools, allowed_actors), trusted_post_function(allowed_actors)],
        },
    }

    return {
        "id": require_text(route, "id"),
        "uri": "/mcp",
        "methods": ["POST"],
        "labels": {
            "ouf-managed": "true",
            "ouf-installation": require_text(installation, "installationId"),
            "ouf-installation-revision": str(installation.get("revision")),
            "ouf-protocol": "MCP",
        },
        "plugins": plugins,
        "upstream": {
            "type": "roundrobin",
            "scheme": "http",
            "nodes": {f"{service}:{port}": 1},
        },
    }


def materialize_protected_resource_route(route, installation, *, tools=None):
    policy = route.get("x-ouf-policy")
    if not isinstance(policy, dict):
        raise MaterializationError("missing governed MCP route policy")

    required_scope = require_text(policy, "requiredScope")
    _, metadata = oauth_response_values(installation, required_scope, tools=tools)

    return {
        "id": PROTECTED_RESOURCE_ROUTE_ID,
        "uri": PROTECTED_RESOURCE_METADATA_PATH,
        "methods": ["GET"],
        "labels": {
            "ouf-managed": "true",
            "ouf-installation": require_text(installation, "installationId"),
            "ouf-installation-revision": str(installation.get("revision")),
            "ouf-protocol": "OAUTH_PROTECTED_RESOURCE_METADATA",
        },
        "plugins": {
            "request-id": route.get("plugins", {}).get("request-id", {}),
            "limit-count": {"count": 120, "time_window": 60, "rejected_code": 429},
            "mocking": {
                "content_type": "application/json",
                "response_example": metadata,
                "response_headers": {
                    "Cache-Control": "public, max-age=300",
                    "X-Content-Type-Options": "nosniff",
                },
                "response_status": 200,
                "with_mock_header": False,
            },
        },
    }

def materialize(runtime, oidc_secret_ref):
    installation = runtime.get("x-ouf-installation")
    if not isinstance(installation, dict):
        raise MaterializationError("resolved installation metadata is required")

    candidates = [
        r for r in runtime.get("routes", [])
        if isinstance(r, dict)
        and (r.get("x-ouf-protocol") or {}).get("name") == "MCP"
        and (r.get("labels") or {}).get("exposure") == "public"
    ]
    if len(candidates) != 1:
        raise MaterializationError(f"expected exactly one public MCP endpoint, found {len(candidates)}")

    tools = published_tools()
    route = materialize_mcp_route(candidates[0], installation, oidc_secret_ref, tools=tools)
    protected_resource = materialize_protected_resource_route(candidates[0], installation, tools=tools)
    return {
        "formatVersion": "1.0",
        "installationId": require_text(installation, "installationId"),
        "installationRevision": installation.get("revision"),
        "installationChecksum": require_text(installation, "checksum"),
        "routes": [protected_resource, route],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--oidc-client-secret-ref", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    runtime = json.loads(args.runtime.read_text())
    result = materialize(runtime, args.oidc_client_secret_ref)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
