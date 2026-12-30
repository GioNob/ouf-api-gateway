#!/usr/bin/env python3
"""Materialize governed HUMAN Onboarding lifecycle RouteBindings."""
import argparse
import json
import re
from pathlib import Path

from tools.owner_timeouts import read_seconds
from tools.oidc_availability import oidc_options


class MaterializationError(RuntimeError):
    pass

SECRET_REF_PREFIXES=("$ENV://","$secret://")
TRUSTED_HEADERS=[
    "X-OUF-Gateway-Verified","X-OUF-Service-Principal","X-OUF-Principal-ID",
    "X-OUF-Tenant-ID","X-OUF-Actor-Type","X-OUF-Authentication-Context-Ref",
    "X-OUF-Token-Issuer","X-OUF-Token-Audience","X-OUF-Granted-Scopes",
]
ROUTE_IDS=(
    "trusted-human-onboarding-sources-get",
    "trusted-human-onboarding-sources-post",
    "trusted-human-onboarding-lifecycle-get",
    "trusted-human-onboarding-lifecycle-post",
    "trusted-human-onboarding-lifecycle-put",
    "trusted-human-onboarding-approvals-get",
    "trusted-human-onboarding-approvals-post",
    "trusted-human-managed-file-upload",
    "trusted-human-managed-file-actions-post",
    "trusted-human-managed-file-preview-get",
    "trusted-human-ingestion-onboarding-readiness",
)

def text(obj,key):
    value=obj.get(key)
    if not isinstance(value,str) or not value.strip():
        raise MaterializationError(f"missing or invalid {key}")
    return value.strip()

def strip_untrusted_headers():
    headers=",".join(json.dumps(h) for h in TRUSTED_HEADERS)
    return (
        "return function(conf, ctx) "
        f"local headers={{{headers}}}; "
        "for _,name in ipairs(headers) do ngx.req.clear_header(name) end "
        "end"
    )

# Only the new command has these transport limits. Onboarding owns the
# session/CSRF check, selection semantics and the frozen policy switch.
INVALID_SELECTION = """
        ngx.status = 422
        ngx.header.content_type = 'application/json'
        ngx.say('{"code":"CSV_ACCESS_SELECTION_INVALID"}')
        return ngx.exit(422)
"""
ACCESS_LIMITS = """
    local body = require('apisix.core').request.get_body(16384)
    if not body or #body > 16384 then return ngx.exit(413) end
    local command = require('cjson.safe').decode(body)
    if type(command) == 'table' and type(command.openOrdinals) == 'table'
        and #command.openOrdinals > 1024 then
""" + INVALID_SELECTION + """
    end
"""
# WorkflowThsApi accepts the second checkbox as a list of ordinals outside
# the four-field command. Preserve only this declaration across header stripping.
ACCESS_PAGE_GUARD = """return function(conf, ctx)
    if not ngx.var.uri:match('^/trusted%-human/onboarding/api/[^/]+/access$')
        or ngx.req.get_method() ~= 'POST' then return end
    local checked = ngx.req.get_headers(0)['x-ouf-csv-personal-checked']
    if checked ~= nil then
        if type(checked) ~= 'string' or #checked > 5120 or not checked:match('^[0-9,]+$') then
""" + INVALID_SELECTION + """
        end
        ctx.ouf_csv_checked = checked
    end
""" + ACCESS_LIMITS + "end"
ACCESS_PAGE_RESTORE = """return function(conf, ctx)
    if ctx.ouf_csv_checked then
        ngx.req.set_header('X-OUF-CSV-Personal-Checked', ctx.ouf_csv_checked)
    end
end"""


def owner_guard(suffix, limits):
    return """
    if ngx.var.uri:match('""" + suffix + """$') then
        local route = ctx and ctx.matched_route and ctx.matched_route.value
        local client = route and route.labels and route.labels['ouf-ths-client-id']
        if type(client) ~= 'string' or not client:match('^[A-Za-z0-9._%-]+$')
            or claims.azp ~= client or (claims.client_id ~= nil and claims.client_id ~= client) then
            return ngx.exit(403)
        end
""" + limits + "    end\n"


ACCESS_OWNER_GUARD = owner_guard('/review/access', ACCESS_LIMITS)


def meaning_limits():
    from tools.csv_lua import lua_source
    return (lua_source('source_api_json.lua', csv=True) + '\n'
            + lua_source('meaning_selection.lua'))


def enable_meanings(route, *, page, csv_version=False):
    # The wildcard also serves other commands. Retain their original ceiling.
    plugins = route['plugins']
    control = plugins['client-control']
    previous = control['max_body_size']
    control['max_body_size'] = 256 * 1024
    prefix = ('/trusted%-human/onboarding/api/' if page else '/api/trusted%-human/v1/approval%-challenges/')
    guard = "return function(conf, ctx)\n"
    if page and csv_version:
        # The CSV hook owns its size rejection (ROW_SIZE), after the session check.
        from tools.ths_csv_version import COMMAND
        guard += f"    if {COMMAND} then return end\n"
    guard += f"""    if not ngx.var.uri:match('^{prefix}[^/]+/meanings$') or ngx.req.get_method() ~= 'POST' then
        local length = tonumber(ngx.var.content_length)
        if (length and length > {previous}) or (ngx.var.http_transfer_encoding
            and not require('apisix.core').request.get_body({previous})) then return ngx.exit(413) end
        return
    end
"""
    if page:
        guard += """    local headers = ngx.req.get_headers(0)
    if type(headers.cookie) ~= 'string' or headers.cookie == '' then return ngx.exit(401) end
    local csrf = headers['x-csrf-token']
    if type(csrf) ~= 'string' or csrf == '' then return ngx.exit(403) end
""" + meaning_limits()
    plugins['serverless-pre-function']['functions'].insert(0, guard + "end")


def human_guard(*, approvals=False, csv_meaning_review=False, client_guard=''):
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
        "local claims=cjson.decode(ngx.decode_base64(payload) or ''); "
        "if type(claims)~='table' then return ngx.exit(401) end; "
        "if claims['ouf_actor_type']~='HUMAN' then return ngx.exit(403) end; "
        + client_guard
        + (ACCESS_OWNER_GUARD if approvals else "")
        + (owner_guard('/meanings', meaning_limits()) if csv_meaning_review else "") + "end"
    )

def materialize_route(route,installation,oidc_secret_ref,streaming_runtime=False,*,strip_all_ouf_headers=False):
    labels=route.get("labels") or {}
    policy=route.get("x-ouf-policy")
    backend=route.get("x-ouf-backend-binding")
    capability=route.get("x-ouf-capability")
    if labels.get("exposure")!="public":
        raise MaterializationError("trusted HUMAN route must be public")
    if not isinstance(policy,dict) or text(policy,"identity")!="OIDC":
        raise MaterializationError("trusted HUMAN route requires OIDC")
    if policy.get("allowedActorTypes")!=["HUMAN"]:
        raise MaterializationError("trusted HUMAN route must allow only HUMAN")
    if not isinstance(backend,dict) or not isinstance(capability,dict):
        raise MaterializationError("compiled route metadata required")
    if not oidc_secret_ref.startswith(SECRET_REF_PREFIXES):
        raise MaterializationError("OIDC client secret must be an APISIX secret reference")
    issuer=text(installation,"issuerUrl").rstrip("/")
    audience=text(installation,"gatewayAudience")
    scope=text(policy,"requiredScope")
    service=text(backend,"service")
    port=backend.get("port")
    uri=text(route,"uri")
    backend_path=text(backend,"path")
    methods=route.get("methods")
    timeout=policy.get("timeoutSeconds",10)
    if type(timeout) is not int or not 1 <= timeout <= 60:
        raise MaterializationError("bounded HUMAN lifecycle timeout required")
    if not isinstance(port,int) or port<1 or port>65535 or not re.fullmatch(r"[A-Za-z0-9._-]+",service):
        raise MaterializationError("invalid backend")
    if route.get("id"," ").startswith("trusted-human-managed-file-") and (service!="ouf-onboarding" or port!=8080):
        raise MaterializationError("managed-file remote upstream requires a verified transport profile")
    if not isinstance(methods,list) or len(methods)!=1 or methods[0] not in {"GET","POST","PUT"}:
        raise MaterializationError("unsupported HUMAN lifecycle method")
    wildcard="*" in uri
    if wildcard and (not uri.endswith("/*") or uri.count("*")!=1 or backend_path!=uri):
        raise MaterializationError("wildcard HUMAN route must preserve bounded namespace")
    strip_headers = strip_untrusted_headers()
    if strip_all_ouf_headers:
        strip_headers = (
            "return function() for name,_ in pairs(ngx.req.get_headers(0)) do "
            "if name:lower():sub(1,6)=='x-ouf-' then ngx.req.clear_header(name) end end end"
        )
    plugins={
        "request-id":(route.get("plugins") or {}).get("request-id",{}),
        "limit-count":(route.get("plugins") or {}).get("limit-count",{}),
        "client-control":{"max_body_size":int(policy.get("maxRequestBytes",5242880))},
        "serverless-pre-function":{"phase":"rewrite","functions":[strip_headers]},
        "openid-connect":{
            **oidc_options(),
            "client_id":audience,
            "client_secret":oidc_secret_ref,
            "discovery":issuer+"/.well-known/openid-configuration",
            "bearer_only":True,
            "unauth_action":"deny",
            "use_jwks":True,
            "ssl_verify":True,
            "required_scopes":[scope],
            "claim_validator":{"audience":{"required":True,"match_with_client_id":True}},
            "set_access_token_header":False,
            "set_id_token_header":False,
            "set_userinfo_header":False,
        },
        "serverless-post-function":{"phase":"access","functions":[human_guard()]},
    }
    if route.get("id")=="trusted-human-managed-file-upload" and streaming_runtime:
        plugins["proxy-control"]={"request_buffering":False}
    if not wildcard:
        plugins["proxy-rewrite"]={"uri":backend_path}
    return {
        "id":text(route,"id"),
        "uri":uri,
        "methods":methods,
        "labels":{
            "ouf-managed":"true",
            "ouf-exposure":"internal",
            "ouf-installation":text(installation,"installationId"),
            "ouf-installation-revision":str(installation.get("revision")),
            "ouf-capability":text(capability,"capabilityId"),
            "ouf-surface":"TRUSTED_HUMAN_ONBOARDING",
        },
        "plugins":plugins,
        "upstream":{
            "type":"roundrobin","scheme":"http",
            "nodes":{f"{service}:{port}":1},
            "retries":0,
            "timeout":{"connect":min(10,timeout),"send":min(10,timeout),"read":read_seconds(route["id"], timeout)},
        },
    }

def materialize(runtime,oidc_secret_ref,streaming_runtime=False):
    installation=runtime.get("x-ouf-installation")
    if not isinstance(installation,dict):
        raise MaterializationError("resolved installation metadata is required")
    indexed={r.get("id"):r for r in runtime.get("routes",[]) if isinstance(r,dict)}
    missing=[route_id for route_id in ROUTE_IDS if route_id not in indexed]
    if missing:
        raise MaterializationError("route not found: "+",".join(missing))
    routes=[materialize_route(indexed[route_id],installation,oidc_secret_ref,streaming_runtime) for route_id in ROUTE_IDS]
    return {
        "formatVersion":"1.0",
        "installationId":text(installation,"installationId"),
        "installationRevision":installation.get("revision"),
        "installationChecksum":text(installation,"checksum"),
        "routes":routes,
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime",type=Path,required=True)
    p.add_argument("--oidc-client-secret-ref",required=True)
    p.add_argument("--streaming-runtime",action="store_true",help="Generate proxy-control only for a separately verified APISIX-Runtime")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    result=materialize(json.loads(a.runtime.read_text()),a.oidc_client_secret_ref,a.streaming_runtime)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")

if __name__=="__main__":
    main()
