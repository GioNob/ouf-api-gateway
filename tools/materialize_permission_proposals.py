"""Add closed permission read/proposal/status mediation; no confirm or admin proxy."""
import argparse
import copy
import json
from pathlib import Path

from tools.ths_queries import get_query_guard
from tools.materialize_apisix_execute_runtime import materialize as status_runtime
from tools.apisix_request_schema import dispatch_validation
from tools.delegation_functions import function
ROOT=Path(__file__).resolve().parents[1]
CAPS={'authorization.permissions.read':('read','READ'),'authorization.permissions.propose':('propose','COMMAND'),'authorization.proposal.read':('status','READ')}
def materialize(runtime,oidc_secret_ref,delegation_key_env,owner_key_env):
    result=status_runtime(runtime,oidc_secret_ref,delegation_key_env)
    template=next(r for r in result['routes'] if r['uri']=='/internal/capabilities/v1/execute')
    schemas=json.loads((ROOT/'schemas/mcp-gateway-permissions-dispatch-v1.json').read_text())['oneOf']
    for cap,(mode,operation) in CAPS.items():
        candidates=[r for r in runtime['routes'] if (r.get('x-ouf-capability') or {}).get('capabilityId')==cap and r.get('labels',{}).get('exposure')=='internal']
        if len(candidates)!=1:raise ValueError('exact permission binding required: '+cap)
        binding=candidates[0];p=binding['x-ouf-policy'];c=binding['x-ouf-capability']
        path='/api/internal/v1/authorization/permissions/'+mode
        if binding['service_id']!='ouf-onboarding' or binding['plugins']['proxy-rewrite']['uri']!=path or c['owner']!='authorization' or c['operationType']!=operation or c.get('humanRequired') or not c.get('toolEligible') or p['identity']!='M2M' or p['requiredScope']!=cap or p['allowedActorTypes']!=['HUMAN'] or runtime['x-ouf-installation']['mcpServiceIdentity'] not in p['allowedServiceIdentities'] or p['maxRequestBytes']!=65536 or p['timeoutSeconds']!=3:
            raise ValueError('permission binding mismatch: '+cap)
        route=copy.deepcopy(template);route['id']='mcp-permissions-'+mode;route['uri']='/internal/capabilities/v1/execute/authorization/'+mode
        route['labels']['ouf-mediation']='permission-proposals-v1'
        schema, = (s for s in schemas if s['properties']['CapabilityID']['const'] == cap)
        route['plugins']['request-validation'] = dispatch_validation(schema, 65536)
        route['plugins']['serverless-post-function']['functions']=[function('execute_permissions',runtime['x-ouf-installation'],delegation_key_env,owner_key_env)]
        route['plugins']['proxy-rewrite']['uri']=path
        route['upstream']['nodes']={'ouf-onboarding:8080':1}
        result['routes'].append(route)
    # Human surface uses the owner's OIDC session and CSRF, never MCP receipts.
    for suffix,uris,methods in [
        ('logout',['/trusted-human/authorization/logout'],['POST']),
        ('page',['/trusted-human/authorization/','/trusted-human/authorization/permissions.js','/trusted-human/authorization/permissions.css',
                 '/trusted-human/authorization/session.js'],['GET']),
        ('api',['/trusted-human/authorization/api/proposals/*',
                '/trusted-human/authorization/api/permissions', '/trusted-human/authorization/api/revocations'],['GET','POST']),
        ('login',['/oauth2/authorization/ouf-ths','/login/oauth2/code/ouf-ths'],['GET']),
    ]:
        result['routes'].append({'id':'authorization-ths-'+suffix, 'labels': {'ouf-exposure': 'public'},
                                 'uris':uris,'methods':methods,'plugins':{'client-control':{'max_body_size':65536},'serverless-pre-function':{'phase':'rewrite','functions':["return function() local h=ngx.req.get_headers(0); for k,_ in pairs(h) do if k:lower():sub(1,6)=='x-ouf-' or k:lower()=='authorization' then ngx.req.clear_header(k) end end end"]}},'upstream':{'type':'roundrobin','nodes':{'ouf-onboarding:8080':1},'retries':0,'timeout':{'connect':3,'send':3,'read':10}}})
        hooks = result['routes'][-1]['plugins']['serverless-pre-function']['functions']
        if suffix in ('api', 'logout'):
            hooks.append("""return function()
    local uri, raw, method = ngx.var.uri, ngx.var.request_uri, ngx.var.request_method
    local permissions = uri == '/trusted-human/authorization/api/permissions'
    local revoke = uri == '/trusted-human/authorization/api/revocations'
    local logout = uri == '/trusted-human/authorization/logout'
    local path, query = raw:match('^([^?]+)%?(.*)$')
    if raw ~= uri and (not permissions or path ~= uri or method ~= 'GET') then return ngx.exit(400) end
    if method == 'GET' then
        if not permissions and not uri:match('^/trusted%-human/authorization/api/proposals/[^/]+$')
            then return ngx.exit(405) end
    elseif method ~= 'POST' or permissions then return ngx.exit(405) end
    if method == 'GET' or logout then
        if ngx.var.http_transfer_encoding or tonumber(ngx.var.content_length or 0) ~= 0 then return ngx.exit(400) end
        if permissions then
""" + get_query_guard('authorization', 'api/permissions') + """        end
        return
    end
    local action = uri:match('^/trusted%-human/authorization/api/proposals/[^/]+/(%a+)$')
    if not revoke and action ~= 'reject' and action ~= 'confirm' then return ngx.exit(400) end
    local core = require('apisix.core')
    local body = core.request.get_body(65536)
    if not body then return ngx.exit(413) end
    local value = require('cjson.safe').decode(body)
    if revoke then
        local text = {type='string', minLength=1}
        if type(value) ~= 'table' or not core.schema.check({type='object', additionalProperties=false,
            required={'policyRef','grantId','reason','requestId'}, properties={
                policyRef=text, grantId=text, reason={type='string', minLength=1, maxLength=1000},
                requestId={type='string', pattern='^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'}
            }}, value) then return ngx.exit(400) end
        return
    end
    local fields = {expectedHash={type='string'}}
    local position = {type='integer', minimum=1, maximum=32}
    if action == 'reject' then
        fields.feedback = {type='object', additionalProperties=false, required={'entry','comment'},
            properties={entry=position, comment={type='string', minLength=1, maxLength=1000}}}
    else
        fields.shownEntries = position
    end
    if type(value) ~= 'table' or not core.schema.check({type='object', additionalProperties=false,
        required={'expectedHash'}, properties=fields}, value) then return ngx.exit(400) end
end""")
    result['authorizationOwnerKeyEnv']=owner_key_env
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--oidc-client-secret-ref',required=True);p.add_argument('--delegation-key-env',required=True);p.add_argument('--owner-key-env',required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    a.output.write_text(json.dumps(materialize(json.loads(a.runtime.read_text()),a.oidc_client_secret_ref,a.delegation_key_env,a.owner_key_env),indent=2)+'\n')
