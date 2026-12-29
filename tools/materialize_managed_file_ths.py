"""Materialize only the first-party HUMAN picker UI route, bound to existing upload."""
import argparse
import json
from pathlib import Path

ROUTE_ID = 'trusted-human-managed-file-picker'
URI = '/trusted-human/managed-files/*'
LOGIN_ROUTE_ID = 'authorization-ths-login'
LOGIN_URIS = ['/oauth2/authorization/ouf-ths', '/login/oauth2/code/ouf-ths']
CAP = 'ouf.managed-source.file.upload'


# The picker is also the template for workflow, recovery and resolution pages.
# Restrict only known API reads. Page links and session login keep their queries.
API_QUERIES = """
    if ngx.var.request_method ~= 'GET' then return end
    local uri, raw = ngx.var.uri, ngx.var.request_uri
    local path = uri:match('^/trusted%-human/(.+)$')
    if not path then return end
    local query = raw:match('^[^?]+%?(.*)$')
    if path:match('^onboarding/api/[^/]+/values$') then
        if not query or not query:match('^from=%d+$') then return ngx.exit(400) end
    elseif path:match('^onboarding/api/[^/]+/rows$') or path:match('^onboarding/api/practices/[^/]+/rows$') then
        if query and not query:match('^line=%d+$') then return ngx.exit(400) end
    elseif query and (path == 'managed-files/session' or path == 'resolution/api/package'
        or path:match('^onboarding/api/[^/]+$') or path:match('^semantic/api/[^/]+$')
        or path:match('^onboarding/api/[^/]+/rows/list$') or path:match('^onboarding/api/practices/[^/]+/rows/list$')
        or path:match('^ingestion%-run%-recovery/api/[^/]+/[^/]+$')
        or path:match('^managed%-files/recovery/api/[^/]+/[^/]+$')
        or path:match('^managed%-files/recovery/api/[^/]+/[^/]+/ownership$')) then return ngx.exit(400) end
"""


def materialize(runtime):
    installation = runtime['x-ouf-installation']
    bindings = [r for r in runtime['routes'] if r.get('id') == 'trusted-human-managed-file-upload']
    if len(bindings) != 1:
        raise ValueError('exact managed-file HUMAN binding required')
    binding = bindings[0]
    policy = binding['x-ouf-policy']
    capability = binding['x-ouf-capability']
    backend = binding['x-ouf-backend-binding']
    if (binding.get('uri') != '/api/managed-sources/v1/files'
            or policy['identity'] != 'OIDC' or policy['requiredScope'] != CAP
            or policy['allowedActorTypes'] != ['HUMAN']
            or capability['capabilityId'] != CAP
            or backend['service'] != 'ouf-onboarding' or backend['port'] != 8080
            or backend['path'] != '/api/managed-sources/v1/files'):
        raise ValueError('managed-file HUMAN binding mismatch')
    return {'formatVersion': '1.0', 'installationId': installation['installationId'],
            'installationRevision': installation['revision'], 'routes': [{
                'id': ROUTE_ID, 'uri': URI, 'methods': ['GET', 'POST'],
                'labels': {'ouf-exposure': 'public', 'ouf-managed': 'true', 'ouf-installation': installation['installationId'],
                           'ouf-capability': CAP, 'ouf-surface': 'TRUSTED_HUMAN_MANAGED_FILE'},
                'plugins': {
                    'client-control': {'max_body_size': 10485760},
                    'proxy-control': {'request_buffering': False},
                    'serverless-pre-function': {'phase': 'rewrite', 'functions': [
                        "return function() for k,_ in pairs(ngx.req.get_headers(0)) do "
                        "local n=k:lower(); if n:sub(1,6)=='x-ouf-' or n=='authorization' "
                        "then ngx.req.clear_header(k) end end " + API_QUERIES + "end"]},
                },
                'upstream': {'type': 'roundrobin', 'scheme': 'http',
                             'nodes': {'ouf-onboarding:8080': 1}, 'retries': 0,
                             'timeout': {'connect': 10, 'send': 30, 'read': 30}},
            }, {
                'id': LOGIN_ROUTE_ID, 'labels': {'ouf-exposure': 'public'}, 'uris': LOGIN_URIS, 'methods': ['GET'],
                'plugins': {
                    'client-control': {'max_body_size': 65536},
                    'serverless-pre-function': {'phase': 'rewrite', 'functions': [
                        "return function() for k,_ in pairs(ngx.req.get_headers(0)) do "
                        "local n=k:lower(); if n:sub(1,6)=='x-ouf-' or n=='authorization' "
                        "then ngx.req.clear_header(k) end end end"]},
                },
                'upstream': {'type': 'roundrobin', 'nodes': {'ouf-onboarding:8080': 1},
                             'retries': 0, 'timeout': {'connect': 3, 'send': 3, 'read': 10}},
            }]}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    a.output.write_text(json.dumps(materialize(json.loads(a.runtime.read_text())), indent=2) + '\n')
