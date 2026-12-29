"""Release the owner-facing HUMAN APIs from RouteBindings and installed recovery contracts."""
from copy import deepcopy

from tools.mcp_dispatch_contract import opaque_cursor
from tools.ths_queries import CURSOR
from tools.oidc_availability import oidc_options
from tools.materialize_r4a_identity_preflight import materialize as preflight
from tools.published_data import CAPABILITY, REQUEST_BYTES, protect


SEMANTIC_IDS = {'semantic-human-card', 'semantic-human-decision', 'semantic-human-publish'}
READINESS_ID = 'trusted-human-ingestion-onboarding-readiness'
PREFLIGHT_IDS = {'ths-identity-preflight-read', 'ths-identity-preflight-create'}

QUARANTINE = '/api/trusted-human/v1/ingestion/quarantine'
JOBS = '/api/udp/v1/governance/materialization/jobs'
DISCOVERY = '/api/semantic/v1/operations/discovery'
UUID = '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}'
RECOVERY = (
    ('r4a-ingestion-human-quarantine-list', QUARANTINE, 'GET', None, 'ingestion.quarantine.read'),
    ('r4a-ingestion-human-quarantine-read', QUARANTINE, 'GET', '', 'ingestion.quarantine.read'),
    ('r4a-ingestion-human-quarantine-retry', QUARANTINE, 'POST', '/retry', 'ouf.ingestion.quarantine.retry'),
    ('r4a-udp-human-materialization-list', JOBS, 'GET', None, 'udp.materialization.retry'),
    ('r4a-udp-human-materialization-review', JOBS, 'GET', '', 'udp.materialization.retry'),
    ('r4a-udp-human-materialization-retry', JOBS, 'POST', '/retry', 'udp.materialization.retry'),
    ('semantic-discovery-operations-read', DISCOVERY, 'GET', None, 'ouf.semantic.discovery.operations.read'),
    ('semantic-discovery-operations-resume', DISCOVERY, 'POST', ':resume', 'ouf.semantic.discovery.operations.resume'),
)

# APISIX compares the complete plugin bodies, including Lua source.
STRIP_HEADERS = (
    "return function(conf, ctx) local headers=ngx.req.get_headers(0,true); for name,_ in pairs(headers) do "
    "if string.lower(name):sub(1,6)=='x-ouf-' then ngx.req.clear_header(name) end end end"
)
REQUIRE_HUMAN = (
    "return function(conf, ctx) local cjson=require('cjson.safe'); local auth=ngx.var.http_authorization; "
    "local token=auth and auth:match('^[Bb]earer%s+(.+)$'); local part=token and token:match('^[^.]+%.([^.]+)%.[^.]+$'); "
    "if not part then return ngx.exit(401) end; part=part:gsub('-','+'):gsub('_','/'); local rem=#part%4; "
    "if rem>0 then part=part..string.rep('=',4-rem) end; local raw=ngx.decode_base64(part); "
    "local claims=raw and cjson.decode(raw); if type(claims)~='table' then return ngx.exit(401) end; "
    "local actor=claims['ouf_actor_type']; if actor~='HUMAN' and actor~='HUMAN_USER' then return ngx.exit(403) end; end"
)


JOB_QUERY = """return function()""" + CURSOR + """
    local query = ngx.var.args
    if not query then return end
    local limit, seen_cursor
    for pair in (query .. '&'):gmatch('(.-)&') do
        local n = pair:match('^limit=(%d%d?)$')
        local token = pair:match('^cursor=([%w._~*+%%-]+)$')
        if n and not limit and tonumber(n) >= 1 and tonumber(n) <= 50 then limit = n
        elseif token and not seen_cursor and cursor(token) then seen_cursor = true
        else return ngx.exit(400) end
    end
end"""


def recovery_filter(*, browser=False):
    """Keep the owner's backoff. Only the THS reader schedules a new request."""
    from tools.csv_lua import lua_source
    guard = ("    if not ngx.var.uri:match('^/trusted%-human/onboarding/recoveries/') then return end\n"
             if browser else '')
    return {'phase': 'header_filter', 'functions': ['return function()\n' + guard + lua_source('retry_after.lua') + """
    local s = ngx.status
    if ngx.header['X-OUF-Startup'] == 'invalid' then return end
    if s == 408 or s == 425 or s == 429 or s == 502 or s == 503 or s == 504 then
        ngx.header['Retry-After'] = retry_after(ngx.header['Retry-After'], '5')
    end
end"""]}


def recovery_resources(installation):
    """A missing suffix selects an exact collection, an empty one a single UUID."""
    for route_id, path, method, suffix, scope in RECOVERY:
        if path == DISCOVERY:
            service = 'ouf-semantic-registry'
            description = 'Recupero discovery Semantic'
        elif path == JOBS:
            service = 'ouf-udp-object-resolution'
            description = 'Governed HUMAN recovery; owner authorization retained'
        else:
            service = 'ouf-ingestion-runtime'
            description = 'Governed HUMAN recovery; exact UUID action; owner authorization retained'
        selectors = {} if path == QUARANTINE else {'host': installation('gateway.publicApiHost')}
        if suffix is not None:
            prefix = path + ('/incidents/' if path == DISCOVERY else '/')
            selectors.update(uri=prefix + '*', vars=[['uri', '~~', '^' + prefix + UUID + suffix + '$']])
        else:
            selectors['uri'] = path
        access = [STRIP_HEADERS, REQUIRE_HUMAN]
        if path == JOBS and suffix is None:
            access.append(JOB_QUERY)
        host = installation('services.bindings.' + service)
        transport = (dict(scheme='https', pass_host='rewrite', upstream_host=host)
                     if path == DISCOVERY else dict(scheme='http'))
        quota = 'gateway.rateLimits.thsIngestionReadiness.'
        body = {
            'labels': {'ouf-exposure': 'internal'},
            'name': route_id, 'desc': description, 'status': 1, **selectors,
            'methods': [method],
            'plugins': {
                'request-id': {'algorithm': 'uuid', 'header_name': 'X-Correlation-ID', 'include_in_response': True},
                'limit-count': {'count': installation(quota + 'count'), 'rejected_code': 429,
                                'time_window': installation(quota + 'timeWindowSeconds')},
                'openid-connect': {
                    **oidc_options(),
                    'bearer_only': True, 'unauth_action': 'deny', 'use_jwks': True, 'ssl_verify': True,
                    'claim_validator': {'audience': {'required': True, 'match_with_client_id': True}},
                    'client_id': installation('gateway.requiredAudience'),
                    'client_secret': installation('gateway.oidcClientSecretRef'),
                    'discovery': installation('caddy.oidcDiscoveryUrl'), 'required_scopes': [scope],
                },
                'serverless-pre-function': recovery_filter(),
                'serverless-post-function': {'phase': 'access', 'functions': access},
            },
            'upstream': {'type': 'roundrobin', 'retries': 0, **transport,
                         'nodes': [{'host': host,
                                    'port': installation('services.ports.' + service), 'weight': 1}]},
        }
        yield {'kind': 'routes', 'id': route_id, 'body': body}


def published_read(template, *, preview=False):
    route = deepcopy(template)
    path = '/api/udp/v1/objects/published'
    route.update(id='ths-published-data-read', uri=path)
    route['labels'].pop('ouf-r4a')
    route['upstream']['timeout']['read'] = 20
    plugins = route['plugins']
    plugins['proxy-rewrite']['uri'] = path
    plugins['openid-connect']['required_scopes'] = [CAPABILITY]
    # Keep the preflight HUMAN guard after OIDC. Strip spoofed headers in
    # the same access hook so the other serverless hook can bound responses.
    strip = plugins.pop('serverless-pre-function')
    plugins['serverless-post-function']['functions'][:0] = strip['functions']
    fields = {key: {'type': 'string', 'minLength': 1}
              for key in ('sourceId', 'canonicalType', 'publicationRef', 'cursor')}
    fields['practiceRef'] = {'type': 'string', 'pattern': '^' + UUID + '$'}
    # UDP owns the choice between the two page contracts. The first one has no marker.
    fields['contract'] = {'type': 'string', 'enum': ['ouf.published-data.v2']}
    fields['pageSize'] = {'type': 'integer', 'minimum': 1, 'maximum': 100, 'default': 50}
    plugins['request-validation'] = {
        'max_req_body_size': REQUEST_BYTES, 'rejected_msg': 'UDP_INVALID_SEARCH_REQUEST',
        'body_schema': {'type': 'object', 'additionalProperties': False, 'properties': fields,
                        'required': ['sourceId', 'canonicalType', 'publicationRef', 'practiceRef']},
    }
    if preview:
        return open_data_preview(route)
    return protect(route, 'serverless-pre-function', REQUEST_BYTES)


def open_data_preview(route):
    # Same authenticated HUMAN chain and no-store policy. Only UDP may validate the cursor binding.
    path = '/api/udp/v1/open-data/preview'
    route.update(id='ths-open-data-preview', uri=path)
    plugins = route['plugins']
    plugins['proxy-rewrite']['uri'] = path
    route['labels'].update({'ouf-capability': CAPABILITY, 'ouf-surface': 'TRUSTED_HUMAN_OPEN_DATA',
                            'ouf-owner-response-limit': '3145728'})
    # Leave space for the selectors alongside Onboarding's 4096-character cursor.
    request_bytes = 8192
    plugins['client-control'] = {'max_body_size': request_bytes}
    plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
    validation = plugins['request-validation']
    validation['max_req_body_size'] = request_bytes
    schema = validation['body_schema']
    fields = schema['properties']
    del fields['pageSize']
    fields.update(contract={'enum': ['ouf.open-data.v1']}, part={'enum': ['FILE', 'HELD', 'OUT']},
                  draftHash={'type': 'string', 'pattern': '^sha256:[0-9a-f]{64}$'},
                  cursor={'oneOf': [{'type': 'null'}, opaque_cursor(4096)]})
    schema['required'] = list(fields)
    plugins['serverless-post-function']['functions'].insert(
        0, "return function(conf, ctx) if ngx.var.request_uri ~= ctx.matched_route.value.uri "
           "then return ngx.exit(400) end end")
    return route


def owner_routes(runtime, secret_ref, semantic_routes, review_routes, *, publishedData=False, open_data=False):
    """Keep each installed plugin shape, including the implicit limit-count key."""
    udp_service = 'ouf-udp-object-resolution'
    udp = preflight(runtime, secret_ref, udp_service)['routes']
    for routes, ids, service, quota in (
        (semantic_routes, SEMANTIC_IDS, 'ouf-semantic-registry', 'thsSemantic'),
        (review_routes, {READINESS_ID}, 'ouf-ingestion-runtime', 'thsIngestionReadiness'),
        (udp, PREFLIGHT_IDS, udp_service, 'thsIdentityPreflight'),
    ):
        for route_id in sorted(ids):
            route, = (r for r in routes if r['id'] == route_id)
            prefix = 'gateway.rateLimits.' + quota
            limit = dict(route['plugins']['limit-count'],
                         count={'$installation': prefix + '.count'},
                         time_window={'$installation': prefix + '.timeWindowSeconds'})
            body = dict(route, plugins={**route['plugins'], 'limit-count': limit})
            if route_id not in PREFLIGHT_IDS:
                body.update(priority=0, status=1)
            yield body, service
            if publishedData is True and route_id == 'ths-identity-preflight-create':
                yield published_read(body), service
                if open_data:
                    yield published_read(body, preview=True), service
