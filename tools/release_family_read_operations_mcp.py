"""Adopt the installed read selectors and their owner-specific mediation."""
import copy
import json

from tools.csv_lua import lua_source
from tools.delegation_functions import ROOT as LUA, operational_source
from tools.materialize_operational_execute import CAPABILITIES, dispatch_schema
from tools.mcp_dispatch_contract import EXECUTE_PATH, capability_contracts, envelope_refs, owner_request_schema, related_arguments

SNAPSHOT = LUA.parents[1] / 'contracts/mcp-read_operations_mcp-capabilities.json'
STATUS = 'ouf.system.status'
INGESTION = 'ouf.ingestion.status'
HISTORY = 'ouf.ingestion.history'
SEARCH = 'urban.object.search'
RELATED = 'urban.object.related_search'
EXPLAIN = 'ouf.operations.explain'
ACQUISITIONS = {
    'ouf.ingestion.acquisition.read': ('ingestion', 'afterLineageId', 'ingestion.contract.read ingestion.lineage.read ingestion.run.read',
                                       'ingestion-read-owner', 'X-OUF-Ingestion-Read-Receipt'),
    'urban.acquisition.read': ('udp', 'afterHandoffId', 'lineage.object.read lineage.property.read urban.object.read',
                               'udp-acquisition-owner', 'X-OUF-UDP-Acquisition-Receipt'),
}
ROUTES = {
    'mcp-related-search': RELATED,
    'mcp-operations-explain': EXPLAIN,
    'mcp-generic-execution': STATUS,
    'mcp-ingestion-status': INGESTION,
    # DN-L3-3: adopted from the MCP manifest aligned to the owner limit (100).
    'mcp-ingestion-history': HISTORY,
    'execute-urban-object-search': SEARCH,
    'execute-ouf-ingestion-acquisition-read': 'ouf.ingestion.acquisition.read',
    'execute-urban-acquisition-read': 'urban.acquisition.read',
    **{'execute-' + cap: cap for cap in (
        'ouf.operations.summary', 'ouf.operations.incidents', 'ouf.ingestion.operations.summary',
        'ouf.ingestion.operations.incidents', 'ouf.gateway.operations.summary', 'ouf.gateway.operations.incidents',
    )},
}
PRODUCERS = {cap for cap, spec in CAPABILITIES.items() if spec[0] != 'mcp'}
NONZERO_UUID = r'^(?!00000000-0000-0000-0000-000000000000$)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'


def declarations():
    rows = json.loads(SNAPSHOT.read_bytes())['capabilities']
    result = {row['capabilityId']: row for row in rows}
    expected = set(ROUTES.values()) - PRODUCERS
    if len(result) != len(rows) or result.keys() != expected:
        raise ValueError('incomplete read operations MCP snapshot')
    return result


def arguments(capability, *, csv=False):
    if capability in PRODUCERS:
        if capability in capability_contracts():
            raise ValueError('producer acquired a tool declaration; review the owner contract: ' + capability)
        return dispatch_schema(capability)['properties']['Arguments']
    original = declarations()[capability]['inputSchema']
    if capability == RELATED:
        return envelope_refs(related_arguments(original, csv=csv))
    schema = owner_request_schema(capability, original)
    fields = schema['properties']
    if capability in ACQUISITIONS or capability == EXPLAIN:
        for value in fields.values():
            if value.get('format') == 'uuid':
                value['pattern'] = NONZERO_UUID
    elif capability == SEARCH:
        fields['type']['pattern'] = r'^[^*%\x00-\x1f]+$'
        if csv:
            branches = search_schema()['properties']['Arguments']['oneOf']
            return {'oneOf': [envelope_refs(schema), branches[1]]}
    elif capability in ('ouf.operations.summary', HISTORY):
        # Same bounded timestamp accepted by the deployed producer facade and the installed history route.
        fields['since'].update(pattern=r'^.+T.+(Z|[+-][0-9]{2}:[0-9]{2})$', maxLength=100)
    return envelope_refs(schema)


def search_schema():
    return json.loads((LUA.parents[1] / 'schemas/mcp-gateway-object-search-dispatch-v1.json').read_bytes())


def related_pages(plugins, schema, screen):
    from tools.d245_contract import COUNTER, ID, array, closed
    from tools.release_family_codelist import document_guard
    props = schema['properties']['Arguments']['oneOf'][0]['properties']
    hit = closed(relationshipId=ID, urbanObjectId=ID, canonicalType=props['anchorTypeCode'])
    plan = closed(anchorObjectId=ID, anchorType=props['anchorTypeCode'], relationIri=props['relationIri'],
                  direction=props['direction'], targetTypes=props['targetTypeCodes'], maxResults=props['limit'],
                  physicalStrategy={'const': 'FIXED_RELATIONSHIP_JOIN'})
    page = closed(hits=array(hit, 200), truncated={'type': 'boolean'}, partial={'type': 'boolean'}, plan=plan)
    page['properties']['nextCursor'] = props['continuation']
    schemas = dict(page=page, count=closed(unit={'const': 'LINKS'}, count=COUNTER))
    # Like csv_search_plugins, keep the access signer and reserve the pre hook for the response.
    access = plugins['serverless-post-function']['functions']
    access[:0] = [screen, *plugins['serverless-pre-function']['functions']]
    plugins['serverless-pre-function'] = {'phase': 'body_filter', 'functions': [
        document_guard(schemas, list(schemas), True, 'filter_related.lua')]}
    plugins['response-rewrite'] = {'headers': {'remove': ['Content-Length', 'ETag', 'Last-Modified'],
                                               'set': {'Cache-Control': 'no-store'}}}


def csv_search_plugins(plugins):
    # The stock validator rewrites the request. Run its schema check on
    # original bytes in the access signer, reserving the other hook for UDP.
    plugins['request-validation']['_meta'] = {'disable': True}
    plugins['client-control'] = {'max_body_size': 65536}
    plugins['serverless-pre-function'] = {'phase': 'body_filter', 'functions': [
        lua_source('source_api_json.lua', csv=True) + '\n' + lua_source('filter_csv_search.lua')]}
    plugins['response-rewrite'] = {'vars': [['ouf_csv_search', '==', '1']],
                                   'headers': {'remove': ['Content-Length', 'ETag'],
                                               'set': {'Cache-Control': 'no-store'}}}


def mediation(cap, owner, path, scope, *, csv=False):
    constants = {}
    owner_key = None
    if cap in CAPABILITIES:
        profile = 'summary-execute-v1'
        constants.update(CAPABILITY=cap, OWNER=owner, REQUIRED_SCOPE=scope)
        if cap in PRODUCERS:
            owner_key = f'gateway.{owner}OperationalOwnerKeyEnv'
        source = operational_source(cap in PRODUCERS)
    elif cap in ACQUISITIONS:
        profile = 'acquisition-evidence-read-v1'
        _, cursor, scopes, purpose, header = ACQUISITIONS[cap]
        constants.update(CAPABILITY=cap, OWNER=owner, OWNER_PATH=path, REQUIRED_SCOPES=scopes,
                         CURSOR_FIELD=cursor, RECEIPT_PURPOSE=purpose,
                         RECEIPT_DOMAIN=f'ouf-{purpose}-v1.', RECEIPT_HEADER=header)
        owner_key = f'gateway.{owner}ReadOwnerKeyEnv'
        source = (LUA / 'execute_acquisition_read.lua').read_text()
    elif cap in (RELATED, EXPLAIN):
        if cap == RELATED:
            profile, operation = 'udp-search-execute-v1', 'SEARCH'
            purpose, domain, header = 'udp-object-search-owner', 'ouf-udp-search-owner-v1.', 'X-OUF-UDP-Search-Receipt'
        else:
            profile, operation = 'ingestion-read-owner-receipt-v1', 'READ'
            purpose, domain, header = 'ingestion-read-owner', 'ouf-ingestion-read-owner-v1.', 'X-OUF-Ingestion-Read-Receipt'
        owner_key = f'gateway.{owner}ReadOwnerKeyEnv'
        constants.update(CAPABILITY=cap, OWNER=owner, OWNER_PATH=path, OPERATION=operation, REQUIRED_SCOPE=scope,
                         RECEIPT_PURPOSE=purpose, RECEIPT_DOMAIN=domain, RECEIPT_HEADER=header)
        source = (LUA / 'execute_related_search_explain.lua').read_text()
    elif cap in (INGESTION, HISTORY):
        profile = 'ingestion-read-owner-receipt-v1'
        owner_key = 'gateway.ingestionReadOwnerKeyEnv'
        constants.update(CAPABILITY=cap, OWNER=owner, REQUIRED_SCOPE=scope)
        source = (LUA / 'execute_ingestion_read.lua').read_text()
    elif cap == SEARCH:
        profile = 'udp-search-execute-v1'
        owner_key = 'gateway.udpReadOwnerKeyEnv'
        source = lua_source('execute_object_search.lua', csv=csv)
        if csv:
            source = lua_source('source_api_json.lua', csv=True) + '\n' + source
    else:
        profile = 'status-execute-v1'
        source = (LUA / 'execute_status.lua').read_text()
    key = owner_key and ('RECEIPT_KEY_ENV' if cap in PRODUCERS else 'OWNER_KEY_ENV')
    return profile, owner_key, bind(constants, key, source)


def bind(constants, key, source):
    """One access function with the installation labels and the constants of its route."""
    lines = ['return function(conf, ctx)', 'local route = ctx.matched_route.value',
             'local labels = route.labels',
             "local issuers = route.plugins['openid-connect'].claim_validator.issuer.valid_issuers",
             'local ISSUER = issuers and #issuers == 1 and issuers[1]',
             "local DELEGATION_KEY_ENV = labels['ouf-delegation-key-env']",
             "local AUDIENCE = labels['ouf-audience']", "local MCP_WORKLOAD = labels['ouf-mcp-workload']",
             'if not ISSUER or not AUDIENCE or not MCP_WORKLOAD or not DELEGATION_KEY_ENV then return ngx.exit(503) end']
    if key:
        lines += [f"local {key} = labels['ouf-owner-key-env']",
                  f'if not {key} or {key} == DELEGATION_KEY_ENV then return ngx.exit(503) end']
    lines.extend(f'local {name} = {json.dumps(value)}' for name, value in constants.items())
    lines.extend([(LUA / 'delegation.lua').read_text(), source, 'end'])
    return '\n'.join(lines)


def materialize(runtime, generic, route_resource, installation, *, csv=False):
    from tools.apisix_request_schema import dispatch_validation

    resources = []
    manifest = declarations()
    for route_id, cap in ROUTES.items():
        uri = EXECUTE_PATH if cap == STATUS else EXECUTE_PATH + '/' + cap
        binding, = (r for r in runtime['routes'] if r.get('labels', {}).get('exposure') == 'internal'
                    and (r.get('x-ouf-capability') or {}).get('capabilityId') == cap)
        contract, policy = binding['x-ouf-capability'], binding['x-ouf-policy']
        owner, operation = contract['owner'], contract['operationType']
        service = binding['service_id']
        path = binding['plugins']['proxy-rewrite']['uri']
        scope, timeout = policy['requiredScope'], policy['timeoutSeconds']
        if cap in CAPABILITIES:
            expected_owner, expected_service, _, expected_path, expected_scope, expected_timeout = CAPABILITIES[cap]
        elif cap in ACQUISITIONS:
            expected_owner = ACQUISITIONS[cap][0]
            expected_service = expected_owner + '-acquisition-reader'
            expected_path = ('/api/udp/v1/operations/acquisition' if expected_owner == 'udp'
                             else '/api/internal/v1/ingestion/operations/acquisition')
            expected_scope, expected_timeout = manifest[cap]['requiredAuthorizationCapability'], 12
        else:
            expected_owner, expected_service, expected_path = {
                STATUS: ('mcp', 'ouf-mcp-server', '/api/internal/v1/mcp/operations/status'),
                INGESTION: ('ingestion', 'ouf-ingestion-runtime', '/api/internal/v1/ingestion/operations/status'),
                HISTORY: ('ingestion', 'ouf-ingestion-runtime', '/api/internal/v1/ingestion/operations/history'),
                SEARCH: ('udp', 'ouf-udp-object-resolution', '/api/udp/v1/objects/search'),
                RELATED: ('udp', 'ouf-udp-object-resolution', '/api/udp/v1/objects/related-search'),
                EXPLAIN: ('ingestion', 'ouf-ingestion-runtime', '/api/internal/v1/ingestion/operations/incidents/explain'),
            }[cap]
            expected_scope, expected_timeout = manifest[cap]['requiredAuthorizationCapability'], 3
        actors = (['HUMAN', 'HUMAN_USER', 'MCP_SERVER'] if cap == STATUS else
                  ['MCP_SERVER'] if cap in PRODUCERS else ['HUMAN_USER', 'MCP_SERVER']
                  if cap in CAPABILITIES or cap in (INGESTION, HISTORY, EXPLAIN) else ['HUMAN'])
        if ((owner, service, path, scope, timeout) !=
                (expected_owner, expected_service, expected_path, expected_scope, expected_timeout)
                or binding['methods'] != ['POST'] or binding.get('vars')
                or (cap != STATUS and binding['uri'] != uri) or generic['uri'] != EXECUTE_PATH
                or policy['identity'] != 'M2M' or policy['maxRequestBytes'] != 65536
                or policy['allowedServiceIdentities'] != [runtime['x-ouf-installation']['mcpServiceIdentity']]
                or policy['allowedActorTypes'] != actors or contract['humanRequired']
                or contract['toolEligible'] != (cap not in PRODUCERS)
                or operation != ('SEARCH' if cap in (SEARCH, RELATED) else 'READ')):
            raise ValueError('read operation binding drift: ' + cap)

        route = copy.deepcopy(generic)
        route.update(id=route_id, uri=uri)
        if cap not in CAPABILITIES:
            route.update(priority=0, status=1)
        plugins = route['plugins']
        schema = plugins['request-validation']['body_schema']
        fields = schema['properties']
        if cap != STATUS:
            fields.update(CapabilityID={'const': cap}, GatewayBindingRef={'const': 'capability://' + cap},
                          Owner={'const': owner})
            if cap in (SEARCH, RELATED, EXPLAIN):
                fields['OperationClass'] = {'const': operation}
        if cap in CAPABILITIES or cap in (INGESTION, HISTORY):
            fields['MaxResultBytes']['maximum'] = 524288
        if cap in (RELATED, EXPLAIN):
            fields['MaxResultBytes']['maximum'] = manifest[cap]['baseCostEnvelope']['hardMaxResultBytes']
        fields['Arguments'] = arguments(cap, csv=csv)
        plugins['request-validation'] = dispatch_validation(schema, policy['maxRequestBytes'])
        plugins['request-id'] = binding['plugins']['request-id']
        plugins['proxy-rewrite']['uri'] = path
        plugins['openid-connect']['claim_validator']['issuer'] = {'valid_issuers': [installation('gateway.issuerUrl')]}
        quota = 'gateway.rateLimits.readOperationsMcp.'
        plugins['limit-count'].update(count=installation(quota + 'count'), time_window=installation(quota + 'timeWindowSeconds'))
        profile, owner_key, post = mediation(cap, owner, path, scope, csv=csv)
        if csv and cap == SEARCH:
            csv_search_plugins(plugins)
        plugins['serverless-post-function']['functions'] = [post]
        route['labels'].update({'ouf-exposure': 'internal', 'ouf-mediation': profile,
                                'ouf-audience': installation('gateway.requiredAudience'),
                                'ouf-mcp-workload': installation('iam.workloadClients.mcpServer'),
                                'ouf-delegation-key-env': installation('gateway.delegationKeyEnv')})
        if owner_key:
            route['labels']['ouf-owner-key-env'] = installation(owner_key)
        # Status and the aggregate are separately bound upstreams in the inventory.
        backend = 'mcp-operational-aggregate' if cap in CAPABILITIES and owner == 'mcp' else service
        port = binding['x-ouf-backend-binding']['port']
        route['upstream'].update(nodes={f'{backend}:{port}': 1},
                                 timeout={'connect': 3 if cap in ACQUISITIONS else timeout, 'send': timeout, 'read': timeout})
        resources.append(route_resource(route, backend))
    return resources
