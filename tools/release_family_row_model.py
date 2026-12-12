"""Opt-in row-model routes on the private source API host only."""
import copy
import json
from pathlib import Path

from tools.apisix_request_schema import dispatch_validation
from tools.delegation_functions import INSTALLATION_LABELS
from tools.release_family_source_api import conversation_resources, lua_dispatch, resources as fetch_resources

ONBOARDING = '/api/internal/v2/onboarding/row-model/'
SEMANTIC = '/api/internal/v1/semantic/row-model/'
LUA = Path(__file__).with_name('lua')
UUID = {'type': 'string', 'format': 'uuid', 'maxLength': 36,
        'pattern': '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}
HASH = {'type': 'string', 'pattern': '^sha256:[0-9a-f]{64}$', 'maxLength': 71}
POSITIVE = {'type': 'integer', 'minimum': 1}


def closed(**fields):
    return {'type': 'object', 'additionalProperties': False, 'required': list(fields), 'properties': fields}


UNIT = closed(profileId=UUID, profileVersion={**POSITIVE, 'maximum': 2147483647},
              unitRef={'const': 'collection:0'}, schemaHash=HASH)
BATCH = dict(batchId={'type': 'string', 'pattern': '^[0-9a-f]{64}$', 'maxLength': 64}, analysisId=UUID)
ARGUMENTS = {
    'project': closed(**BATCH, unitProfileRef=UNIT, expectedVersion={'const': 0, 'type': 'integer'}),
    'read': closed(**BATCH, practiceRef=UUID, unitProfileRef=UNIT, contract={'const': 'ouf.row-model.v1'},
                   view={'const': 'ROW_MODEL'}),
    'propose': closed(**BATCH, practiceRef=UUID, expectedVersion=POSITIVE, expectedRevision=POSITIVE,
                      basisHash=HASH, commandKey=UUID, readingHash=HASH, reason={'type': 'string', 'minLength': 1}),
}
SERVICES = {
    'catalog': (SEMANTIC, 'onboarding', 'ouf.semantic.row-model.read'),
    'assess': (SEMANTIC, 'onboarding', 'ouf.semantic.row-model.assess'),
    'attest': (ONBOARDING, 'semantic', 'ouf.onboarding.row-model.attest'),
    'catalog-changed': (ONBOARDING, 'semantic', 'ouf.onboarding.row-model.invalidate'),
}
INTERNAL = '/api/internal/v1/'
RETRY = '/trusted-human/v1/semantic/row-model/catalog-changed/retry'
CONFIG_READ = 'ouf.onboarding.configuration.read'
V2_ROUTES = {
    # method, exact path, backend, admitted caller, scope
    'codelist': ('POST', SEMANTIC + 'codelist', 'ouf-semantic-registry', 'onboarding',
                 'ouf.semantic.row-model.assess'),
    'csv-evidence': ('POST', ONBOARDING + 'csv-evidence', 'ouf-onboarding', 'semantic',
                     'ouf.onboarding.row-model.evidence.read'),
    'catalog-changed-retry': ('POST', RETRY, 'ouf-semantic-registry', 'human', 'ouf.semantic.row-model.retry'),
    'publication': ('GET', '/api/onboarding/v1/runtime/publications/resolve', 'ouf-onboarding',
                    'ingestion-or-udp', CONFIG_READ),
    'mapping-bundle': ('GET', INTERNAL + 'onboarding/mapping-bundles/resolve', 'ouf-onboarding',
                       'ingestion-or-udp', CONFIG_READ),
    'onboarding-lot-outcomes': ('POST', INTERNAL + 'onboarding/lot-outcomes', 'ouf-onboarding',
                                'ingestion', 'ouf.onboarding.lot-outcome.write'),
    'udp-lot-outcomes': ('POST', INTERNAL + 'udp/lot-outcomes', 'ouf-udp-object-resolution',
                         'ingestion', 'ouf.udp.lot-outcome.write'),
    'lot-handoffs': ('POST', INTERNAL + 'udp/lot-handoffs', 'ouf-udp-object-resolution',
                     'ingestion', 'udp.candidate.write'),
    'handoff-outcomes': ('GET', INTERNAL + 'handoff-outcomes', 'ouf-udp-object-resolution',
                         'ingestion', 'udp.candidate.write'),
}


def v2_schemas():
    text = {'type': 'string', 'pattern': r'\S'}
    value = closed(code={'type': 'string'})
    value['properties'].update(description={'type': 'string'}, count=POSITIVE)
    outcome = json.loads((LUA.parents[1] / 'contracts/ouf.row-model.v2/ouf.lot-outcome.v1.schema.json').read_bytes())
    definitions = outcome['$defs']
    definitions.pop('referenceLot')
    handoff = definitions.pop('lotHandoff')
    return {
        'codelist': closed(analysisId=UUID, sourceId=text, profileHash=HASH,
                           catalog=closed(version=text, publicationSetId=UUID, hash=HASH),
                           generation=text, field=text, propertyIri=text,
                           criterion={'enum': ['NOTATION', 'LABEL', 'PAIR']},
                           values={'type': 'array', 'minItems': 1, 'items': value}, period=text),
        'csv-evidence': closed(practiceRef=UUID, analysisId=UUID, expectedVersion=POSITIVE, profileHash=HASH,
                               offset={'type': 'integer', 'minimum': 0}, limit=POSITIVE),
        'catalog-changed-retry': closed(eventId=text, reason=text),
        'lot-handoffs': {**handoff, '$defs': definitions},
        'udp-lot-outcomes': outcome,
        'onboarding-lot-outcomes': outcome,
    }


def row_model_resources(installation, resources, *, v2=False):
    # Use the same OIDC/dispatch templates without publishing unrelated D-109 routes.
    templates = {row['id']: row['body'] for row in conversation_resources(installation, resources)
                 if row['id'] in ('mcp-source-api-prepare', 'mcp-source-api-read')}
    fetch, = fetch_resources(installation)
    workloads = {'ouf-onboarding-workload': installation('iam.workloadClients.onboarding'),
                 'ouf-semantic-workload': installation('iam.workloadClients.semantic'),
                 'ouf-mcp-workload': installation('iam.workloadClients.mcpServer')}
    arguments = copy.deepcopy(ARGUMENTS)
    extra = {}
    schemas = {}
    if v2:
        workloads.update({f'ouf-{name}-workload': installation('iam.workloadClients.' + name)
                          for name in ('ingestion', 'udp')})
        read_v2 = copy.deepcopy(arguments['read'])
        fields = read_v2['properties']
        fields['contract'] = {'const': 'ouf.row-model.v2'}
        fields['unitProfileRef']['properties']['unitRef'] = {
            'type': 'string', 'pattern': '^(table|collection):(0|[1-9][0-9]{0,3})$'}
        arguments['read'] = {'oneOf': [arguments['read'], read_v2]}
        arguments['reconcile'] = closed(**BATCH, operation={'enum': ['PROJECT', 'PROPOSE']},
                                        commandKey=UUID, requestHash=HASH)
        extra = V2_ROUTES
        schemas = v2_schemas()
    guard = '\n'.join((LUA / name).read_text(encoding='utf-8') for name in
                      ('delegation.lua', 'source_api_json.lua', 'admit_row_model_service.lua'))
    for action in (*arguments, *SERVICES, *extra):
        route_id = 'row-model-' + action
        if action in arguments:
            # Keep the existing execute envelope, workload admission and byte-exact receipt.
            suffix = 'read' if action in ('read', 'reconcile') else 'prepare'
            route = copy.deepcopy(templates['mcp-source-api-' + suffix])
            plugins = route['plugins']
            schema = plugins['request-validation']['body_schema']['properties']
            schema['Arguments'] = arguments[action]
            if action == 'reconcile':
                route['labels']['ouf-original-scope'] = 'ouf.source.api.prepare'
            path = ONBOARDING + action
            plugins['serverless-post-function']['functions'] = [
                lua_dispatch(INSTALLATION_LABELS, schema['CapabilityID']['const'], 'onboarding',
                             schema['OperationClass']['const'], path)]
            backend = 'ouf-onboarding'
        else:
            if action in extra:
                method, path, backend, caller, scope = extra[action]
            else:
                prefix, caller, scope = SERVICES[action]
                backend = 'ouf-semantic-registry' if prefix == SEMANTIC else 'ouf-onboarding'
                path = prefix + action
                method = installation('gateway.rowModel.catalogMethod') if action == 'catalog' and not v2 else 'POST'
            route = copy.deepcopy(fetch['body'])
            route['labels'] = {'ouf-installation': installation('installationId'), 'ouf-capability': scope,
                               'ouf-caller': caller, 'ouf-action': action}
            route['methods'] = [method]
            plugins = route['plugins']
            plugins['openid-connect']['required_scopes'] = [scope]
            limit = 65536 if caller == 'human' else 2 * 1024 * 1024
            plugins['client-control']['max_body_size'] = limit
            if action in schemas:
                plugins['request-validation'] = dispatch_validation(schemas[action], limit)
            plugins['serverless-post-function']['functions'] = ['return function(conf, ctx)\n' + guard + '\nend']
        route.update(name=route_id, uri=path)
        route['labels'].update(workloads)
        route['labels'].update({'ouf-exposure': 'internal', 'ouf-mediation': 'row-model-v2' if v2 else 'row-model-v1'})
        plugins['proxy-rewrite'] = {'uri': path}
        plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
        plugins['limit-count'].update(key_type='constant', key=route_id,
                                      count=installation('gateway.rateLimits.rowModel.count'),
                                      time_window=installation('gateway.rateLimits.rowModel.timeWindowSeconds'))
        pre = plugins.setdefault('serverless-pre-function', {'phase': 'rewrite', 'functions': []})
        pre['functions'].insert(0, (LUA / 'screen_row_model.lua').read_text(encoding='utf-8'))
        upstream = route['upstream']
        host = installation('services.bindings.' + backend)
        upstream.update(scheme='https', retries=0, pass_host='rewrite', upstream_host=host,
                        nodes=[{'host': host, 'port': installation('services.ports.' + backend), 'weight': 1}])
        yield {'kind': 'routes', 'id': route_id, 'body': route}
