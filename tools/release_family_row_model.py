"""Opt-in row-model routes on the private source API host only."""
import copy
from pathlib import Path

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


def row_model_resources(installation, resources):
    # Use the same OIDC/dispatch templates without publishing unrelated D-109 routes.
    templates = {row['id']: row['body'] for row in conversation_resources(installation, resources)
                 if row['id'] in ('mcp-source-api-prepare', 'mcp-source-api-read')}
    fetch, = fetch_resources(installation)
    workloads = {'ouf-onboarding-workload': installation('iam.workloadClients.onboarding'),
                 'ouf-semantic-workload': installation('iam.workloadClients.semantic'),
                 'ouf-mcp-workload': installation('iam.workloadClients.mcpServer')}
    guard = '\n'.join((LUA / name).read_text(encoding='utf-8') for name in
                      ('delegation.lua', 'source_api_json.lua', 'admit_row_model_service.lua'))
    for action in (*ARGUMENTS, *SERVICES):
        route_id = 'row-model-' + action
        if action in ARGUMENTS:
            # Keep the existing execute envelope, workload admission and byte-exact receipt.
            suffix = 'read' if action == 'read' else 'prepare'
            route = copy.deepcopy(templates['mcp-source-api-' + suffix])
            plugins = route['plugins']
            schema = plugins['request-validation']['body_schema']['properties']
            schema['Arguments'] = copy.deepcopy(ARGUMENTS[action])
            path = ONBOARDING + action
            plugins['serverless-post-function']['functions'] = [
                lua_dispatch(INSTALLATION_LABELS, schema['CapabilityID']['const'], 'onboarding',
                             schema['OperationClass']['const'], path)]
            backend = 'ouf-onboarding'
        else:
            prefix, caller, scope = SERVICES[action]
            backend = 'ouf-semantic-registry' if prefix == SEMANTIC else 'ouf-onboarding'
            path = prefix + action
            route = copy.deepcopy(fetch['body'])
            route['labels'] = {'ouf-installation': installation('installationId'), 'ouf-capability': scope,
                               'ouf-caller': caller}
            if action == 'catalog':
                route['methods'] = [installation('gateway.rowModel.catalogMethod')]
            plugins = route['plugins']
            plugins['openid-connect']['required_scopes'] = [scope]
            plugins['client-control']['max_body_size'] = 2 * 1024 * 1024
            plugins['serverless-post-function']['functions'] = ['return function(conf, ctx)\n' + guard + '\nend']
        route.update(name=route_id, uri=path)
        route['labels'].update(workloads)
        route['labels'].update({'ouf-exposure': 'internal', 'ouf-mediation': 'row-model-v1'})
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
