"""Opt-in row-model routes on the private source API host only."""
import copy
import json
from pathlib import Path

from tools.apisix_request_schema import dispatch_validation
from tools.delegation_functions import INSTALLATION_LABELS
from tools.release_family_source_api import conversation_resources, lua_dispatch, lua_screen, resources as fetch_resources

ONBOARDING = '/api/internal/v2/onboarding/row-model/'
SEMANTIC = '/api/internal/v1/semantic/row-model/'
LUA = Path(__file__).with_name('lua')
UUID = {'type': 'string', 'format': 'uuid', 'maxLength': 36,
        'pattern': '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}
UUID4 = {**UUID, 'pattern': '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'}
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
PUBLICATIONS = '/api/onboarding/v1/runtime/publications/'
MANAGED_REVIEW = 'row-model-managed-review-prepare'
SELECTORS = {
    'publication-active': '^' + PUBLICATIONS + r'[A-Za-z0-9_.:-]{1,160}/active$',
    'handoff-read': '^' + INTERNAL + r'handoffs/api:[0-9a-f]{64}$',
}
V2_ROUTES = {
    # method, exact path, backend, admitted caller, scope
    'codelist': ('POST', SEMANTIC + 'codelist', 'ouf-semantic-registry', 'onboarding',
                 'ouf.semantic.row-model.assess'),
    'csv-evidence': ('POST', ONBOARDING + 'csv-evidence', 'ouf-onboarding', 'semantic',
                     'ouf.onboarding.row-model.evidence.read'),
    'catalog-changed-retry': ('POST', RETRY, 'ouf-semantic-registry', 'human', 'ouf.semantic.row-model.retry'),
    'publication': ('GET', PUBLICATIONS + 'resolve', 'ouf-onboarding',
                    'ingestion-or-udp', CONFIG_READ),
    'publication-active': ('GET', PUBLICATIONS + '*', 'ouf-onboarding', 'ingestion-or-udp', CONFIG_READ),
    'mapping-bundle': ('GET', INTERNAL + 'onboarding/mapping-bundles/resolve', 'ouf-onboarding',
                       'ingestion-or-udp', CONFIG_READ),
    'mapping-evidence': ('GET', INTERNAL + 'onboarding/mapping-evidence/resolve', 'ouf-onboarding',
                         'ingestion', 'ouf.onboarding.mapping-evidence.read'),
    'ingestion-mapping-compatibility': ('POST', INTERNAL + 'ingestion/mapping-compatibility',
                                        'ouf-ingestion-runtime', 'onboarding', 'ouf.ingestion.mapping.check'),
    'udp-mapping-compatibility': ('POST', INTERNAL + 'udp/mapping-compatibility',
                                  'ouf-udp-object-resolution', 'onboarding', 'ouf.udp.mapping.check'),
    'lot-distinct': ('POST', INTERNAL + 'ingestion/lot-distinct/resolve', 'ouf-ingestion-runtime',
                     'onboarding', 'ouf.ingestion.lot-distinct.read'),
    'onboarding-lot-outcomes': ('POST', INTERNAL + 'onboarding/lot-outcomes', 'ouf-onboarding',
                                'ingestion', 'ouf.onboarding.lot-outcome.write'),
    'udp-lot-outcomes': ('POST', INTERNAL + 'udp/lot-outcomes', 'ouf-udp-object-resolution',
                         'ingestion', 'ouf.udp.lot-outcome.write'),
    'lot-handoffs': ('POST', INTERNAL + 'udp/lot-handoffs', 'ouf-udp-object-resolution',
                     'ingestion', 'udp.candidate.write'),
    'handoff-outcomes': ('GET', INTERNAL + 'handoff-outcomes', 'ouf-udp-object-resolution',
                         'ingestion', 'udp.candidate.write'),
    'handoff-read': ('GET', INTERNAL + 'handoffs/*', 'ouf-udp-object-resolution',
                     'ingestion', 'udp.candidate.write'),
}


def exchange_resources():
    """Proposed private wire for joint qualification. ACK is the owner's response."""
    ref = {'type': 'string', 'pattern': r'^\S+$', 'maxLength': 512}
    counter = {**POSITIVE, 'maximum': 9007199254740991}
    timestamp = {'type': 'string', 'format': 'date-time',
                 'pattern': r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$'}
    common = dict(eventId=UUID, tenant=ref, sourceId=ref, bundleRef=ref, effectiveAt=timestamp)
    withdrawal = closed(**common, sequence=counter, version=UUID)
    for recipient, service in [('ingestion', 'ouf-ingestion-runtime'), ('udp', 'ouf-udp-object-resolution')]:
        for producer in ('onboarding', 'authorization'):
            decision = closed(**common, authority={'const': producer}, authoritySequence=counter,
                              authorityVersion=counter, decisionRef=ref, decision={'enum': ['ALLOW', 'DENY']},
                              occurrenceRef=ref, expiresAt=timestamp)
            channels = {'decisions': decision}
            if producer == 'onboarding':
                channels['withdrawals'] = withdrawal
            for kind, schema in channels.items():
                action = f'{recipient}-{producer}-{kind}'
                uri = INTERNAL + f'{recipient}/row-model/{producer}/{kind}'
                scope = f'ouf.{recipient}.{producer}.{kind}.write'
                yield action, ('POST', uri, service, producer, scope), schema


def v2_schemas():
    text = {'type': 'string', 'pattern': r'\S'}
    value = closed(code={'type': 'string'})
    value['properties'].update(description={'type': 'string'}, count=POSITIVE)
    outcome = json.loads((LUA.parents[1] / 'contracts/ouf.row-model.v2/ouf.lot-outcome.v1.schema.json').read_bytes())
    definitions = outcome['$defs']
    definitions.pop('referenceLot')
    handoff = definitions.pop('lotHandoff')
    index = {'type': 'integer', 'minimum': 0, 'maximum': 9007199254740991}
    occurrence = closed(ordinal=index, group=text, indices={'type': 'array', 'items': index}, node=text, step=index)
    handoff['properties']['payload'].update(required=['lotOccurrence'], properties={'lotOccurrence': occurrence})
    criterion = {'enum': ['NOTATION', 'LABEL', 'PAIR']}
    document = {'type': 'object', 'minProperties': 1}
    # Native documents and their hashes are checked by the consumers. Reject
    # alternate wrappers before forwarding to either compatibility endpoint.
    evidence = closed(**{name: {} for name in (
        'contracts', 'scope', 'bundleHash', 'onboardingVersionId', 'configRevision', 'configurationHash',
        'generation', 'authorityPolicyRef', 'changeRepresentationProfile', 'sourceSchemaRef', 'model',
        'manifest', 'receiptRef', 'thsApproval', 'nativeDecision', 'attestations')})
    evidence['properties'].update(model=document, manifest=document, scope=document,
                                  thsApproval=document, nativeDecision=document, attestations={'type': 'array'})
    candidate = closed(publication=document, mapping=document, evidence=evidence)
    return {
        'codelist': closed(analysisId=UUID, sourceId=text, profileHash=HASH,
                           catalog=closed(version=text, publicationSetId=UUID, hash=HASH),
                           generation=text, field=text, propertyIri=text,
                           criterion=criterion,
                           values={'type': 'array', 'minItems': 1, 'items': value}, period=text),
        'csv-evidence': closed(practiceRef=UUID, analysisId=UUID, expectedVersion=POSITIVE, profileHash=HASH,
                               offset={'type': 'integer', 'minimum': 0}, limit=POSITIVE),
        'catalog-changed-retry': closed(eventId=UUID, reason={**text, 'minLength': 1, 'maxLength': 512}),
        'ingestion-mapping-compatibility': candidate,
        'udp-mapping-compatibility': candidate,
        'lot-distinct': {**closed(lot={'$ref': '#/$defs/lot'}, outcomeHash=HASH, field=text,
                                  distinctRef=text, distinctHash=HASH, criterion=criterion, period=text),
                         '$defs': definitions},
        'lot-handoffs': {**handoff, '$defs': definitions},
        'udp-lot-outcomes': outcome,
        'onboarding-lot-outcomes': outcome,
    }


def managed_arguments(legacy):
    """Only the bound CSV preparation on the private host uses this wire shape."""
    fields = legacy['properties']
    unit = copy.deepcopy(UNIT)
    unit['properties']['unitRef'] = {'const': 'table:0'}
    return closed(**{key: fields[key] for key in ('sourceId', 'onboardingVersionId', 'expectedVersion', 'commandKey')},
                  unitProfileRef=unit, rowModelBinding=closed(contract={'const': 'ouf.row-model.v2'}, **BATCH))


def lua_guard(*files):
    source = '\n'.join((LUA / name).read_text(encoding='utf-8') for name in files)
    return 'return function(conf, ctx)\n' + source + '\nend'


def row_model_resources(installation, resources, *, v2=False, exchange=False):
    if exchange and not v2:
        raise ValueError('private exchange requires v2')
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
        arguments['reconcile'] = {'oneOf': [
            closed(**BATCH, operation={'const': 'PROJECT'}, commandKey=UUID, requestHash=HASH),
            closed(**BATCH, operation={'const': 'PROPOSE'}, commandKey=UUID4, requestHash=HASH),
        ]}
        extra = V2_ROUTES.copy()
        schemas = v2_schemas()
        if exchange:
            workloads['ouf-authorization-workload'] = installation('iam.workloadClients.authorization')
            for action, spec, schema in exchange_resources():
                extra[action], schemas[action] = spec, schema
        review, = (r['body'] for r in resources if r['id'] == 'mcp-managed-file-review-prepare')
        legacy = review['plugins']['request-validation']['body_schema']['properties']['Arguments']
        arguments['managed-review-prepare'] = managed_arguments(legacy)
    guard = lua_guard('delegation.lua', 'source_api_json.lua', 'admit_row_model_service.lua')
    for action in (*arguments, *SERVICES, *extra):
        route_id = 'row-model-' + action
        if route_id == MANAGED_REVIEW:
            route = copy.deepcopy(review)
            path = route['uri']
            route.update(host=fetch['body']['host'], priority=1)
            plugins = route['plugins']
            schema = plugins['request-validation']['body_schema']
            schema['properties']['Arguments'] = arguments[action]
            plugins['request-validation'] = dispatch_validation(schema, 65536)
            plugins['client-control']['max_body_size'] = 65536
            plugins['serverless-pre-function']['functions'].append(
                lua_screen(schema['properties']['CapabilityID']['const']))
            plugins['serverless-post-function']['functions'].insert(
                0, lua_guard('delegation.lua', 'restore_row_model_review.lua'))
            backend = 'ouf-onboarding'
        elif action in arguments:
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
            limit = 2 * 1024 * 1024
            if caller == 'human':
                route['labels']['ouf-session-cookie'] = installation('gateway.rowModel.semanticSessionCookie')
                limit = 8192
            elif action.endswith(('-decisions', '-withdrawals')):
                route['labels']['ouf-exchange'] = action.rsplit('-', 1)[1]
                limit = 65536
            elif v2 and action in ('catalog-changed', 'csv-evidence'):
                limit = 65536
            plugins['client-control']['max_body_size'] = limit
            if action in schemas:
                plugins['request-validation'] = dispatch_validation(schemas[action], limit)
            plugins['serverless-post-function']['functions'] = [guard]
        route.update(name=route_id, uri=path)
        route['labels'].update(workloads)
        route['labels'].update({'ouf-exposure': 'internal', 'ouf-mediation': 'row-model-v2' if v2 else 'row-model-v1'})
        if action in SELECTORS:
            # Preserve the selected identifier. A literal wildcard must never reach the owner.
            route.update(priority=1, vars=[['uri', '~~', SELECTORS[action]]])
        elif route_id != MANAGED_REVIEW:
            plugins['proxy-rewrite'] = {'uri': path}
        plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
        plugins['limit-count'].update(key_type='constant', key=route_id,
                                      count=installation('gateway.rateLimits.rowModel.count'),
                                      time_window=installation('gateway.rateLimits.rowModel.timeWindowSeconds'))
        pre = plugins.setdefault('serverless-pre-function', {'phase': 'rewrite', 'functions': []})
        pre['functions'].insert(0, (LUA / 'screen_row_model.lua').read_text(encoding='utf-8'))
        if action in schemas:
            pre['functions'].append(lua_guard('source_api_json.lua', 'screen_row_model_document.lua'))
        upstream = route['upstream']
        host = installation('services.bindings.' + backend)
        upstream.update(scheme='https', retries=0, pass_host='rewrite', upstream_host=host,
                        nodes=[{'host': host, 'port': installation('services.ports.' + backend), 'weight': 1}])
        yield {'kind': 'routes', 'id': route_id, 'body': route}
