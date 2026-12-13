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
RUN_RECEIPTS = INTERNAL + 'onboarding/source-api/run-receipts/'
MANAGED_REVIEW = 'row-model-managed-review-prepare'
SELECTORS = {
    'run-receipt': '^' + RUN_RECEIPTS + r'[A-Za-z0-9_.:-]{1,160}$',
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


REF = {'type': 'string', 'pattern': r'^\S+$', 'maxLength': 512}
COUNTER = {**POSITIVE, 'maximum': 9007199254740991}
TIMESTAMP = {'type': 'string', 'format': 'date-time',
             'pattern': r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$'}
UDP = 'ouf-udp-object-resolution'
RAW_ID = 'r4a-udp-runtime-lake-write'


def candidate_schema(install=False):
    document = {'type': 'object', 'minProperties': 1}
    approval = dict(channel={'const': 'THS'}, decisionId=UUID, configurationHash=HASH, receiptRef=REF)
    evidence = dict(contracts={'type': 'array'}, scope=document, bundleHash=HASH, onboardingVersionId=UUID,
                    configRevision=COUNTER, configurationHash=HASH, generation=REF, authorityPolicyRef=REF,
                    changeRepresentationProfile=REF, sourceSchemaRef=REF, model=document, manifest=document,
                    receiptRef=REF, nativeDecision=document,
                    thsApproval={'oneOf': [closed(**approval), closed(**approval, version=COUNTER)]})
    if install:
        proof = closed(consumer={'enum': ['INGESTION_RUNTIME', 'UDP']}, attestationRef=REF,
                       configurationHash=HASH, configRevision=COUNTER, bundleHash=HASH,
                       compatible={'const': True}, expiresAt=TIMESTAMP)
        evidence['attestations'] = {'type': 'array', 'minItems': 2, 'maxItems': 2, 'items': proof}
    return closed(publication=document, mapping=document, evidence=closed(**evidence))


def exchange_resources():
    identity = dict(eventId=UUID, tenant=REF, sourceId=REF)
    lookup = closed(**identity, bodyHash=HASH)
    common = dict(**identity, bundleRef=REF)
    withdrawal = dict(**common, effectiveAt=TIMESTAMP, sequence=COUNTER, version=UUID)
    controls = []
    for recipient, service in [('ingestion', 'ouf-ingestion-runtime'), ('udp', UDP)]:
        for producer, operation in [('onboarding', 'PUBLISH'), ('authorization', 'MAPPING_READ')]:
            decision = closed(**withdrawal, producer={'const': producer.upper()}, operation={'const': operation},
                              scope={'type': 'string', 'pattern': r'\S', 'maxLength': 2048},
                              authorityVersion=COUNTER, decisionRef=REF, allowed={'type': 'boolean'},
                              configRevision=COUNTER, freshUntil=TIMESTAMP, withdrawalHead={**COUNTER, 'minimum': 0})
            channels = {'decisions': decision}
            if producer == 'onboarding':
                channels['withdrawals'] = closed(**withdrawal)
            for kind, schema in channels.items():
                controls.append((f'{recipient}-{producer}-{kind}', f'{recipient}/row-model/{producer}/{kind}',
                                 service, producer, f'ouf.{recipient}.{producer}.{kind}.write', schema))
    install = closed(**common, candidate=candidate_schema(install=True))
    unit = closed(profileId=UUID, profileVersion=COUNTER, unitRef={'const': 'table:0'}, schemaHash=HASH)
    install['properties']['asset'] = closed(fileHash=HASH, unitProfileRef=unit,
                                            rowHashes={'type': 'array', 'items': HASH, 'maxItems': 10000})
    conclusion = closed(**common, ingestionRunId=UUID, handoffId={'type': 'string', 'pattern': '^api:[0-9a-f]{64}$'},
                        decisionRef=UUID, disposition={'enum': ['APPLIED', 'RETRY_AUTHORIZED', 'TERMINAL_DISCARD']},
                        occurrenceRef=REF, itemSha256=BATCH['batchId'])
    for kind, producer, schema in [('install', 'onboarding', install), ('decision', 'authorization', conclusion)]:
        controls.append((f'udp-{producer}-{kind}', f'udp/lot-control/{producer.upper()}/{kind}',
                         UDP, producer, f'ouf.udp.lot.{producer}.{kind}', schema))
    for action, path, service, producer, scope, schema in controls:
        yield action, ('POST', INTERNAL + path, service, producer, scope), schema
        yield action + '-lookup', ('POST', INTERNAL + path + '/lookup', service, producer, scope), lookup
    # Authorization and Onboarding have distinct authorities in the same service.
    for owner in ('onboarding', 'authorization'):
        yield owner + '-ingestion-decision', (
            'GET', INTERNAL + owner + '/ingestion-decision', 'ouf-onboarding', 'ingestion',
            f'ouf.{owner}.ingestion-decision.read'), None


def periodic_resources():
    """C1. Only the eight private POSTs. The two decision GETs belong to exchange."""
    identifier = {**UUID, 'not': {'enum': ['00000000-0000-0000-0000-000000000000']}}
    ref = {'type': 'string', 'pattern': r'\S'}
    instant = {**TIMESTAMP, 'pattern': r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z$'}
    yes = {'type': 'boolean', 'const': True}
    index = {**COUNTER, 'minimum': 0}
    identity = dict(tenant=ref, sourceId=ref, bundleRef=ref)
    scope = closed(**identity, typeCode=ref, bundleVersion=ref)
    query = closed(**identity, candidateHash=HASH, attestationRef=identifier)
    head = closed(scope=scope, partitionKey=ref)
    for role in ('onboarding', 'authorization', 'ingestion'):
        if role != 'ingestion':
            yield f'udp-installed-{role}', (
                'POST', INTERNAL + 'udp/mapping-compatibility/installed/' + role.upper(), UDP, role,
                f'ouf.udp.lot.{role}.installed.read'), query
        yield f'udp-lot-head-{role}', (
            'POST', INTERNAL + 'udp/lot-head/' + role.upper(), UDP, role, f'ouf.udp.lot.{role}.head.read'), head

    preflight = closed(scope=scope, withdrawalSequence=index, expiresAt=instant, attestationExpiresAt=instant,
                       bundleHash=HASH, generation=ref, reserved=yes, policyVerified=yes, historyVerified=yes,
                       newPractice=yes, candidateHash=HASH, evidenceHash=HASH, onboardingClient=ref,
                       gatewayCertificateSha256=HASH)
    yield 'lot-preflight', ('POST', INTERNAL + 'ingestion/lot-preflights', 'ouf-ingestion-runtime',
                            'onboarding', 'ouf.ingestion.lot-preflight.write'), preflight

    def nullable(field):
        return {'oneOf': [field, {'type': 'null'}]}

    lot = closed(scope=scope, bundleHash=HASH, revision=COUNTER, partitionKey=ref, lotId=identifier,
                 ingestionRunId=identifier, sequenceNo=COUNTER, baseVisibleHash=nullable(HASH))
    base = closed(scope=scope, partitionKey=ref, sequenceNo=index, lotId=nullable(identifier),
                  ingestionRunId=nullable(identifier), outcomeHash=nullable(HASH), visibleHash=nullable(HASH))
    grant_request = closed(publicationId=identifier, receiptId=identifier, dueAt=instant, scopeId=identifier,
                           snapshotGeneration=COUNTER, lot=lot, base=base, commandHash=HASH)
    yield 'lot-grant', ('POST', INTERNAL + 'onboarding/lot-grants', 'ouf-onboarding',
                        'ingestion', 'ouf.onboarding.lot-grant.request'), grant_request
    receipt = closed(publicationId=identifier, publicationRef=ref, receiptId=identifier, runId=identifier,
                     confirmedCheckpointRef=ref, positionConfirmed=yes, udpHandoffConfirmed=yes)
    yield 'run-receipt', ('POST', RUN_RECEIPTS + '*', 'ouf-onboarding',
                          'ingestion', 'ouf.source.api.run-receipt.report'), receipt


def periodic_scope_guard(*, fetch=False):
    """Compare the resolved fetch binding with the entire C1 family before forwarding."""
    scopes = {spec[-1] for _, spec, _ in periodic_resources()}
    scopes.update(spec[-1] for action, spec, _ in exchange_resources() if action.endswith('-ingestion-decision'))
    reserved = ', '.join(f'[{json.dumps(scope)}]=true' for scope in sorted(scopes))
    binding = "route.plugins['openid-connect'].required_scopes[1]" if fetch else "route.labels['ouf-fetch-scope']"
    return f"""return function(conf, ctx)
    local route = ctx.matched_route.value
    local fetch = {binding}
    local reserved = {{{reserved}}}
    if type(fetch) ~= 'string' or #fetch == 0 or #fetch > 4096 or fetch:find('[%s%c]') or reserved[fetch] then
        return ngx.exit(503)
    end
end"""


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
    candidate = candidate_schema()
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


def lua_guard(*files, periodic=False):
    source = '\n'.join((LUA / name).read_text(encoding='utf-8') for name in files)
    if 'admit_row_model_service.lua' in files and not periodic:
        # Keep the existing Lua bytes and release fingerprints for all other channels.
        before, extension = source.split('-- BEGIN PERIODIC\n')
        _, after = extension.split('-- END PERIODIC\n')
        source = before + after
    return 'return function(conf, ctx)\n' + source + '\nend'


def workload_bindings(installation, v2, exchange):
    roles = ['onboarding', 'semantic', 'mcp']
    if v2:
        roles.extend(['ingestion', 'udp'])
    if exchange:
        roles.append('authorization')
    bindings = {}
    for role in roles:
        client = 'mcpServer' if role == 'mcp' else role
        bindings[f'ouf-{role}-workload'] = installation('iam.workloadClients.' + client)
        if v2:
            bindings[f'ouf-{role}-cert'] = installation('gateway.rowModel.clientCertSha256.' + role)
    return bindings


def row_model_resources(installation, resources, *, v2=False, exchange=False, periodic_lots=False):
    if type(periodic_lots) is not bool or (periodic_lots and (v2 is not True or exchange is not True)):
        raise ValueError('periodic lots require v2 and private exchange')
    if exchange and not v2:
        raise ValueError('private exchange requires v2')
    # Use the same OIDC/dispatch templates without publishing unrelated D-109 routes.
    templates = {row['id']: row['body'] for row in conversation_resources(installation, resources)
                 if row['id'] in ('mcp-source-api-prepare', 'mcp-source-api-read')}
    fetch, = fetch_resources(installation)
    workloads = workload_bindings(installation, v2, exchange)
    arguments = copy.deepcopy(ARGUMENTS)
    extra = {}
    schemas = {}
    controls = set()
    periodic = set()
    if v2:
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
            for action, spec, schema in exchange_resources():
                extra[action] = spec
                if schema is not None:
                    controls.add(action)
                    schemas[action] = schema
        if periodic_lots:
            for action, spec, schema in periodic_resources():
                periodic.add(action)
                extra[action] = spec
                schemas[action] = schema
        review, = (r['body'] for r in resources if r['id'] == 'mcp-managed-file-review-prepare')
        legacy = review['plugins']['request-validation']['body_schema']['properties']['Arguments']
        arguments['managed-review-prepare'] = managed_arguments(legacy)
    guard = lua_guard('delegation.lua', 'source_api_json.lua', 'admit_row_model_service.lua')
    if periodic_lots:
        scope_guard = periodic_scope_guard()
        periodic_guard = lua_guard('delegation.lua', 'source_api_json.lua', 'admit_row_model_service.lua', periodic=True)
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
            if v2 and action != 'read':
                schema['MaxResultBytes']['maximum'] = 65536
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
            scheduler = action in periodic or (periodic_lots and action.endswith('-ingestion-decision'))
            if scheduler:
                route['labels']['ouf-fetch-scope'] = installation('gateway.sourceApi.fetchScope')
                if backend == 'ouf-onboarding':
                    route['labels']['ouf-owner-response-limit'] = str(1024 * 1024)
                if method == 'GET':
                    limit = 0
                elif backend == UDP:
                    limit = 4096
                else:
                    # Permit a key through screen_row_model only for the three writes.
                    route['labels']['ouf-exchange'] = 'periodic-write'
                    limit = 65536
            elif caller == 'human':
                route['desc'] = installation('gateway.rowModel.semanticOriginUrl')
                route['labels']['ouf-xsrf-cookie'] = '__Host-OUF-SEM-XSRF'
                limit = 8192
            elif action in controls:
                kind = action.rsplit('-', 1)[1]
                route['labels'].update({'ouf-exchange': kind, 'ouf-owner-response-limit': '4096'})
                if kind != 'install':
                    limit = 4096 if kind == 'lookup' else 65536
            elif v2 and (method == 'GET' or action == 'catalog'):
                # Empty requests are enforced in Lua (NGINX interprets zero as unlimited).
                limit = 0
            elif v2 and action in ('catalog-changed', 'csv-evidence'):
                limit = 65536
            if action == 'csv-evidence':
                route['labels']['ouf-owner-response-limit'] = str(2 * 1024 * 1024)
            plugins['client-control']['max_body_size'] = limit
            if action in schemas:
                plugins['request-validation'] = dispatch_validation(schemas[action], limit)
            plugins['serverless-post-function']['functions'] = [scope_guard, periodic_guard] if scheduler else [guard]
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
        pre['functions'].insert(0, lua_guard('delegation.lua', 'source_api_json.lua', 'screen_row_model.lua'))
        if action in schemas:
            pre['functions'].append(lua_guard('source_api_json.lua', 'screen_row_model_document.lua'))
        upstream = route['upstream']
        host = installation('services.bindings.' + backend)
        upstream.update(scheme='https', retries=0, pass_host='rewrite', upstream_host=host,
                        nodes=[{'host': host, 'port': installation('services.ports.' + backend), 'weight': 1}])
        yield {'kind': 'routes', 'id': route_id, 'body': route}


def bind_row_model_raw(installation, resources):
    """Harden the single historic binding only in the private exchange profile."""
    route, = (r['body'] for r in resources if r['id'] == RAW_ID)
    plugins = route['plugins']
    if (route['uri'] != INTERNAL + 'lake/objects' or route['methods'] != ['POST']
            or plugins['openid-connect']['required_scopes'] != ['datalake.write']
            or plugins['client-control']['max_body_size'] != 10 * 1024 * 1024):
        raise ValueError('unexpected RAW binding')
    route['host'] = installation('gateway.sourceApi.internalHost')
    route['labels'].update({'ouf-mediation': 'row-model-v2', 'ouf-action': 'raw', 'ouf-caller': 'ingestion'})
    # Keep R2B's workload allowlist Ingestion-only, including during pin rotation.
    bindings = workload_bindings(installation, v2=True, exchange=True)
    route['labels'].update({key.replace('-workload', '-client'): value for key, value in bindings.items()})
    route['upstream'].update(scheme='https', pass_host='rewrite', upstream_host=installation('services.bindings.' + UDP))
    plugins['openid-connect'].update(set_access_token_header=False, set_id_token_header=False, set_userinfo_header=False)
    plugins['serverless-pre-function']['functions'].insert(
        0, lua_guard('delegation.lua', 'source_api_json.lua', 'screen_row_model.lua'))
    plugins['serverless-post-function']['functions'].insert(
        0, lua_guard('delegation.lua', 'source_api_json.lua', 'admit_row_model_raw.lua'))
    plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
