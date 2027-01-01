"""Opt-in row-model routes on private installation hosts."""
import copy
import hashlib
import json
from pathlib import Path

from tools.apisix_request_schema import apisix_dialect, dispatch_validation
from tools.csv_lua import lua_source
from tools.delegation_functions import INSTALLATION_LABELS
from tools.csv_version import CHECKS, DESTINATIONS, DIGEST as CSV_VERSION_SHA256, MIB, OPERATIONS
from tools.large_files import CANDIDATES, admission
from tools.materialize_apisix_authorization_runtime import workload_guard
from tools.mcp_dispatch_contract import READER_PROOFS, READER_PROOFS_DEFAULT, reader_transports
from tools.release_family_source_api import conversation_resources, lua_dispatch, lua_screen, resources as fetch_resources

ONBOARDING = '/api/internal/v2/onboarding/row-model/'
SEMANTIC = '/api/internal/v1/semantic/row-model/'
LUA = Path(__file__).with_name('lua')
CONTRACTS = LUA.parents[1] / 'contracts/ouf.row-model.v2'
UUID = {'type': 'string', 'format': 'uuid', 'maxLength': 36,
        'pattern': '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}
UUID4 = {**UUID, 'pattern': '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'}
HASH = {'type': 'string', 'pattern': '^sha256:[0-9a-f]{64}$', 'maxLength': 71}
POSITIVE = {'type': 'integer', 'minimum': 1}


def closed(**fields):
    return {'type': 'object', 'additionalProperties': False, 'required': list(fields), 'properties': fields}


UNIT = closed(profileId=UUID, profileVersion={**POSITIVE, 'maximum': 2147483647},
              unitRef={'const': 'collection:0'}, schemaHash=HASH)
READER_REVISION = {'type': 'integer', 'minimum': 0, 'maximum': 2147483647}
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
CSV_PREPARE = 'ouf.managed-source.onboarding.review.prepare'
CSV_READ = 'ouf.managed-source.onboarding.read'
CSV_LIMIT = 2 * 1024 * 1024
PRIVATE_EXECUTE = {
    'create': ('mcp-managed-file-create', 'ouf-onboarding', 'ouf.managed-source.onboarding.create'),
    'discovery-assess': ('mcp-semantic-discovery-request', 'ouf-semantic-registry', 'ouf.semantic.discovery'),
    'adopt': ('mcp-semantic-discovery-adopt', 'ouf-semantic-registry', 'ouf.semantic.discovery'),
    'get': ('mcp-semantic-get', 'ouf-semantic-registry', 'ouf.semantic.consultation.read'),
}
V2_ROUTES = {
    'pin': ('GET', ONBOARDING + 'pin', 'ouf-onboarding', 'mcp-or-semantic', 'ouf.onboarding.row-model.pin.read'),
    'source': ('GET', ONBOARDING + 'source', 'ouf-onboarding', 'mcp', 'ouf.onboarding.row-model.pin.read'),
    'terms': ('POST', SEMANTIC + 'terms', 'ouf-semantic-registry', 'onboarding', 'ouf.semantic.row-model.read'),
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
FILE_ID = 'onboarding-managed-file-read'
FILE_SCOPE = 'ouf.internal.object-storage.read'
CONFIRMATIONS = {'lot-candidate', 'lot-run'}
VISIBILITY = 'udp-onboarding-visibility'
OPEN_DATA = 'udp-onboarding-open-data'
VISIBILITY_BYTES = 262144
# Only these existing private routes can carry OWNER. New actions default to API.
CSV_EXECUTION = {
    VISIBILITY, VISIBILITY + '-lookup', OPEN_DATA, OPEN_DATA + '-lookup',
    'publication', 'publication-active', 'mapping-bundle', 'mapping-evidence',
    'ingestion-mapping-compatibility', 'udp-mapping-compatibility',
    'lot-handoffs', 'udp-lot-outcomes', 'onboarding-lot-outcomes',
    'lot-preflight', 'lot-grant', 'udp-installed-authorization', 'udp-installed-onboarding',
    'ingestion-quarantines', 'udp-lot-quarantine-onboarding',
    'udp-lot-head-ingestion', 'udp-lot-head-authorization', 'udp-lot-head-onboarding',
    'onboarding-ingestion-decision', 'authorization-ingestion-decision',
    'udp-onboarding-install', 'udp-onboarding-install-lookup',
} | {f'{recipient}-{channel}{suffix}' for recipient in ('ingestion', 'udp')
     for channel in ('onboarding-decisions', 'authorization-decisions', 'onboarding-withdrawals')
     for suffix in ('', '-lookup')}


def csv_asset():
    unit = closed(profileId=UUID, profileVersion=COUNTER, unitRef={'const': 'table:0'}, schemaHash=HASH)
    return closed(fileHash=HASH, unitProfileRef=unit,
                  rowHashes={'type': 'array', 'items': HASH, 'maxItems': 10000},
                  rowGroups={'type': 'array', 'items': {'type': 'string', 'pattern': r'\S'}, 'maxItems': 10000})


EXTENSIONS = {'type': 'array', 'minItems': 1, 'maxItems': 1, 'items': {'enum': ['ouf.codelist.v1']}}


def candidate_schema(install=False, *, csv_local_key=False):
    document = {'type': 'object', 'minProperties': 1}
    # Keep native documents open. Only constrain the identity-bearing paths.
    def native(*required, **fields):
        return {'type': 'object', 'properties': fields, **({'required': list(required)} if required else {})}

    text = {'type': 'string', 'minLength': 1}
    typed = native('typeCode', typeCode=text)
    order = {'type': 'array', 'minItems': 1, 'items': text}
    properties = {'type': 'array', 'minItems': 1, 'items': native('authorityOrder', authorityOrder=order)}
    runtime = native(execution=document, udp=native(materialization=native(properties=properties)))
    publication = native('source', 'semanticMapping', 'objectTypes',
                         source=native('sourceId', sourceId=text),
                         semanticMapping=native('sourceType', sourceType=typed),
                         objectTypes={'type': 'array', 'minItems': 1, 'maxItems': 1,
                                      'items': native('typeCode', 'schemaRef', typeCode=text, schemaRef=text)},
                         authorityProfile=native('authorityPolicyRef', authorityPolicyRef=text,
                                                 rules={'type': 'array', 'items': document}),
                         extractionProfile=native(runtime=runtime, projection=document))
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
        for part in (proof, publication):
            part['properties']['extensions'] = EXTENSIONS
    candidate = closed(publication=publication, mapping=document, evidence=closed(**evidence))
    if install:
        candidate['properties']['evidence']['properties']['extensions'] = EXTENSIONS
    # Required only for CSV. The Lua guard binds this to the actual mapping mode.
    candidate['properties']['asset'] = csv_asset()
    if csv_local_key:
        constrain_csv_candidate(candidate)
    return candidate


def props(**fields):
    return {'properties': fields}


LOCAL_TARGET = {'required': ['role'], **props(role={'enum': ['LOCAL_KEY']})}
LOCAL_LEAF = {'required': ['target'], **props(target=LOCAL_TARGET)}
NO_LOCAL_KEY = {'items': {'not': LOCAL_LEAF}}


def technical_plan(leaves):
    # CSV conventions 57 and 60. The owner checks membership, meaning and values.
    policy = {'required': ['policyRef'], **props(policyRef={'enum': ['urn:ouf:csv:access:v1']})}
    return props(roots=props(dataset={'enum': ['http://www.w3.org/ns/dcat#Dataset']}),
                 groups={'items': props(scope={'enum': ['LOT']}, key={'minItems': 1})},
                 **{leaves: {'not': NO_LOCAL_KEY, 'items': policy}})


def constrain_csv_candidate(candidate):
    # Both CHECK and INSTALL resolve pointers from the HTTP body. Keep mapping
    # definitions separate even when names coincide with those of the model.
    model, definitions = model_schema(basis=False, csv_only=True, csv_local_key=True)
    mapping = json.loads((CONTRACTS / 'ouf.mapping-bundle.v1.csv-key-128.schema.json').read_bytes())
    del mapping['$id']
    mapping = apisix_dialect(mapping, csv_local_key=True)
    pending = [mapping]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            if '$ref' in node:
                if not node['$ref'].startswith('#/$defs/'):
                    raise ValueError('expected local mapping definition')
                node['$ref'] = '#/$defs/mapping/' + node['$ref'][2:]
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    candidate['$defs'] = {**definitions, 'mapping': mapping}

    # Keep open historical documents on their existing path. A technical
    # target in either copy requires both complete CSV documents.
    ordinary = {'items': {'not': LOCAL_LEAF, **props(alternatives=NO_LOCAL_KEY)}}
    legacy = props(mapping=props(include=ordinary),
                   evidence=props(model=props(plan=props(leaves=ordinary))))
    mapping['properties']['changeRepresentationProfile'] = {'enum': ['FULL_SNAPSHOT']}
    mapping['allOf'].append(technical_plan('include'))
    model['allOf'].append(props(plan=props(leaves={'not': NO_LOCAL_KEY})))
    candidate['anyOf'] = [legacy, {'required': ['asset'], **props(
        mapping={'$ref': '#/$defs/mapping'}, evidence=props(model=model))}]


def open_data_event(common):
    text = {'type': 'string', 'pattern': r'\S'}
    iri = {'type': 'string', 'pattern': r'^[A-Za-z][A-Za-z0-9+.-]*:\S+$'}
    null = {'type': 'null'}
    key = dict(node=text, iri=iri)
    entries = {'type': 'array', 'items': iri, 'uniqueItems': True}
    criteria = {'type': 'array', 'items': closed(**key, out=entries, known=entries)}
    person = closed(answer={'enum': ['THINGS', 'SOME_ROWS']}, reason={**text, 'maxLength': 1000},
                    rowCriteria=criteria)
    person['anyOf'] = [{'properties': {'answer': {'enum': ['SOME_ROWS']}}},
                       {'properties': {'rowCriteria': {'maxItems': 0}}}]
    signals = ['IBAN', 'EMAIL', 'PHONE', 'PLATE', 'NAME_SHAPE', 'NEW_VALUE', 'LOCATION', 'FORMULA']
    header = {'type': 'string', 'pattern': r'^[a-z][a-z0-9_]{0,62}$(?!\n)', 'not': {'enum': ['id']}}
    # The meaning Onboarding verified for this column. UDP accepts exactly these two shapes.
    label = {**text, 'maxLength': 200}
    number = r'(0|[1-9][0-9]*)'
    verified = dict(revisionId=UUID, publicationSetId=UUID, label=label,
                    semanticVersion={'type': 'string', 'maxLength': 128,
                                     'pattern': rf'^{number}\.{number}\.{number}$(?!\n)'})
    datatypes = ['http://www.w3.org/2001/XMLSchema#' + kind for kind in ('integer', 'decimal')]
    term = {'oneOf': [
        closed(**verified, vocabularyRef=iri),
        closed(**verified, datatype={'enum': datatypes},
               unit={'oneOf': [closed(label=text), closed(label=text, iri=iri)]})]}
    column = closed(**key, header=header)
    column['properties']['term'] = term
    rule = closed(
        name={'type': 'string', 'maxLength': 80, 'pattern': r'^[a-z0-9]+(-[a-z0-9]+)*$(?!\n)',
              'not': {'enum': ['catalogo', 'ente', 'ufficio']}},
        title={**text, 'maxLength': 200}, description={**text, 'maxLength': 4000},
        theme=iri, frequency=iri, office=text, hvd={'oneOf': [null, iri]}, territorial={'type': 'boolean'},
        columns={'type': 'array', 'minItems': 1, 'maxItems': 1024, 'items': column},
        person=person, accepted={'type': 'array', 'items': closed(**key, signal={'enum': signals})},
        rows={'type': 'array', 'maxItems': 1000,
              'items': closed(id=UUID, valueHash=HASH, publish={'type': 'boolean'})})
    event = closed(**common, number=COUNTER, baseNumber={**COUNTER, 'minimum': 0}, baseHash=HASH,
                   action={'enum': ['PREPARE', 'APPROVE', 'STOP']}, rule={'oneOf': [null, rule]},
                   draftHash={'oneOf': [null, HASH]}, decisionRef=UUID, effectiveAt=TIMESTAMP)
    event['oneOf'] = [
        {'properties': {'action': {'enum': [action]}, 'rule': {'type': 'object'} if action == 'PREPARE' else null,
                        'draftHash': {'type': 'string'} if action == 'APPROVE' else null}}
        for action in ('PREPARE', 'APPROVE', 'STOP')]
    return event


def exchange_resources(*, csv_local_key=False, visibility=False, open_data=False):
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
                if open_data and recipient == 'udp':
                    channels['open-data'] = open_data_event(common)
                if visibility and recipient == 'udp':
                    iris = {'type': 'array', 'uniqueItems': True, 'items': {'type': 'string', 'minLength': 1}}
                    state = closed(columns=iris, links=iris)
                    channels['visibility'] = closed(
                        **common, number=COUNTER, baseNumber={**COUNTER, 'minimum': 0}, baseHash=HASH,
                        action={'enum': ['CLOSE', 'OPEN']}, open=state, opened=state,
                        decisionRef=UUID, effectiveAt=TIMESTAMP)
            for kind, schema in channels.items():
                controls.append((f'{recipient}-{producer}-{kind}', f'{recipient}/row-model/{producer}/{kind}',
                                 service, producer, f'ouf.{recipient}.{producer}.{kind}.write', schema))
    install = closed(**common, candidate=candidate_schema(install=True, csv_local_key=csv_local_key))
    if csv_local_key:
        install['$defs'] = install['properties']['candidate'].pop('$defs')
    install['properties']['asset'] = csv_asset()
    conclusion = closed(**common, ingestionRunId=UUID, handoffId={'type': 'string', 'pattern': '^api:[0-9a-f]{64}$'},
                        decisionRef=UUID, disposition={'enum': ['APPLIED', 'RETRY_AUTHORIZED', 'TERMINAL_DISCARD']},
                        occurrenceRef=REF, itemSha256=BATCH['batchId'])
    for kind, producer, schema in [('install', 'onboarding', install), ('decision', 'authorization', conclusion)]:
        controls.append((f'udp-{producer}-{kind}', f'udp/lot-control/{producer.upper()}/{kind}',
                         UDP, producer, f'ouf.udp.lot.{producer}.{kind}', schema))
    for action, path, service, producer, scope, schema in controls:
        yield action, ('POST', INTERNAL + path, service, producer, scope), schema
        query = closed(**common, bodyHash=HASH) if action in (VISIBILITY, OPEN_DATA) else lookup
        yield action + '-lookup', ('POST', INTERNAL + path + '/lookup', service, producer, scope), query
    # Authorization and Onboarding have distinct authorities in the same service.
    for owner in ('onboarding', 'authorization'):
        yield owner + '-ingestion-decision', (
            'GET', INTERNAL + owner + '/ingestion-decision', 'ouf-onboarding', 'ingestion',
            f'ouf.{owner}.ingestion-decision.read'), None


CONSENT = {'oneOf': [TIMESTAMP, {'type': 'null'}]}


def decision_response(owner, scope, *, renewal):
    """Owner wire contract. Only the reader knows whether this GET renews a grant."""
    fields = dict(producer={'const': owner.upper()}, recipient={'const': 'INGESTION_RUNTIME'},
                  scope={'const': scope}, sequence=COUNTER, version=COUNTER, grantHash=HASH,
                  effectiveAt=TIMESTAMP, expiresAt=TIMESTAMP)
    if not renewal:
        return closed(**fields, allowed={'type': 'boolean'})
    return {'oneOf': [closed(**fields, allowed={'const': False}),
                      closed(**fields, allowed={'type': 'boolean'}, consentExpiresAt=CONSENT)]}


def recheck_response(request, now_ms):
    """Positive owner proof for this exact UDP request at receipt time."""
    proof = {**UUID, 'not': {'enum': [request['attestationRef'], '00000000-0000-0000-0000-000000000000']}}
    return closed(request={'const': request}, state={'const': 'APPROVED'}, proofRef=proof,
                  validUntil={'type': 'integer', 'minimum': now_ms + 1, 'maximum': now_ms + 30000},
                  consentExpiresAt=CONSENT)


def csv_lot_resources():
    """Private lot reads, Onboarding confirmations and writes."""
    identifier = {**UUID, 'not': {'enum': ['00000000-0000-0000-0000-000000000000']}}
    ref = {'type': 'string', 'pattern': r'\S'}
    instant = {**TIMESTAMP, 'pattern': r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z$'}
    yes = {'type': 'boolean', 'const': True}
    index = {**COUNTER, 'minimum': 0}
    tenant = {'type': 'string', 'minLength': 1, 'maxLength': 256, 'pattern': r'^\S+$'}
    identity = dict(tenant=tenant, sourceId=ref, bundleRef=ref)
    scope = closed(**identity, typeCode=ref, bundleVersion=ref)
    candidate = closed(scope=scope, candidateHash=HASH, evidenceHash=HASH)
    effect = {'oneOf': [{'const': 'INSTALL'},
                        {'type': 'string', 'pattern': '^PROMOTE:sha256:[0-9a-f]{64}$', 'maxLength': 79}]}
    recheck = closed(contract={'const': 'ouf.lot-recheck.v1'}, effect=effect, attestationRef=identifier,
                     candidateHash=HASH, publicationHash=HASH, scope=scope, onboardingVersionId=identifier,
                     configurationHash=HASH, configRevision=COUNTER, bundleHash=HASH)
    yield 'lot-candidate', (
        'POST', INTERNAL + 'onboarding/lot-candidates/resolve', 'ouf-onboarding',
        'ingestion-or-udp', 'ouf.onboarding.lot-candidate.read'), {'oneOf': [candidate, recheck]}
    yield 'lot-run', (
        'POST', INTERNAL + 'onboarding/lot-runs/resolve', 'ouf-onboarding',
        'udp', 'ouf.onboarding.lot-run.read'), closed(ingestionRunId=identifier, sourceId=REF,
                                                      operation={'enum': ['RAW', 'HANDOFF', 'OUTCOME', 'PROMOTE']})
    query = closed(**identity, candidateHash=HASH, attestationRef=identifier)
    query['properties']['extensions'] = EXTENSIONS
    yield 'ingestion-quarantines', (
        'POST', INTERNAL + 'ingestion/operations/quarantines', 'ouf-ingestion-runtime',
        'onboarding', 'ouf.ingestion.onboarding.quarantines.read'), closed(
            sourceId={'type': 'string', 'pattern': '^[A-Za-z0-9_.:-]{1,200}$'})
    head = closed(scope=scope, partitionKey=ref)
    yield 'udp-lot-quarantine-onboarding', (
        'POST', INTERNAL + 'udp/lot-quarantine/ONBOARDING', UDP, 'onboarding',
        'ouf.udp.lot.onboarding.quarantine.read'), head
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
    grant_request = closed(publicationId=identifier, lot=lot, base=base, commandHash=HASH)
    periodic = closed(**grant_request['properties'], receiptId=identifier, scopeId=identifier,
                      dueAt=instant, snapshotGeneration=COUNTER)
    grant_request = {'oneOf': [grant_request, periodic]}
    yield 'lot-grant', ('POST', INTERNAL + 'onboarding/lot-grants', 'ouf-onboarding',
                        'ingestion', 'ouf.onboarding.lot-grant.request'), grant_request


def lot_scope_guard(*, fetch=False, more=()):
    """Compare the resolved fetch binding with the CSV lot scopes before forwarding."""
    scopes = {spec[-1] for _, spec, _ in csv_lot_resources()} | set(more)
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


def model_schema(*, basis, csv_only=False, csv_local_key=False):
    """Project the canonical model without changing its local reference root."""
    suffix = '.csv-key-128' if csv_local_key else ''
    document = json.loads((CONTRACTS / f'ouf.row-model.v2{suffix}.schema.json').read_bytes())
    definitions = document['$defs']
    definitions.pop('referenceCase')  # Test wrapper points at the standalone schema root.
    v2 = document['oneOf'][1]
    if basis:
        for branch in (v2, definitions['v1']):
            branch['required'].remove('result')
            del branch['properties']['result']
    if csv_only:
        definitions.pop('v1')
        definitions['source']['properties']['mode'] = {'const': 'CSV'}
        definitions['unitProfileRef']['properties']['unitRef'] = {'const': 'table:0'}
    if csv_local_key:
        v2['allOf'].append(props(plan={'anyOf': [props(leaves=NO_LOCAL_KEY), technical_plan('leaves')]}))
        # Keep the independent v1 branch byte-identical.
        legacy = definitions.pop('v1', None)
        document = apisix_dialect(document, csv_local_key=True)
        definitions = document['$defs']
        if legacy is not None:
            definitions['v1'] = legacy
    if csv_only:
        return document['oneOf'][1], definitions
    return {'oneOf': document['oneOf']}, definitions


def semantic_schemas(*, csv_local_key=False):
    common = dict(practiceRef=UUID, analysisId=UUID, expectedVersion=COUNTER)
    basis, basis_defs = model_schema(basis=True, csv_local_key=csv_local_key)
    model, model_defs = model_schema(basis=False, csv_local_key=csv_local_key)
    manifest = closed(version=REF, publicationSetId=UUID, turtle={'type': 'string'},
                      valueMaps={'type': 'array', 'items': {'$ref': '#/$defs/valueMap'}})
    return {
        'assess': {**closed(**common, basis=basis), '$defs': basis_defs},
        'attest': {**closed(**common, model=model, manifest=manifest, generation=REF), '$defs': model_defs},
        'catalog-changed': closed(eventId=UUID, catalog=closed(version=REF, publicationSetId=UUID, hash=HASH),
                                  generation=REF),
    }


def meaning_offers(root='#/$defs/', leaf='#/$defs/leaf'):
    def array(item, maximum, minimum=0):
        return {'type': 'array', 'items': item, 'minItems': minimum, 'maxItems': maximum}

    def text(length):
        return {'type': 'string', 'minLength': 1, 'maxLength': length}

    leaf = {'allOf': [{'$ref': leaf}, props(dataAccessLabel={'enum': ['RESTRICTED']})]}
    option = closed(optionId=HASH, label=text(90), definition={'type': 'string', 'maxLength': 300}, path=array(text(90), 1024),
                    reasons=array(text(256), 1024), leaf=leaf, nodes=array({'$ref': root + 'node'}, 1024),
                    evidence=array({'$ref': root + 'evidence'}, 1024))
    column = closed(ordinal={'type': 'integer', 'minimum': 0, 'maximum': 1023},
                    use={'enum': ['KEY', 'VALUE']}, state={'enum': ['READY', 'EMPTY', 'UNKNOWN_HEADING']},
                    complete={'type': 'boolean'}, options=array(option, 5))
    return closed(contract={'enum': ['ouf.csv-meaning-offers.v1']}, publicationSetId=UUID,
                  ruleVersion=text(256), rowClassRef={'$ref': root + 'iri'}, columns=array(column, 1024, 1))


STOP_REASON = {'enum': ['INCOMPATIBLE', 'CATALOG_CHANGED', 'VERIFICATION_FAILED']}
STOP_ARGUMENTS = closed(**BATCH, practiceRef=UUID, expectedVersion=POSITIVE, commandKey=UUID,
                        originRevision=POSITIVE, originBasisHash=BATCH['batchId'], targetStop=STOP_REASON)
STOP_RESPONSE = closed(state={'const': 'TARGET_STOPPED'}, requestId=UUID, targetStop=STOP_REASON,
                       owner={'const': 'HUMAN_THS'}, replacementChallengeId=UUID)


def proposal_validation(api, *, csv_local_key=False, csv_meaning_review=False, csv_reader_proofs=False, delivery=False):
    csv = copy.deepcopy(api)
    fields = csv['properties']
    fields['CapabilityID'] = {'const': CSV_PREPARE}
    fields['GatewayBindingRef'] = {'const': 'capability://' + CSV_PREPARE}
    basis, definitions = model_schema(basis=True, csv_only=True, csv_local_key=csv_local_key)
    from tools.csv_chat import source_schema
    original = definitions['source']
    compact = source_schema(definitions['unitProfileRef'], original['properties']['sourceId'])
    definitions['source'] = {'oneOf': [original, compact]}
    fields['Arguments'] = closed(**BATCH, practiceRef=UUID, expectedVersion=COUNTER, commandKey=UUID, basis=basis)
    if csv_reader_proofs:
        fields['Arguments']['properties']['expectedRevision'] = READER_REVISION
    if csv_meaning_review:
        fields['Arguments']['properties']['meaningOffers'] = meaning_offers()
    fields['Arguments'] = {'oneOf': [fields['Arguments'], STOP_ARGUMENTS]}
    if delivery:
        from tools.csv_discovery import DELIVERY
        fields['Arguments']['oneOf'].append(DELIVERY)
    limit = CSV_LIMIT + (1024 * 1024 if csv_meaning_review else 0)
    return dispatch_validation({'oneOf': [api, csv], '$defs': definitions}, limit)


def csv_read_validation(api, action):
    csv = copy.deepcopy(api)
    fields = csv['properties']
    fields['CapabilityID'] = {'const': CSV_READ}
    fields['GatewayBindingRef'] = {'const': 'capability://' + CSV_READ}
    fields['MaxResultBytes']['maximum'] = CSV_LIMIT
    if action == 'read':
        fields['Arguments'] = fields['Arguments']['oneOf'][1]
        fields['Arguments']['properties']['unitProfileRef']['properties']['unitRef'] = {'const': 'table:0'}
    else:
        # The owner resolves the opaque pair to a CSV practice and matches the
        # original command and hash. MCP's deterministic CSV keys are UUIDv5.
        fields['Arguments'] = closed(**BATCH, operation={'const': 'PROPOSE'}, commandKey=UUID, requestHash=HASH)
        fields['Arguments']['properties']['practiceRef'] = UUID
    return dispatch_validation({'oneOf': [api, csv]}, 65536)


def assessment_signer(source, *, csv_external_discovery_v2=False):
    # Reuse the authenticated discovery transport and owner key. Only the closed
    # table schema and HUMAN scope are applicable here, never a requestId.
    start = 'local operations = {request='
    end = 'local headers = ngx.req.get_headers()'
    if source.count(start) != 1 or source.count(end) != 1:
        raise ValueError('unexpected discovery signer')
    before, _, operations = source.partition(start)
    _, _, after = operations.partition(end)
    # The assessment screen captured these bytes itself. Only a discovery
    # request can carry verified meaning terms.
    if csv_external_discovery_v2:
        before = before.replace('ctx.ouf_meaning_raw', 'ctx.ouf_source_api_body').replace(
            'ctx.ouf_meaning_envelope', 'ctx.ouf_source_api_envelope')
        before += 'local verified = false\n'
    return before + '''local name = 'assess'
if e.CapabilityID ~= 'ouf.semantic.discovery.assess' or e.Owner ~= 'semantic'
    or e.GatewayBindingRef ~= 'capability://' .. e.CapabilityID or e.OperationClass ~= 'COMMAND'
    or not scope_has(p.scope, 'ouf.semantic.discovery') then return fail(403) end
''' + end + after


def private_get_signer(source):
    # The historic get signer also serves the old ouf.semantic.read scope.
    # Specialize only this private route. Fail release on template drift.
    legacy = "get={'ouf.semantic.consultation.read','READ','ouf.semantic.read'}"
    purpose = "purpose='semantic-read-owner'"
    if (source.count(legacy) != 1 or source.count('local READ_MODE = "get"') != 1
            or source.count(purpose) != 1 or f"local receipt = {{v=1,{purpose},method='POST'," not in source):
        raise ValueError('unexpected Semantic get signer')
    return source.replace(legacy, "get={'ouf.semantic.consultation.read','READ'}").replace(
        purpose, "purpose='semantic-row-model-read-owner'")


def private_arguments(action, *, csv_reader_proofs=False, csv_reader_create=False):
    if action == 'create':
        unit = copy.deepcopy(UNIT)
        unit['properties']['unitRef'] = {'const': 'table:0'}
        create = closed(contract={'const': 'ouf.row-model.v2'}, commandKey=UUID, assetId=UUID, unitProfileRef=unit)
        if csv_reader_create:
            typed = closed(**create['properties'], **BATCH, expectedRevision=READER_REVISION,
                           readerProofsContract={'enum': list(READER_PROOFS)})
            create = {'oneOf': [create, typed]}
        return {'Arguments': create}
    if action == 'discovery-assess':
        path = LUA.parents[1] / 'schemas/semantic-table-assess-v1.json'
        cap = 'ouf.semantic.discovery.assess'
        fields = json.loads(path.read_bytes())['properties']
        if csv_reader_proofs:
            typed = json.loads(path.with_name('semantic-table-assess-v2.json').read_bytes())['properties']
            fields['Arguments'] = {'oneOf': [fields['Arguments'], typed['Arguments']]}
            # Select the data type in Lua against the actual transform.
            target = fields['TableContext']['properties']['targetProfile']
            del target['oneOf'][1]['properties']
        return {**fields,
                'CapabilityID': {'const': cap}, 'GatewayBindingRef': {'const': 'capability://' + cap},
                'MaxResultBytes': {'type': 'integer', 'minimum': 1, 'maximum': 131072}}
    if action == 'adopt':
        path = LUA.parents[1] / 'schemas/semantic-table-adopt-v1.json'
        return json.loads(path.read_bytes())['properties']
    return {'Arguments': closed(semanticId={'type': 'string', 'pattern': r'\S', 'maxLength': 2048},
                                revisionId=UUID, publicationSetId=UUID)}


def v2_schemas(*, csv_local_key=False):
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
    candidate = candidate_schema(csv_local_key=csv_local_key)
    return {
        'terms': closed(catalog=closed(version=REF, publicationSetId=UUID, hash=HASH), generation=REF,
                        terms={'type': 'array', 'minItems': 1, 'maxItems': 512, 'uniqueItems': True,
                               'items': {'type': 'string', 'pattern': r'^[A-Za-z][A-Za-z0-9+.-]*:\S+$'}}),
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


def lua_guard(*files, v2=True, csv_local_key=False, csv_reader_proofs=False, codelist=False, lot_state=False,
              csv_external_discovery_v2=False, discovery_proof=False, delivery=False,
              exchange=False, turns=False, visibility=False, open_data=False, families=False, csv_version=False, references=False):
    source = '\n'.join(lua_source(name, csv=v2, csv_local_key=csv_local_key,
                                   csv_external_discovery_v2=csv_external_discovery_v2,
                                   discovery_proof=discovery_proof, delivery=delivery,
                                   csv_reader_proofs=csv_reader_proofs, codelist=codelist, lot_state=lot_state,
                                   exchange=exchange, turns=turns, families=families, references=references, csv_version=csv_version, open_data=open_data,
                                   visibility=visibility or (open_data and name == 'source_api_json.lua'))
                       for name in files)
    return 'return function(conf, ctx)\n' + source + '\nend'


def source_guard(name, *, v2=True, csv_local_key=False, csv_reader_proofs=False, codelist=False, lot_state=False,
                 families=False, csv_version=False, references=False, csv_external_discovery_v2=False,
                 discovery_proof=False, delivery=False):
    files = ['delegation.lua']
    if v2:
        files.append('source_branch.lua')
    if name != 'admit_csv_lot.lua':
        files.append('source_api_json.lua')
    if name == 'screen_row_model.lua':
        files.append('tls_identity.lua')
    return lua_guard(*files, name, v2=v2, csv_local_key=csv_local_key, csv_reader_proofs=csv_reader_proofs,
                     csv_external_discovery_v2=csv_external_discovery_v2,
                     discovery_proof=discovery_proof, delivery=delivery,
                     codelist=codelist, lot_state=lot_state, families=families, csv_version=csv_version, references=references)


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


def reader_schema_hashes(*, column_meaning=False):
    root = LUA.parents[1]
    paths = [
        'schemas/analysis-batch-file-unit-plan-v1.json',
        'schemas/mcp-gateway-dispatch-v1.json',
        'schemas/mcp-gateway-managed-file-dispatch-v1.json',
        'schemas/mcp-gateway-semantic-search-dispatch-v1.json',
        'schemas/mcp-gateway-semantic-get-dispatch-v1.json',
        'schemas/mcp-gateway-onboarding-review-prepare-dispatch-v1.json',
        'schemas/mcp-gateway-onboarding-review-read-dispatch-v1.json',
        'contracts/semantic-search-batch-v1.json',
        'contracts/mcp-capabilities.json',
        'contracts/mcp-discovery-review-capabilities.json',
        'contracts/mcp-onboarding_mcp-capabilities.json',
        *(f'contracts/{contract}/{name}.schema.json' for contract in READER_PROOFS for name in ('proofs', 'transport')),
        *(p.relative_to(root).as_posix() for pattern in (
            'schemas/semantic-table-*.json', 'schemas/mcp-gateway-semantic-discovery-*.json',
            'contracts/ouf.row-model.v2/*.schema.json') for p in root.glob(pattern)),
    ]
    if column_meaning:
        paths.append('contracts/semantic-search-batch-v2.json')
    return {path: hashlib.sha256((root / path).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
            for path in sorted(paths)}


def reader_schema_labels():
    """Label every schema by its file name. A later contract with the same names adds its own directory."""
    labels = {}
    for path, digest in reader_schema_hashes().items():
        path = Path(path)
        label = 'ouf-schema-' + path.stem
        labels[label if label not in labels else f'ouf-schema-{path.parent.name}.{path.stem}'] = digest
    return labels


def reader_response_schema(action):
    transports = reader_transports()
    transport = transports[READER_PROOFS_DEFAULT]
    unit = transport['properties']['unitProfileRef']
    text = {'type': 'string', 'minLength': 1, 'maxLength': 256}
    source_id = {'type': 'string', 'pattern': '^csv-' + UUID['pattern'][1:], 'maxLength': 40}
    if action == 'pin':
        empty = {'type': 'array', 'maxItems': 0}
        pin = closed(tenant=text, sourceId=source_id, practiceRef=UUID, assetId=UUID, profileHash=HASH,
                     fileHash=HASH, version=POSITIVE, state={'const': 'ACTIVE'}, eligibleFrom=TIMESTAMP,
                     unitProfileRef=unit, contracts={'type': 'array', 'minItems': 3, 'maxItems': 3},
                     classifications=empty, sharedLists=empty, points=empty, generation=text,
                     catalog=closed(version=text, publicationSetId=UUID, hash=HASH))
        pin['properties']['accessPolicyRef'] = {'const': 'urn:ouf:csv:access:v1'}
        # A typed pin carries one contract, the same in the commitment and in the proof.
        return {'oneOf': [pin, *(
            {**pin, 'required': [*pin['required'], 'typedColumns'],
             'properties': {**pin['properties'], 'readerProofs': proofs,
                            'typedColumns': closed(contract={'const': contract}, proofHash=HASH)}}
            for contract, proofs in transports.items())]}

    from tools.csv_chat import proofs, source_schema
    source = source_schema(unit, source_id)
    return {'oneOf': [source, *(closed(contract={'const': contract}, source=source, readerProofs=proofs(contract))
                              for contract in transports)]}


READER_PROBES = {'pin', 'csv-evidence', 'attest', 'catalog', 'assess'}


def reader_probe(route, guard):
    # Keep the private host, workload pins, quota key and HTTPS proxy of the operation.
    probe = copy.deepcopy(route)
    probe['name'] += '-ready'
    probe['methods'] = ['HEAD']
    plugins = probe['plugins']
    plugins.pop('request-validation', None)
    labels = probe['labels']
    if labels['ouf-action'] == 'assess':
        labels['ouf-capability'] = SERVICES['catalog'][2]
        plugins['openid-connect']['required_scopes'] = [labels['ouf-capability']]
    # GET probes inherit the complete admission chain, including the delegation signer.
    if route['methods'] != ['GET']:
        plugins['serverless-post-function']['functions'] = [guard]
    return {'kind': 'routes', 'id': probe['name'], 'body': probe}


def reader_response_guard(route, readers):
    from tools.csv_chat import pin_schema
    from tools.release_family_codelist import document_guard
    plugins = route['plugins']
    route['labels']['ouf-owner-response-limit'] = str(CSV_LIMIT)
    action = route['labels']['ouf-action']
    # APISIX reaches this hook after the quota and the delegation signer.
    plugins['limit-count'].setdefault('_meta', {})['priority'] = -1999
    schema = reader_response_schema(action)
    if action == 'pin':
        route['labels']['ouf-mcp-response-limit'] = '65536'
        pins = schema['oneOf']
        compact = [pin_schema(pin) for pin in pins]
        # Only the Semantic caller may consume this envelope. Keep the two
        # projections and the private pin closed even on the ordinary route.
        projection = closed(pin=schema, csvPin={'oneOf': compact}, csvSource=reader_response_schema('source'))
        schema = {'oneOf': pins + compact + [projection]}
    schema = apisix_dialect(schema, csv_local_key=True)
    guard = document_guard({}, [], True, 'reader_response.lua')
    if not readers:
        guard = guard.replace('local compact =', 'if ctx.ouf_technical_pin then return end\nlocal compact =')
    plugins['serverless-post-function']['functions'].append(
        guard.replace('__READER_SCHEMA__', json.dumps(schema, separators=(',', ':'))))


def practice_response_guard(route, action, version, references=False, *, delivery=False):
    from tools.csv_chat import exchange_chat
    from tools.release_family_codelist import document_guard, load_exchange
    _, owner = load_exchange()
    if version and action == 'create':
        version.exchange(owner, 1)
    from tools.release_family_codelist import MANIFEST_V2, MANIFEST_V3, PACKAGE_V2, PACKAGE_V3
    definitions = exchange_chat(owner, False)
    if references:
        from tools.release_family_references import review_pending
        review_pending(definitions)
    if action == 'propose':
        definitions['proposed']['oneOf'].append(STOP_RESPONSE)
    if action == 'read':
        summaries = [definitions['summary']]
        for package, manifest in ((PACKAGE_V2, MANIFEST_V2), (PACKAGE_V3, MANIFEST_V3)):
            _, profile = load_exchange(package, manifest)
            summary = exchange_chat(profile, False)['summary']
            for branch in summary['oneOf']:
                branch['properties']['field'] = profile['profile']['$defs']['field']
            summaries.append(summary)
        definitions['summary'] = {'oneOf': summaries}
    if action == 'reconcile':
        # RowCsvPractice.reconciled and reconciliation bind the original command.
        result = copy.deepcopy(definitions['proposed']['oneOf'][1])
        fields = result['properties']
        fields.update(requestHash=HASH, status={'const': 'SUCCEEDED'})
        result['required'].extend(['requestHash', 'status'])
        unknown = closed(requestHash=HASH, status={'const': 'UNKNOWN'}, terminal={'const': False},
                         next={'const': dict(contract='ouf.next-step.v1', action='BLOCKED',
                               reasonCode='CSV_COMMAND_UNKNOWN', actor='AGENT', alternatives=[],
                               userMessage='Verifica la richiesta originale con la stessa chiave e la stessa impronta. '
                                           'Non avviare un nuovo comando.')})
        pending = copy.deepcopy(result)
        pending['properties'].update(unknown['properties'], state={'const': 'UNKNOWN'})
        definitions['reconcile'] = {'oneOf': [result, unknown, pending]}
    name = {'read': 'chat', 'create': 'opened', 'propose': 'proposed', 'reconcile': 'reconcile'}[action]
    if delivery:
        from tools.csv_discovery import RECORDED, UNKNOWN
        definitions[name]['oneOf'].append(RECORDED)
        if action == 'reconcile':
            definitions[name]['oneOf'].append(UNKNOWN)
    names = [name, 'returnedRows'] if action == 'propose' else [name]
    guard = document_guard(definitions, names, True, 'csv_practice_response.lua', delivery=delivery)
    plugins = route['plugins']
    plugins['limit-count'].setdefault('_meta', {})['priority'] = -1999
    plugins['serverless-post-function']['functions'].append(guard.replace('__ANSWER__', name))


def row_model_resources(installation, resources, *, v2=False, exchange=False, csv_local_key=False,
                        csv_external_discovery_v2=False,
                        csv_reader_proofs=False, csv_reader_create=False, csv_meaning_review=False,
                        lot_state=False, large=False, visibility=False, open_data=False, version=None,
                        references=False):
    if csv_meaning_review and not v2:
        raise ValueError('--csv-meaning-review requires --include-row-model-v2')
    if (csv_reader_create and not csv_reader_proofs) or (csv_reader_proofs and not v2):
        raise ValueError('CSV reader admission requires reader support and v2')
    if csv_local_key and not v2:
        raise ValueError('--csv-local-key requires --include-row-model-v2')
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
    lots = set()
    if v2:
        read_v2 = copy.deepcopy(arguments['read'])
        fields = read_v2['properties']
        fields['contract'] = {'const': 'ouf.row-model.v2'}
        fields['unitProfileRef']['properties']['unitRef'] = {
            'type': 'string', 'pattern': '^collection:(0|[1-9][0-9]{0,3})$'}
        arguments['read'] = {'oneOf': [arguments['read'], read_v2]}
        arguments['reconcile'] = {'oneOf': [
            closed(**BATCH, operation={'const': 'PROJECT'}, commandKey=UUID, requestHash=HASH),
            closed(**BATCH, operation={'const': 'PROPOSE'}, commandKey=UUID4, requestHash=HASH),
        ]}
        extra = V2_ROUTES.copy()
        schemas = {**v2_schemas(csv_local_key=csv_local_key), **semantic_schemas(csv_local_key=csv_local_key)}
        if csv_external_discovery_v2:
            from tools.verified_meaning import AUTHORITY_QUERY
            extra['meaning-current'] = ('POST', ONBOARDING + 'meaning-metadata/current', *extra['csv-evidence'][2:])
            schemas['meaning-current'] = AUTHORITY_QUERY
            from tools.csv_discovery import QUERY
            extra['discovery-proof'] = ('POST', '/api/internal/v2/semantic/csv-discovery/proof',
                                        'ouf-semantic-registry', *SERVICES['catalog'][1:])
            schemas['discovery-proof'] = QUERY
        for action in PRIVATE_EXECUTE:
            arguments[action] = private_arguments(action, csv_reader_proofs=csv_reader_proofs,
                                                  csv_reader_create=csv_reader_create)
        if exchange:
            for action, spec, schema in csv_lot_resources():
                lots.add(action)
                extra[action] = spec
                schemas[action] = schema
            if open_data:
                method, _, backend, caller, scope = extra['terms']
                extra['families'] = (method, SEMANTIC + 'families', backend, caller, scope)
                fields = schemas['terms']['properties']
                schemas['families'] = closed(**fields, roots={**fields['terms'], 'maxItems': 32})
            for action, spec, schema in exchange_resources(csv_local_key=csv_local_key, visibility=visibility,
                                                          open_data=open_data):
                extra[action] = spec
                if schema is not None:
                    controls.add(action)
                    schemas[action] = schema
        if version:
            arguments['create'] = {'Arguments': version.create()}
            arguments['destinations'] = {'type': 'object', 'additionalProperties': False, 'properties': {}}
            arguments['destination-selection'] = version.selection()
            for action, op in OPERATIONS.items():
                caller, scope = (('ingestion', 'udp.candidate.write') if op == 'lists'
                                 else ('onboarding', 'ouf.udp.mapping.check'))
                extra[action] = ('POST', INTERNAL + 'udp/csv-version/' + op, UDP, caller, scope)
                schemas[action] = version.schema(op)
            for action in CHECKS:
                fields = schemas[action]['properties']
                fields['asset'] = version.schema('asset')
                if action == 'udp-onboarding-install':
                    fields['candidate']['properties']['asset'] = version.schema('asset')
        review, = (r['body'] for r in resources if r['id'] == 'mcp-managed-file-review-prepare')
        legacy = review['plugins']['request-validation']['body_schema']['properties']['Arguments']
        arguments['managed-review-prepare'] = managed_arguments(legacy)
    guard = source_guard('admit_row_model_service.lua', v2=v2)
    if csv_reader_proofs:
        reader_guard = source_guard('admit_row_model_service.lua', csv_reader_proofs=True)
    for action in (*arguments, *SERVICES, *extra):
        route_id = 'row-model-' + action
        service_read = action in ('meaning-current', 'discovery-proof')
        delivery = csv_external_discovery_v2 and action in ('propose', 'reconcile')
        comparison = OPERATIONS.get(action)
        versioned = version is not None and (comparison is not None or action in CHECKS)
        if action in PRIVATE_EXECUTE or route_id == MANAGED_REVIEW:
            template_id, backend, scope = PRIVATE_EXECUTE.get(
                action, ('mcp-managed-file-review-prepare', 'ouf-onboarding', None))
            template, = (r['body'] for r in resources if r['id'] == template_id)
            route = copy.deepcopy(template)
            path = route['uri']
            route.update(host=fetch['body']['host'], priority=1)
            plugins = route['plugins']
            schema = plugins['request-validation']['body_schema']
            if scope:
                route['labels']['ouf-table-scope'] = scope
                plugins['openid-connect']['required_scopes'] = [scope]
                schema['properties'].update(arguments[action])
            else:
                schema['properties']['Arguments'] = arguments[action]
                route['labels']['ouf-table-scope'] = CSV_PREPARE
                plugins['openid-connect']['required_scopes'] = [CSV_PREPARE]
            if action == 'get':
                signer, = plugins['serverless-post-function']['functions']
                plugins['serverless-post-function']['functions'] = [private_get_signer(signer)]
            if action == 'discovery-assess':
                path = path.removesuffix('/request') + '/assess'
                plugins['proxy-rewrite']['uri'] = '/api/internal/v1/semantic/discovery/assess'
                signer, = plugins['serverless-post-function']['functions']
                plugins['serverless-post-function']['functions'] = [
                    assessment_signer(signer, csv_external_discovery_v2=csv_external_discovery_v2)]
            if action in ('adopt', 'discovery-assess'):
                schema['required'].append('TableContext')
            plugins['request-validation'] = dispatch_validation(schema, 65536)
            plugins['client-control'] = {'max_body_size': 65536}
            plugins['serverless-pre-function']['functions'].append(
                lua_screen(schema['properties']['CapabilityID']['const']))
            plugins['serverless-post-function']['functions'].insert(
                0, lua_guard('delegation.lua', 'restore_row_model_review.lua',
                             csv_external_discovery_v2=csv_external_discovery_v2 and action == 'discovery-assess',
                             csv_reader_proofs=(csv_reader_proofs and action == 'discovery-assess')
                             or (csv_reader_create and not version and action == 'create')))
        elif action in arguments:
            # Keep the existing execute envelope, workload admission and byte-exact receipt.
            suffix = 'read' if action in ('read', 'reconcile', *DESTINATIONS) else 'prepare'
            route = copy.deepcopy(templates['mcp-source-api-' + suffix])
            plugins = route['plugins']
            schema = plugins['request-validation']['body_schema']['properties']
            schema['Arguments'] = arguments[action]
            if v2:
                route['labels']['ouf-api-scope'] = schema['CapabilityID']['const']
            if v2 and action != 'read':
                schema['MaxResultBytes']['maximum'] = 65536
            if action == 'reconcile':
                route['labels']['ouf-original-scope'] = 'ouf.source.api.prepare'
            if action in DESTINATIONS:
                schema['CapabilityID'] = {'const': CSV_READ}
                schema['GatewayBindingRef'] = {'const': 'capability://' + CSV_READ}
                plugins['openid-connect']['required_scopes'] = [CSV_READ]
                route['labels']['ouf-table-scope'] = CSV_READ
                route['labels']['ouf-api-scope'] = CSV_READ
                plugins['serverless-pre-function']['functions'] = [lua_screen(CSV_READ)]
            if v2 and action == 'propose':
                plugins['serverless-pre-function']['functions'] = [lua_screen(
                    schema['CapabilityID']['const'], csv_proposal=True, delivery=delivery)]
                route['labels']['ouf-csv-scope'] = CSV_PREPARE
                route['labels']['ouf-ths-host'] = installation('gateway.publicApiHost')
                plugins['request-validation'] = proposal_validation(
                    plugins['request-validation']['body_schema'], csv_local_key=csv_local_key,
                    csv_meaning_review=csv_meaning_review, csv_reader_proofs=csv_reader_proofs, delivery=delivery)
                plugins['client-control']['max_body_size'] = plugins['request-validation']['max_req_body_size']
                if csv_meaning_review:
                    plugins['serverless-pre-function']['functions'].append(
                        lua_guard('source_api_json.lua', 'meaning_offers.lua', 'screen_meaning_offers.lua',
                                  csv_reader_proofs=True))
            elif v2 and action in ('read', 'reconcile'):
                route['labels']['ouf-csv-scope'] = CSV_READ
                plugins['request-validation'] = csv_read_validation(plugins['request-validation']['body_schema'], action)
            path = ONBOARDING + action
            plugins['serverless-post-function']['functions'] = [
                lua_dispatch(INSTALLATION_LABELS, schema['CapabilityID']['const'], 'onboarding',
                             schema['OperationClass']['const'], path, csv_branch=v2 and action in ('propose', 'read', 'reconcile', *DESTINATIONS),
                             destinations=action in DESTINATIONS)]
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
            if exchange and action in CSV_EXECUTION | CONFIRMATIONS:
                route['labels']['ouf-source-profile'] = 'csv' if action in CONFIRMATIONS else 'dual'
            route['methods'] = [method]
            plugins = route['plugins']
            plugins['openid-connect']['required_scopes'] = [scope]
            limit = 2 * 1024 * 1024
            lot_route = action in lots or action.endswith('-ingestion-decision')
            if service_read:
                limit = 1024 if action == 'meaning-current' else 65536
            elif comparison:
                # The start fixes the source. UDP resolves every opaque comparisonRef under current grants.
                route['labels']['ouf-source-profile'] = 'csv'
                route['labels']['ouf-owner-response-limit'] = str(MIB if comparison in ('lists', 'differences') else 2 * MIB)
                limit = 2 * MIB if comparison == 'start' else MIB
            elif lot_route:
                route['labels']['ouf-fetch-scope'] = installation('gateway.sourceApi.fetchScope')
                if backend == 'ouf-onboarding':
                    route['labels']['ouf-owner-response-limit'] = str(1024 * 1024)
                if method == 'GET':
                    limit = 0
                elif backend == UDP or action in CONFIRMATIONS or action == 'ingestion-quarantines':
                    limit = 4096
                else:
                    route['labels']['ouf-exchange'] = 'lot-write'
                    limit = 65536
            elif caller == 'human':
                route['desc'] = installation('gateway.rowModel.semanticOriginUrl')
                route['labels']['ouf-xsrf-cookie'] = '__Host-OUF-SEM-XSRF'
                limit = 8192
            elif action in controls:
                kind = 'open-data' if action == OPEN_DATA else action.rsplit('-', 1)[1]
                revision = action.removesuffix('-lookup') in (VISIBILITY, OPEN_DATA)
                response_limit = VISIBILITY_BYTES if revision else 4096
                route['labels'].update({'ouf-exchange': kind, 'ouf-owner-response-limit': str(response_limit)})
                if action in (VISIBILITY, OPEN_DATA):
                    limit = VISIBILITY_BYTES
                elif kind != 'install':
                    limit = 4096 if kind == 'lookup' else 65536
            elif v2 and (method == 'GET' or action == 'catalog'):
                # Empty requests are enforced in Lua (NGINX interprets zero as unlimited).
                limit = 0
            elif v2 and action in ('catalog-changed', 'csv-evidence'):
                limit = 65536
            if action in ('csv-evidence', 'source'):
                route['labels']['ouf-owner-response-limit'] = str(2 * 1024 * 1024)
            plugins['client-control']['max_body_size'] = limit
            if action in schemas:
                plugins['request-validation'] = dispatch_validation(schemas[action], limit)
            functions = [lot_scope_guard()] if lot_route else []
            if service_read:
                functions.append(source_guard('admit_row_model_service.lua', csv_external_discovery_v2=True,
                                              discovery_proof=action == 'discovery-proof'))
            elif versioned:
                functions.append(source_guard('admit_row_model_service.lua', csv_version=True,
                                              csv_local_key=csv_local_key and not comparison, codelist=not comparison))
            elif action == 'families':
                functions.append(source_guard('admit_row_model_service.lua', families=True))
            elif exchange and action in ('assess', 'attest'):
                functions.append(source_guard('admit_row_model_service.lua', codelist=True))
            elif csv_local_key and action in ('ingestion-mapping-compatibility', 'udp-mapping-compatibility',
                                              'udp-onboarding-install'):
                functions.append(source_guard('admit_row_model_service.lua', csv_local_key=True, codelist=exchange))
            elif lot_state and action == 'onboarding-ingestion-decision':
                functions.append(source_guard('admit_row_model_service.lua', lot_state=True))
            else:
                functions.append(reader_guard if csv_reader_proofs and action == 'pin' else guard)
            if action in ('pin', 'source'):
                # Use the same delegation and owner MAC domains as the private POSTs.
                template = templates['mcp-source-api-read']['labels']
                route['labels'].update({name: template[name] for name in INSTALLATION_LABELS.values()})
                signer = lua_dispatch(INSTALLATION_LABELS, scope, 'onboarding', 'GET', path, csv_branch=True)
                # The service capability stays in the receipt. The person grants preview.
                check = 'scope_has(p.scope, CAPABILITY)'
                if signer.count(check) != 1 or scope != 'ouf.onboarding.row-model.pin.read':
                    raise ValueError('unexpected pin delegation signer')
                signer = signer.replace(check, "scope_has(p.scope, 'ouf.managed-source.preview')")
                functions.append(signer)
            if action in lots:
                functions.append(source_guard('admit_csv_lot.lua', codelist=action == 'lot-preflight'))
            plugins['serverless-post-function']['functions'] = functions
        route.update(name=route_id, uri=path)
        route['labels'].update(workloads)
        route['labels'].update({'ouf-exposure': 'internal', 'ouf-mediation': 'row-model-v2' if v2 else 'row-model-v1'})
        if action in SELECTORS:
            # Preserve the selected identifier. A literal wildcard must never reach the owner.
            route.update(priority=1, vars=[['uri', '~~', SELECTORS[action]]])
        elif route_id != MANAGED_REVIEW and action not in PRIVATE_EXECUTE:
            plugins['proxy-rewrite'] = {'uri': path}
        if action == 'handoff-read':
            # R2B already accepts the same GET and api:<sha256> on the source
            # host. Keep this binding stable even without the optional exchange routes.
            route['host'] = installation('gateway.rowModel.exchangeHost')
            # Fail closed if the two installation hosts coincide.
            route['vars'].append(['host', '~=', fetch['body']['host']])
        plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
        plugins['limit-count'].update(key_type='constant', key=route_id,
                                      count=installation('gateway.rateLimits.rowModel.count'),
                                      time_window=installation('gateway.rateLimits.rowModel.timeWindowSeconds'))
        pre = plugins.setdefault('serverless-pre-function', {'phase': 'rewrite', 'functions': []})
        pre['functions'].insert(0, source_guard('screen_row_model.lua', v2=v2, families=action == 'families',
                                               csv_external_discovery_v2=service_read,
                                               discovery_proof=action == 'discovery-proof', delivery=delivery,
                                               csv_version=bool(comparison or (version and action == 'create'))))
        if (csv_reader_proofs and action == 'discovery-assess') or (csv_reader_create and action == 'create'):
            # The caller comes first: a foreign workload learns nothing about the content.
            pre['functions'].insert(1, lua_guard('reader_request.lua'))
        if csv_reader_proofs and action == 'discovery-assess':
            route['labels'].update(reader_schema_labels())
        upstream = route['upstream']
        host = installation('services.bindings.' + backend)
        upstream.update(scheme='https', retries=0, pass_host='rewrite', upstream_host=host,
                        nodes=[{'host': host, 'port': installation('services.ports.' + backend), 'weight': 1}])
        if csv_reader_proofs and action in READER_PROBES:
            yield reader_probe(route, reader_guard)
        if comparison:
            pre['functions'].append(admission(version.concurrency, False, pool='ouf.csv.comparisons'))
        if action in schemas:
            pre['functions'].append(lua_guard('source_api_json.lua', 'screen_row_model_document.lua',
                                              exchange=exchange, turns=bool(comparison or (large and route_id in CANDIDATES)),
                                              visibility=action == VISIBILITY, open_data=action == OPEN_DATA))
        if versioned or (version and action in ('create', *DESTINATIONS)):
            route['labels']['ouf-csv-version'] = 'ouf.csv-version.v1'
            route['labels']['ouf-csv-version-sha256'] = CSV_VERSION_SHA256
        if versioned or (version and action == 'create'):
            pre['functions'].append(version.guard(comparison or action))
        if version and action == VISIBILITY:
            pre['functions'].append(version.guard('close'))
        if comparison == 'differences':
            route['labels'].update({
                'ouf-delegation-key-env': installation('gateway.rowModel.onboardingDelegationKeyEnv'),
                'ouf-owner-key-env': installation('gateway.rowModel.csvDifferencesReceiptKeyEnv'),
            })
            plugins['serverless-post-function']['functions'].append(version.differences_authority(path, CSV_PREPARE))
        if comparison or action in DESTINATIONS:
            route['labels'].setdefault('ouf-owner-response-limit', '65536')
            plugins['limit-count'].setdefault('_meta', {})['priority'] = -1999
            plugins['serverless-post-function']['functions'].append(version.response_guard(comparison or action))
        if v2 and action in ('pin', 'source'):
            reader_response_guard(route, csv_reader_proofs)
        if v2 and action in ('create', 'propose', 'read', 'reconcile'):
            practice_response_guard(route, action, version, references, delivery=delivery)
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
    route['labels'].update({'ouf-mediation': 'row-model-v2', 'ouf-action': 'raw', 'ouf-caller': 'ingestion',
                            'ouf-source-profile': 'dual'})
    # Keep R2B's workload allowlist Ingestion-only, including during pin rotation.
    bindings = workload_bindings(installation, v2=True, exchange=True)
    route['labels'].update({key.replace('-workload', '-client'): value for key, value in bindings.items()})
    route['upstream'].update(scheme='https', pass_host='rewrite', upstream_host=installation('services.bindings.' + UDP))
    plugins['openid-connect'].update(set_access_token_header=False, set_id_token_header=False, set_userinfo_header=False)
    plugins['serverless-pre-function']['functions'].insert(
        0, source_guard('screen_row_model.lua'))
    plugins['serverless-post-function']['functions'].insert(
        0, source_guard('admit_row_model_raw.lua'))
    plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}


def bind_row_model_file(installation, resources):
    """Keep the pre-practice Onboarding read separate from private F7 execution."""
    route, = (r['body'] for r in resources if r['id'] == FILE_ID)
    plugins = route['plugins']
    oidc = plugins['openid-connect']
    if (route['uri'] != '/internal/object-storage/v1/content' or route['methods'] != ['GET']
            or plugins['proxy-rewrite']['uri'] != INTERNAL + 'onboarding/managed-files/content'
            or route['labels']['ouf-capability'] != 'ouf.object-storage.content.read'
            or oidc['required_scopes'] != [FILE_SCOPE]):
        raise ValueError('unexpected managed file binding')
    # Keep F7's original selector, issuer, quota and upstream for profiling.
    # The owner checks whether the upload already belongs to a CSV practice.
    expected = workload_guard(['ouf-onboarding-workload', 'ouf-ingestion-workload'], ['SERVICE'],
                              service_labels=True)
    if plugins['serverless-post-function']['functions'] != [expected]:
        raise ValueError('unexpected managed file workload gate')
    own = copy.deepcopy(route)
    own.update(name=FILE_ID + '-own', host=installation('gateway.publicApiHost'),
               vars=[['host', '~=', installation('gateway.sourceApi.internalHost')]])
    del own['labels']['ouf-ingestion-workload']
    own['plugins']['serverless-post-function']['functions'] = [
        workload_guard(['ouf-onboarding-workload'], ['SERVICE'], service_labels=True, consistent_client=True)]

    route['host'] = installation('gateway.sourceApi.internalHost')
    route['labels'].update(workload_bindings(installation, v2=True, exchange=True))
    route['labels'].update({'ouf-mediation': 'row-model-v2', 'ouf-action': 'file',
                            'ouf-caller': 'ingestion', 'ouf-source-profile': 'dual'})
    oidc['claim_validator']['issuer'] = {'valid_issuers': [installation('gateway.issuerUrl')]}
    oidc.update(set_access_token_header=False, set_id_token_header=False, set_userinfo_header=False)
    plugins['serverless-pre-function']['functions'] = [source_guard('screen_row_model.lua')]
    # Keep F7's original workload and acr gate before the stricter private checks.
    plugins['serverless-post-function']['functions'].append(source_guard('admit_row_model_service.lua'))
    plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
    route['upstream'].update(scheme='https', retries=0, pass_host='rewrite',
                             upstream_host=installation('services.bindings.ouf-onboarding'),
                             timeout=dict(connect=10, send=10, read=10))
    return {'kind': 'routes', 'id': own['name'], 'body': own}
