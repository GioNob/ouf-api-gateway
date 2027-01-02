"""D-245 section 4. Private Onboarding deliveries, HUMAN doubt pages and MCP search."""
import hashlib
import json
from copy import deepcopy

from tools.csv_lua import lua_source
from tools.csv_version import MIB, onboarding_authority
from tools.d245_contract import COUNTER, HASH, ID, ORDINAL, POSITIVE, REVISION, SOURCE, TENANT, array, closed, guard, nullable
from tools.published_data import protect
from tools.release_family_row_model import CSV_PREPARE, TIMESTAMP, UDP, source_guard
from tools.shared_contracts import CONTRACTS, expected
from tools.ths_queries import query_guard

BASE = '/api/internal/v1/udp/row-model/onboarding/references'
DOUBTS = '/api/udp/v1/governance/references/doubts/'
PAGE = '/trusted-human/reference-doubts/'
WRITE = 'ouf.udp.onboarding.references.write'
PREVIEW = 'ouf.udp.onboarding.references.preview'
READ = 'reference.doubt.read'
DECIDE = 'reference.doubt.decide'
CONFIG = 'ouf.onboarding.configuration.write'

BOOL = {'type': 'boolean'}


def review_pending(definitions):
    """Only says that a person still has a doubt about links to settle: nothing else reaches the chat."""
    for response in definitions['chat']['oneOf']:
        if 'revision' in response['properties']:
            response['properties']['referenceReviewPending'] = BOOL
    return definitions


IRI = {'type': 'string', 'pattern': r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^\x00-\x1f\x7f]+$'}
DIRECTION = {'enum': ['OUTBOUND', 'INBOUND']}
SCOPE = dict(sourceId=SOURCE, practiceRef=ID, revision=REVISION, ruleId=ID)
COMPONENT = closed(ordinal=ORDINAL, **{'from': IRI, 'to': IRI})
SPEC = closed(definitionId=ID, definitionVersion=POSITIVE, definitionHash=HASH, direction=DIRECTION,
              target=closed(sourceId=nullable(SOURCE), type=IRI),
              profileId={'type': 'string', 'pattern': '^[a-z][a-z0-9_-]{0,31}$'},
              components=array(COMPONENT, 16, 1),
              separator=nullable({'type': 'string', 'minLength': 1, 'maxLength': 8,
                                  'pattern': r'^[^\x00-\x1f\x7f-\x9f]+$'}),
              placeholders=array({'type': 'string', 'minLength': 1, 'maxLength': 64}, 32, uniqueItems=True),
              visibility={'enum': ['RESTRICTED', 'FOLLOW_COLUMNS']}, precisionConfirmed=BOOL)
BINDING = closed(**SCOPE, contract={'const': 'ReferenceBindingV1'}, tenant=TENANT,
                 configurationHash=HASH, expectedVersion=COUNTER, spec=SPEC)
INSTALL = closed(eventId=ID, action={'enum': ['INSTALL', 'REVOKE']}, binding=BINDING, previewHash=HASH, decisionRef=ID)
LOOKUP = closed(tenant=TENANT, sourceId=SOURCE, eventId=ID, bodyHash=HASH)
SCALAR = {'type': ['null', 'boolean', 'integer', 'string']}
SAMPLE = closed(row=COUNTER, values=array(SCALAR, 16, 1))
EFFECT = closed(row=COUNTER, effects=array({'enum': ['MATCH', 'OPEN', 'MULTIPLE', 'TYPE', 'CONTRADICTED', 'IGNORED']}, 1024))
STATE = closed(ruleId=ID, version=POSITIVE, activeVersion=nullable(POSITIVE),
               status={'enum': ['WAITING_TARGET', 'PREPARING', 'WAITING', 'ACTIVE', 'NEEDS_REVIEW', 'REVOKED', 'SUPERSEDED']},
               code=nullable({'type': 'string', 'pattern': '^[A-Z][A-Z0-9_]{1,63}$'}))
RECEIPT = closed(eventId=ID, bodyHash=HASH, duplicate=BOOL, applied=BOOL, receiptRef=ID, state=STATE)
ABSENT = closed(eventId=ID, bodyHash=HASH, status={'const': 'ABSENT'}, state={'type': 'null'})
NUMBER = dict(POSITIVE, maximum=1000000)
LIST = dict(contract={'const': 'ReferenceDoubtsV1'})
READ_REQUEST = {'oneOf': [closed(**LIST), closed(**LIST, listId=ID, page=NUMBER)]}
OPTION = closed(optionId=ID, label={'type': 'string', 'maxLength': 256},
                detail=nullable({'type': 'string', 'maxLength': 512}))
GROUP = closed(groupId=ID, version=POSITIVE, groupHash=HASH, ruleId=ID, ruleVersion=POSITIVE,
               reason={'enum': ['MULTIPLE', 'TYPE', 'CONTRADICTED']}, ordinal=ORDINAL, original=array(SCALAR, 16, 1),
               rows=POSITIVE, complete=BOOL, candidates=array(OPTION, 25))
DOUBT_PAGE = closed(**LIST, listId=ID, page=NUMBER, groups=COUNTER, arrivedLater=COUNTER,
                    expiresAt=TIMESTAMP, nextPage=nullable(NUMBER), items=array(GROUP, 25))
REASONS = {'SELECT': ['CONFIRMED_TARGET', 'CONFIRMED_CONTEXT'], 'REJECT': ['NO_VALID_TARGET', 'NOT_A_REFERENCE'],
           'REVIEW_RULE': ['WRONG_PROFILE', 'WRONG_TARGET_TYPE', 'WRONG_CARDINALITY']}
DECISION = {'oneOf': [closed(contract={'const': 'ReferenceDecisionV1'}, commandKey=ID, listId=ID, page=NUMBER,
                             groupId=ID, expectedVersion=POSITIVE, groupHash=HASH, choice={'const': choice},
                             optionId=ID if choice == 'SELECT' else {'type': 'null'}, reason={'enum': reasons})
                      for choice, reasons in REASONS.items()]}
DECIDED = closed(commandKey=ID, groupId=ID, version=POSITIVE, decisionRef=ID,
                 state={'enum': ['DECIDED', 'NEEDS_REVIEW', 'APPLYING']}, affected=COUNTER)
DEFINITION_READ = 'ouf.semantic.reference-definition.read'
INDEX = dict(COUNTER, maximum=15)
ALIAS_TEXT = {'type': 'string', 'minLength': 1, 'maxLength': 64}
ALIAS = closed(component=INDEX, **{'from': ALIAS_TEXT, 'to': ALIAS_TEXT})
PROFILE = closed(id=SPEC['properties']['profileId'], precise=BOOL, context=array(INDEX, 16, uniqueItems=True),
                 modes=array({'enum': ['identico', 'normalizzato', 'nome']}, 16, 1), aliases=array(ALIAS, 256))
DEGREE = nullable(dict(COUNTER, maximum=2147483647))
DEFINITION = closed(contract={'const': 'ReferenceDefinitionV1'}, definitionId=ID, version=POSITIVE,
                    revisionId=ID, origin={'enum': ['ouf', 'ontopia']}, iri=dict(IRI, maxLength=256),
                    inverseIri=dict(IRI, maxLength=256), domain=IRI, range=IRI, maxOut=DEGREE, maxIn=DEGREE,
                    profiles=array(PROFILE, 32, 1))
# Discovery projections carry only semantic identifiers and authorized descriptions.
NULL = {'type': 'null'}
REF = dict(IRI, maxLength=256)
CSV_ID = dict(SOURCE, maxLength=40, **{'not': {'const': 'csv-00000000-0000-0000-0000-000000000000'}})
LABEL = dict(TENANT, maxLength=160)
CURSOR = nullable(dict(TENANT, maxLength=512, pattern=r'^(?=.*\S)[^\x00-\x1f\x7f-\x9f]+$'))
PROFILE_ID = SPEC['properties']['profileId']
PROFILES = array(PROFILE_ID, 32, 1, uniqueItems=True)
IRIS = array(REF, 16, 1, uniqueItems=True)
DRAFT = closed(**{k: v for k, v in DEFINITION['properties'].items()
                  if k not in ('definitionId', 'revisionId', 'version', 'domain', 'range')}, domain=REF, range=REF)
CREATE = closed(semanticId=REF, artifactType={'const': 'RELATIONSHIP'}, namespace=REF,
                localName=TENANT, ownerRef=TENANT, authorityRef=TENANT, semanticVersion=TENANT,
                labels={'type': 'object', 'minProperties': 1, 'propertyNames': {'pattern': '^[a-zA-Z0-9-]{1,35}$'},
                        'additionalProperties': LABEL}, definition=DRAFT)
KEYS = closed(contract={'const': 'ReferenceKeysV1'},
              binding=closed(**dict(SCOPE, sourceId=CSV_ID), tenant=TENANT, configurationHash=HASH),
              recordType=REF, targetType=nullable(REF), targetSourceId=nullable(CSV_ID),
              relationIri=nullable(REF), cursor=CURSOR)
PART = closed(property=REF, kind={'enum': ['TEXT', 'INTEGER', 'DECIMAL', 'DATE', 'DATETIME', 'BOOLEAN']})
OFFER = closed(sourceId=CSV_ID, type=REF, label=LABEL, keyId=HASH, components=array(PART, 16, 1))
KEY_PAGE = closed(contract={'const': 'ReferenceKeysPageV1'}, snapshotHash=HASH, items=array(OFFER, 50), nextCursor=CURSOR)
CANDIDATES = closed(contract={'const': 'ReferenceCandidatesV1'}, recordType=REF,
                    properties=array(REF, 512, 1, uniqueItems=True),
                    links=array(closed(property=REF, relation=REF, targetType=REF), 512),
                    targetType=nullable(REF), key=array(REF, 16, uniqueItems=True), cursor=CURSOR)
CANDIDATES.update({'if': {'properties': {'targetType': NULL}}, 'then': {'properties': {'key': {'maxItems': 0}}},
                   'else': {'properties': {'key': {'minItems': 1}}}})
CANDIDATE = dict(relation=REF, inverse=REF, label=LABEL, direction=DIRECTION, targetType=REF,
                 **{'from': IRIS}, to=IRIS, profileIds=PROFILES,
                 evidence={'enum': ['APPROVED_PATH', 'PROPERTY_IDENTITY', 'APPROVED_EQUIVALENCE',
                                    'QUALIFIED_LABEL', 'HUMAN_MAPPING']})
CANDIDATE_PAGE = closed(contract={'const': 'ReferenceCandidatesPageV1'}, catalogHash=HASH, nextCursor=CURSOR,
                        items=array({'oneOf': [
                            closed(**CANDIDATE, state={'const': 'ACTIVE'}, definitionId=ID, definitionVersion=POSITIVE,
                                   definitionHash=HASH, draft=NULL),
                            closed(**CANDIDATE, state={'const': 'PROPOSABLE'}, definitionId=NULL, definitionVersion=NULL,
                                   definitionHash=NULL, draft=DRAFT)]}, 50))

# THS carries opaque choices. Only the local preview result may contain examples.
VERSION = dict(expectedVersion=POSITIVE, revision=REVISION)
CHOICE = dict(ruleId=ID, optionId=ID)
PREPARE = closed(contract={'const': 'ReferencePrepareV1'}, commandKey=ID, **VERSION, **CHOICE)
LOCAL = closed(contract={'const': 'ReferenceLocalPreviewV1'}, **VERSION, **CHOICE,
               **{k: SPEC['properties'][k] for k in ('profileId', 'separator', 'placeholders',
                                                     'visibility', 'precisionConfirmed')})
ORDINALS = array(ORDINAL, 16, 1, uniqueItems=True)
ALTERNATIVE = closed(optionId=ID, label=LABEL, direction=DIRECTION, ordinals=ORDINALS, profiles=PROFILES,
                     requiresPublication=BOOL, precise=BOOL)
QUESTION = closed(ruleId=ID, ordinal=ORDINAL, ordinals=ORDINALS,
                  state={'enum': ['PROPOSED', 'PREVIEWED', 'APPROVED', 'DELIVERY_PENDING', 'WAITING', 'DELIVERED',
                                  'NEEDS_REVIEW', 'NOT_A_REFERENCE', 'REVOKED', 'PREPARING_DEFINITION', 'WAITING_APPROVAL']},
                  question=dict(LABEL, maxLength=512), options=array(ALTERNATIVE, 25), nextCursor=CURSOR)
QUESTIONS = closed(contract={'const': 'ReferenceQuestionsV1'}, practiceRef=ID, **VERSION, configurationHash=HASH,
                   state={'enum': ['READY', 'WAITING', 'NEEDS_REVIEW']}, items=array(QUESTION, 25), nextCursor=CURSOR)
REVIEW = dict(reviewBatchId=ID, reviewHash={'type': 'string', 'pattern': '^[0-9a-f]{64}$'})
PREPARATION = dict(contract={'const': 'ReferencePreparationV1'}, **CHOICE)
READY = closed(**PREPARATION, state={'const': 'READY'}, **REVIEW, expiresAt=TIMESTAMP)
PENDING = closed(**PREPARATION, state={'enum': ['PREPARING', 'PUBLISHING', 'RECONCILING']},
                 reviewBatchId=NULL, reviewHash=NULL, expiresAt=NULL)
PUBLICATION = closed(**REVIEW, label=LABEL, description=dict(LABEL, maxLength=512))
# The pre-discovery browser contracts remain closed too. A private legacy
# preview can no longer return effects for any non-empty sample.
PREVIOUS = closed(practiceRef=ID, **VERSION, configurationHash=HASH,
                  items=array(closed(**{k: QUESTION['properties'][k] for k in ('ruleId', 'ordinal', 'state', 'question')}), 512))
LEGACY_RESULT = closed(binding=BINDING, snapshotHash=HASH, examples=array(SAMPLE, 0), expectedVersion=POSITIVE,
                       previewHash=HASH, expiresAt=TIMESTAMP)
VALUES = array({'type': ['null', 'boolean', 'integer', 'number', 'string']}, 16, 1)
CITATION = closed(parts=VALUES, effect={'enum': ['LOOKUP', 'IGNORED', 'INCOMPLETE', 'INVALID']})
EXAMPLE = closed(row=dict(COUNTER, maximum=9999), values=VALUES, citations=array(CITATION, 1024))
LOCAL_RESULT = closed(contract={'const': 'ReferenceLocalPreviewResultV1'}, **CHOICE, **VERSION,
                      examples=array(EXAMPLE, 20), publication=nullable(PUBLICATION), previewHash=HASH, expiresAt=TIMESTAMP)
CONFIRMED = {'oneOf': [
    closed(ruleId=ID, version=POSITIVE, decisionRef=ID, state={'enum': ['APPROVED', 'REVOKED']}),
    closed(ruleId=ID, version=COUNTER, decisionRef=ID, state={'const': 'NOT_A_REFERENCE'})]}

FAILURES = dict(REFERENCE_ARGUMENTS=400, REFERENCE_AUTHORITY=403, REFERENCE_TARGET_DENIED=403,
                REFERENCE_GROUP_NOT_FOUND=404, REFERENCE_VERSION_CONFLICT=409, REFERENCE_GROUP_CHANGED=409,
                REFERENCE_CURSOR_STALE=409, REFERENCE_EVENT_CONFLICT=409, REFERENCE_PREVIEW_EXPIRED=410,
                REFERENCE_LIST_EXPIRED=410, REFERENCE_PREVIEW_CHANGED=412, REFERENCE_DEFINITION_INVALID=422,
                REFERENCE_PROFILE_INVALID=422, REFERENCE_COMPONENT_INVALID=422, REFERENCE_PRECISION_REQUIRED=422,
                REFERENCE_CHOICE_INVALID=422, REFERENCE_UNSTABLE_IDENTITY=422)
OPERATIONS = {
    'definition': (DEFINITION_READ, {'oneOf': [closed(definitionId=ID, version=POSITIVE), CANDIDATES]},
                   {'oneOf': [closed(definitionHash=HASH, definition=DEFINITION), CANDIDATE_PAGE]}),
    'preview': (PREVIEW, {'oneOf': [closed(binding=BINDING, samples=array(SAMPLE, 0)), KEYS]},
                {'oneOf': [closed(snapshotHash=HASH, effects=array(EFFECT, 0)), KEY_PAGE]}),
    'binding': (WRITE, INSTALL, RECEIPT),
    'lookup': (WRITE, LOOKUP, {'oneOf': [ABSENT, RECEIPT]}),
    'read': (READ, READ_REQUEST, DOUBT_PAGE),
    'decide': (DECIDE, DECISION, DECIDED),
}


def constrain_related(schema):
    result = deepcopy(schema)
    props = result['oneOf'][0]['properties']
    props['anchorObjectId'] = ID
    props['relationIri'] = dict(IRI, maxLength=256)
    for code in (props['anchorTypeCode'], props['targetTypeCodes']['items']):
        # Preserve simple type codes. In an IRI each percent starts an encoded octet.
        code.update(maxLength=256, pattern=r'^(?:[^\s*%\x00-\x1f\x7f]+|[A-Za-z][A-Za-z0-9+.-]*:'
                    r'(?:[^\s*%<>"{}|\\^\x00-\x1f\x7f]|%[0-9a-fA-F]{2})+)(?![\s\S])')
    return result


def check_control_routes(routes):
    """Compare the compiled routes with the same CSV selectors consumed by Deploy."""
    path = CONTRACTS / 'row-control-routes.schema.json'
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(raw).hexdigest() != expected(path):
        raise ValueError('row control contract drift')
    items = json.loads(raw)['properties']['routes']['items']
    rules = [entry['properties'] for entry in items['then']['oneOf']]
    for op, operation in [('binding', 'REFERENCES'), ('preview', 'REFERENCE_PREVIEW'),
                          ('definition', 'REFERENCE_DEFINITION'), ('lookup', 'REFERENCES')]:
        rule, = (r for r in rules if r['operation']['const'] == operation)
        route = routes[op]['body']
        url = 'lookupUrl' if op == 'lookup' else 'url'
        if (rule[url]['pattern'] != route['uri'] + '$'
                or rule['sourceId']['const'] != '$CSV'
                or rule['producer']['const'] != 'ONBOARDING'
                or rule['recipient']['const'] != ('SEMANTIC' if op == 'definition' else 'UDP')
                or route['plugins']['openid-connect']['required_scopes'] != [rule['scope']['const']]):
            raise ValueError('row control route drift: ' + operation)


def owner_route(template, op, installation):
    route = deepcopy(template)
    human = op in ('read', 'decide')
    suffix = '' if op == 'binding' else '/' + op
    name = 'ths-reference-doubts-' + op if human else 'row-model-udp-onboarding-references' + suffix.replace('/', '-')
    path = DOUBTS + op if human else BASE + suffix
    scope, request, response = OPERATIONS[op]
    if op == 'definition':
        path, name = '/api/internal/v1/semantic/reference-definitions/read', 'row-model-reference-definitions-read'
    route.update(uri=path, name=name, methods=['POST'])
    labels, plugins = route['labels'], route['plugins']
    labels.update({'ouf-action': name, 'ouf-capability': scope, 'ouf-reference': op,
                   'ouf-caller': 'human' if human else 'onboarding', 'ouf-source-profile': 'csv'})
    service = 'ouf-semantic-registry' if op == 'definition' else UDP
    host = installation('services.bindings.' + service)
    route['upstream'].update(upstream_host=host, nodes=[
        dict(host=host, port=installation('services.ports.' + service), weight=1)])
    plugins['proxy-rewrite'] = {'uri': path}
    limit = 4096 if op == 'lookup' else MIB
    plugins['client-control']['max_body_size'] = limit
    plugins['client-control'].setdefault('_meta', {})['pre_function'] = lua_source('d245_refusals.lua')
    plugins['request-validation'] = {'max_req_body_size': limit, 'body_schema': request, '_meta': {'disable': True}}
    plugins['limit-count'].update(key=name, _meta={'priority': -1999})
    if op == 'definition':
        labels['ouf-caller'] = 'onboarding-or-udp'
        del labels['ouf-source-profile']
        labels['ouf-action'] = 'catalog-read-definition'
    scopes = [scope]
    if human:
        labels['ouf-ths-client-id'] = installation('iam.thsClientId')
        scopes = [READ, 'urban.object.read', 'urban.relationship.read'] if op == 'read' else [READ, DECIDE, 'authority.override']
    plugins['openid-connect']['required_scopes'] = scopes
    plugins['serverless-pre-function']['functions'] = [
        source_guard('screen_row_model.lua', references=True, csv_version=not human and op != 'definition'),
        guard('screen_reference.lua', wire=request)]
    access = plugins['serverless-post-function']['functions'] = []
    if human:
        from tools.release_family_row_model import lua_guard
        access.append(lua_guard('delegation.lua', 'tls_identity.lua', 'reference_human.lua'))
    else:
        access.append(source_guard('admit_row_model_service.lua', references=True))
    if op in ('binding', 'preview'):
        labels.update({'ouf-delegation-key-env': installation('gateway.rowModel.onboardingDelegationKeyEnv'),
                       'ouf-owner-key-env': installation('gateway.rowModel.referenceReceiptKeyEnv')})
        if op == 'preview':
            binding = closed(**SCOPE, configurationHash=HASH)
        else:
            decision = dict(**SCOPE, decisionRef=ID, expectedVersion=COUNTER, previewHash=HASH)
            binding = {'oneOf': [closed(**decision, keyId=HASH), closed(**decision)]}
        access.append(onboarding_authority(path, CSV_PREPARE if op == 'preview' else CONFIG,
                                           binding, ID, COUNTER, references=True))
    discovery = op in ('definition', 'preview')
    access.append(guard('reference_response.lua', references=discovery, answer=response, failures=FAILURES)
                  .replace('__PROFILES__', lua_source('reference_profiles.lua'))
                  .replace('__CALL__', lua_source('d245_owner.lua', references=discovery))
                  .replace('__DELEGATION__', lua_source('delegation.lua')))
    return {'kind': 'routes', 'id': name, 'body': route}


def practice_filter():
    waits = dict(RATE_LIMITED=429, REFERENCE_INSTALL_WAIT=503, REFERENCE_POLICY_WAIT=503)
    rejected = dict(FAILURES, IDEMPOTENCY_CONFLICT=409)
    statuses = {code: [status] for code, status in {**rejected, **waits}.items()}
    statuses['REFERENCE_ARGUMENTS'].append(413)
    error = {'oneOf': [closed(status={'const': 'REJECTED'}, code={'enum': list(rejected)}),
                       closed(status={'const': 'WAITING'}, code={'enum': list(waits)},
                              retryAfterSeconds=dict(POSITIVE, maximum=86400))]}
    schemas = dict(questions=QUESTIONS, ready=READY, pending=PENDING, confirmed=CONFIRMED, preview=LOCAL_RESULT,
                   previous=PREVIOUS, legacy=LEGACY_RESULT, failures=statuses, error=error)
    # A body filter cannot yield to the event loop.
    return guard('reference_practice.lua', references=True, turns=False, **schemas)


def rule_commands():
    decision = closed(commandKey=ID, expectedVersion=POSITIVE, revision=REVISION, ruleId=ID, previewHash=HASH,
                      decision={'enum': ['CONFIRM', 'NOT_A_REFERENCE', 'REVOKE']})
    check = guard('screen_reference.lua', wire={'oneOf': [BINDING, decision, LOCAL, PREPARE]})
    # This hook shares a prefix with all existing practice pages.
    return ("return function(conf, ctx)\n"
            "if ngx.var.request_method ~= 'POST' or not ngx.var.uri:match("
            "'^/trusted%-human/onboarding/api/[^/]+/references/') then return end\n"
            "local check = " + check.removeprefix('return ') + "\nreturn check(conf, ctx)\nend")


def browser_routes(template):
    if (template.get('uri') != '/trusted-human/semantic/*' or 'openid-connect' in template['plugins']
            or 'proxy-rewrite' in template['plugins'] or template['upstream']['retries'] != 0):
        raise ValueError('unexpected Onboarding session boundary')
    for method, paths, scope in [('GET', ['', 'review.js', 'review.css', 'api/page'], READ),
                                 ('POST', ['api/decide'], DECIDE)]:
        page = deepcopy(template)
        del page['uri']
        page.update(methods=[method], uris=[PAGE + path for path in paths])
        protect(page, 'serverless-post-function', MIB)
        page['labels'].update({'ouf-capability': scope, 'ouf-surface': 'TRUSTED_HUMAN_REFERENCE_DOUBTS'})
        hooks = page['plugins']['serverless-pre-function']['functions']
        hooks[:] = [lua_source('reference_page.lua').replace('__QUERY__', query_guard(['', 'listId={uuid}&page={page}']))]
        if method == 'POST':
            hooks.append(guard('screen_reference.lua', wire=DECISION))
        yield {'kind': 'routes', 'id': 'trusted-human-reference-doubts' + ('-decide' if method == 'POST' else ''),
               'body': page}


def enable(resources, installation):
    routes = {r['id']: r['body'] for r in resources if r['kind'] == 'routes'}
    control = routes['trusted-human-onboarding-review']['plugins']['client-control']
    control.setdefault('_meta', {})['pre_function'] = practice_filter()
    resources.extend(browser_routes(routes['trusted-human-semantic-review']))
    owners = {op: owner_route(routes['row-model-catalog'], op, installation) for op in OPERATIONS}
    check_control_routes(owners)
    resources.extend(owners.values())
    route = routes['mcp-related-search']
    plugins = route['plugins']
    validation = plugins['request-validation']
    fields = validation['body_schema']['properties']
    fields['Arguments'] = constrain_related(fields['Arguments'])
    validation['_meta'] = {'disable': True}
    plugins['client-control'] = {'max_body_size': 65536}
    from tools.release_family_read_operations_mcp import related_pages
    related_pages(plugins, validation['body_schema'], guard('screen_related.lua', wire=validation['body_schema']))
