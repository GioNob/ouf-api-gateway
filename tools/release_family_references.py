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
OPERATIONS = {
    'definition': (DEFINITION_READ, closed(definitionId=ID, version=POSITIVE),
                   closed(definitionHash=HASH, definition=DEFINITION)),
    'preview': (PREVIEW, closed(binding=BINDING, samples=array(SAMPLE, 20)),
                closed(snapshotHash=HASH, effects=array(EFFECT, 20))),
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
        code['pattern'] = r'^[^\s*%\x00-\x1f\x7f]+$'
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
        binding = (closed(**SCOPE, configurationHash=HASH) if op == 'preview' else
                   closed(**SCOPE, decisionRef=ID, expectedVersion=COUNTER, previewHash=HASH))
        access.append(onboarding_authority(path, CSV_PREPARE if op == 'preview' else CONFIG,
                                           binding, ID, COUNTER, references=True))
    access.append(guard('reference_response.lua', answer=response)
                  .replace('__CALL__', lua_source('d245_owner.lua')).replace('__DELEGATION__', lua_source('delegation.lua')))
    return {'kind': 'routes', 'id': name, 'body': route}


def rule_commands():
    decision = closed(commandKey=ID, expectedVersion=POSITIVE, revision=REVISION, ruleId=ID, previewHash=HASH,
                      decision={'enum': ['CONFIRM', 'NOT_A_REFERENCE', 'REVOKE']})
    check = guard('screen_reference.lua', wire={'oneOf': [BINDING, decision]})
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
