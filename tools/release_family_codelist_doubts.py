"""Optional routes for the codelist doubts decided by a person (D-185, D-189).

Values travel only on the THS page and on its HUMAN bearer. The chatbot route carries counts and column titles.
"""
import copy
import json
from pathlib import Path

from tools.ths_queries import get_query_guard
from tools.apisix_request_schema import dispatch_validation
from tools.mcp_dispatch_contract import EXECUTE_PATH, envelope_refs
from tools.published_data import protect
from tools.release_family_read_operations_mcp import LUA, bind

CONTRACT = 'ouf.codelist-doubts.v1'
READ = 'codelist.doubt.read'
DECIDE = 'codelist.doubt.decide'
COUNT = 'codelist.doubt.count'
SURFACE = 'TRUSTED_HUMAN_CODELIST_DOUBTS'
PAGE = '/trusted-human/codelist-doubts/'
OWNER = '/api/udp/v1/governance/codelist/doubts/'
COUNT_OWNER = '/api/udp/v1/operations/codelist-doubts'
COUNT_ID = 'mcp-codelist-doubts-count'
COMMAND_BYTES = 131072
DECLARATION = Path(__file__).resolve().parents[1] / 'contracts/codelist-doubts-count.json'

UUID = {'type': 'string', 'pattern': '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}
NUMBER = {'type': 'integer', 'minimum': 1, 'maximum': 1000000}
CHOICE = {'type': 'object', 'additionalProperties': False, 'required': ['doubtId', 'iri'], 'properties': {
    'doubtId': UUID, 'iri': {'type': ['string', 'null'], 'minLength': 1, 'maxLength': 2048}}}
BODIES = {
    'read': {'properties': {'contract': {'const': CONTRACT}, 'listId': UUID, 'page': NUMBER},
             'required': ['contract'], 'dependencies': {'listId': ['page'], 'page': ['listId']}},
    'approve': {'properties': {'contract': {'const': CONTRACT}, 'listId': UUID, 'page': NUMBER, 'commandKey': UUID,
                               'choices': {'type': 'array', 'maxItems': 50, 'items': CHOICE}},
                'required': ['contract', 'listId', 'page', 'commandKey', 'choices']},
}


def declaration():
    value = json.loads(DECLARATION.read_bytes())
    if (value['capabilityId'], value['owner'], value['operationClass']) != (COUNT, 'udp', 'READ'):
        raise ValueError('unexpected codelist doubts declaration')
    return value


def count_arguments():
    schema = {'properties': {'Arguments': envelope_refs(declaration()['inputSchema'])}}
    return dispatch_validation(schema, 65536)['body_schema']['properties']['Arguments']


def named(route_id, body, capability):
    body['labels'].update({'ouf-capability': capability, 'ouf-surface': SURFACE})
    return {'kind': 'routes', 'id': route_id, 'body': body}


def page_routes(template):
    if (template.get('uri') != '/trusted-human/semantic/*' or 'openid-connect' in template['plugins']
            or 'proxy-rewrite' in template['plugins'] or template['upstream']['retries'] != 0):
        raise ValueError('unexpected Onboarding session boundary')
    for route_id, method, suffixes, limit, capability in (
        ('trusted-human-codelist-doubts', 'GET', ('', 'review.js', 'review.css', 'api/page'), 1024, READ),
        ('trusted-human-codelist-doubts-approve', 'POST', ('api/approve',), COMMAND_BYTES, DECIDE),
    ):
        page = copy.deepcopy(template)
        del page['uri']
        page.update(methods=[method], uris=[PAGE + suffix for suffix in suffixes])
        page['upstream']['timeout'] = {'connect': 3, 'send': 3, 'read': 30}
        if method == 'GET':
            page['plugins']['serverless-pre-function']['functions'].append("""return function()
    if ngx.var.uri ~= '/trusted-human/codelist-doubts/api/page' then return end
    local query = ngx.var.request_uri:match('^[^?]+%?(.*)$')
""" + get_query_guard('codelist-doubts', 'api/page') + """end""")
        yield named(route_id, protect(page, 'serverless-post-function', limit), capability)


def owner_routes(template):
    for operation, scopes in (('read', [READ]), ('approve', [READ, DECIDE])):
        route = copy.deepcopy(template)
        route['uri'] = OWNER + operation
        route['labels'].pop('ouf-r4a')
        route['upstream']['timeout']['read'] = 20
        plugins = route['plugins']
        plugins['proxy-rewrite']['uri'] = route['uri']
        plugins['openid-connect']['required_scopes'] = scopes
        # Both guards run after OIDC, so that the other hook can bound the response.
        strip = plugins.pop('serverless-pre-function')
        plugins['serverless-post-function']['functions'][:0] = strip['functions']
        limit = COMMAND_BYTES if operation == 'approve' else 1024
        plugins['request-validation'] = {
            'max_req_body_size': limit, 'rejected_msg': 'UDP_DOUBT_REQUEST_INVALID',
            'body_schema': {'type': 'object', 'additionalProperties': False, **copy.deepcopy(BODIES[operation])},
        }
        yield named('ths-codelist-doubts-' + operation, protect(route, 'serverless-pre-function', limit), scopes[-1])


def count_route(template):
    spec = declaration()
    route = copy.deepcopy(template)
    route['uri'] = EXECUTE_PATH + '/' + COUNT
    plugins = route['plugins']
    schema = plugins['request-validation']['body_schema']
    schema['properties'].update({
        'CapabilityID': {'const': COUNT}, 'GatewayBindingRef': {'const': spec['gatewayBindingRef']},
        'Owner': {'const': 'udp'}, 'OperationClass': {'const': 'READ'}, 'Arguments': count_arguments(),
        'MaxResultBytes': {'type': 'integer', 'minimum': 1, 'maximum': spec['hardMaxResultBytes']},
    })
    plugins['request-validation'] = dispatch_validation(schema, 65536)
    plugins['proxy-rewrite']['uri'] = COUNT_OWNER
    plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
    plugins['serverless-post-function']['functions'] = [bind(
        {'CAPABILITY': COUNT, 'OWNER': 'udp', 'OWNER_PATH': COUNT_OWNER, 'OPERATION': 'READ', 'REQUIRED_SCOPE': COUNT,
         'RECEIPT_PURPOSE': 'udp-codelist-doubts-owner', 'RECEIPT_DOMAIN': 'ouf-udp-codelist-doubts-owner-v1.',
         'RECEIPT_HEADER': 'X-OUF-UDP-Codelist-Doubts-Receipt'},
        'OWNER_KEY_ENV', (LUA / 'execute_related_search_explain.lua').read_text())]
    route['labels']['ouf-mediation'] = 'udp-codelist-doubts-v1'
    route['upstream']['timeout'] = {'connect': 3, 'send': 3, 'read': 12}
    return {'kind': 'routes', 'id': COUNT_ID, 'body': route}


def resources(predecessor):
    """Derive the five additive routes from released siblings, before any source-binding guard."""
    installed = {item['id']: item['body'] for item in predecessor if item['kind'] == 'routes'}
    yield from page_routes(installed['trusted-human-semantic-review'])
    yield from owner_routes(installed['ths-identity-preflight-create'])
    yield count_route(installed['mcp-related-search'])
