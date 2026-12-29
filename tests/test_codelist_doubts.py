import json

import pytest
from jsonschema import Draft7Validator
from lupa import LuaRuntime

from tests.test_published_data import bundle
from tests.test_ths_page_route_contract import covers
from tools.apisix_request_schema import verify_dispatch_arguments

PAGE = '/trusted-human/codelist-doubts/'
OWNER = '/api/udp/v1/governance/codelist/doubts/'
COUNT = '/internal/capabilities/v1/execute/codelist.doubt.count'
ADDED = {'trusted-human-codelist-doubts', 'trusted-human-codelist-doubts-approve', 'ths-codelist-doubts-read',
         'ths-codelist-doubts-approve', 'mcp-codelist-doubts-count'}
CONTRACT = 'ouf.codelist-doubts.v1'
ID = '11111111-1111-4111-8111-111111111111'


def resources(**options):
    return {r['id']: r['body'] for r in json.loads(bundle(**options)['bundle.json'])['resources']}


@pytest.fixture(scope='module')
def routes():
    return resources(codelist_doubts=True)


@pytest.mark.parametrize('options', [
    {}, {'include_row_model': True, 'include_row_model_v2': True, 'include_row_model_exchange': True,
         'codelist_v3': True, 'publishedData': True, 'csv_meaning_review': True}])
def test_switch_only_adds_five_routes(options):
    baseline = bundle(**options)
    assert baseline == bundle(codelist_doubts=False, **options)
    assert b'codelist-doubts' not in baseline['bundle.json'] and b'codelist.doubt' not in baseline['bundle.json']
    enabled = resources(codelist_doubts=True, **options)
    assert ADDED <= enabled.keys()
    previous = resources(**options)
    for routes in (previous, enabled):
        plugins = routes['public-mcp-endpoint']['plugins']
        scopes = plugins['openid-connect'].pop('scope').split()
        guard = plugins['serverless-post-function']['functions'].pop(0)
        if routes is previous:
            before, original = scopes, guard
        else:
            assert set(scopes) - set(before) == {'codelist.doubt.count'}
            assert [s for s in scopes if s != 'codelist.doubt.count'] == before
            assert guard.replace('["source.values.doubts.read"]="codelist.doubt.count",\n', '') == original
    assert {k: v for k, v in enabled.items() if k not in ADDED} == previous


def test_switch_must_be_boolean():
    with pytest.raises(ValueError):
        bundle(codelist_doubts='false')


def test_every_request_has_one_exact_route(routes):
    requests = [('GET', PAGE + s) for s in ('', 'review.js', 'review.css', 'api/page')]
    requests += [('POST', PAGE + 'api/approve'), ('POST', OWNER + 'read'), ('POST', OWNER + 'approve'), ('POST', COUNT)]
    for method, path in requests:
        assert sum(covers(r, method, path) for r in routes.values()) == 1, (method, path)
        for other in {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'} - {method}:
            assert not any(covers(r, other, path) for r in routes.values())
        assert not any(covers(r, method, path + '/extra') for r in routes.values())
    # The counts have no route for the person's bearer, and the values none for the chatbot.
    assert not any(covers(r, 'POST', OWNER + 'summary') for r in routes.values())
    assert not any(covers(r, 'POST', '/api/udp/v1/operations/codelist-doubts') for r in routes.values())


def test_boundaries(routes):
    for name in ADDED:
        route = routes[name]
        plugins = route['plugins']
        assert route['upstream']['retries'] == 0 and 'proxy-cache' not in plugins
        assert plugins['response-rewrite']['headers']['set']['Cache-Control'] == 'no-store'
    for name in ADDED - {'mcp-codelist-doubts-count'}:
        plugins = routes[name]['plugins']
        assert plugins['client-control']['max_body_size'] == (131072 if name.endswith('approve') else 1024)
        hook, = [p for p in plugins.values() if p.get('phase') == 'body_filter']
        lua = LuaRuntime()
        lua.execute('ngx={arg={}}; ctx={}')
        run = lua.execute(hook['functions'][0])
        lua.globals().ngx.arg = lua.table_from(['x' * 4194305, True])
        run(None, lua.globals().ctx)
        assert not lua.globals().ngx.arg[1]
    for name, scopes in (('read', ['codelist.doubt.read']), ('approve', ['codelist.doubt.read', 'codelist.doubt.decide'])):
        plugins = routes['ths-codelist-doubts-' + name]['plugins']
        assert plugins['openid-connect']['required_scopes'] == scopes and plugins['openid-connect']['bearer_only']
        assert plugins['proxy-rewrite']['uri'] == OWNER + name


@pytest.mark.parametrize('name', ['ths-codelist-doubts-read', 'ths-codelist-doubts-approve'])
def test_only_a_person_reaches_the_values(routes, name):
    guard = routes[name]['plugins']['serverless-post-function']
    assert guard['phase'] == 'access'
    lua = LuaRuntime()
    lua.execute("""
        headers={['X-OUF-Actor']='HUMAN'}
        ngx={var={http_authorization='Bearer a.b.c'},exit=function(code) return code end,
             decode_base64=function() return 'claims' end,
             req={get_headers=function() return headers end,clear_header=function(k) headers[k]=nil end}}
        package.loaded['cjson.safe']={decode=function() return {ouf_actor_type=actor} end}
    """)
    for actor, expected in [('SERVICE', 403), ('AI_AGENT', 403), ('HUMAN', None)]:
        lua.globals().actor = actor
        answers = [lua.execute(source)() for source in guard['functions']]
        assert next((a for a in answers if a), None) == expected
    assert not dict(lua.globals().headers)


def test_request_bodies(routes):
    def valid(name, body):
        return Draft7Validator(routes['ths-codelist-doubts-' + name]['plugins']['request-validation']['body_schema']).is_valid(body)

    first = {'contract': CONTRACT}
    page = {**first, 'listId': ID, 'page': 2}
    assert valid('read', first) and valid('read', page)
    for wrong in ({}, {**first, 'page': 1}, {**first, 'listId': ID}, {**page, 'page': 0}, {**page, 'all': True},
                  {**page, 'contract': 'ouf.codelist-doubts.v2'}):
        assert not valid('read', wrong)
    choice = {'doubtId': ID, 'iri': 'urn:fixture:a'}
    approve = {**page, 'commandKey': ID, 'choices': [choice, {**choice, 'iri': None}]}
    assert valid('approve', approve) and valid('approve', {**approve, 'choices': []})
    assert valid('approve', {**approve, 'choices': [choice] * 50})
    for wrong in ({**approve, 'choices': [choice] * 51}, {**approve, 'choices': [{'doubtId': ID}]}, page,
                  {**approve, 'choices': [{**choice, 'iri': ''}]}, {**approve, 'approveAll': True}):
        assert not valid('approve', wrong)


def test_count_dispatch_is_a_signed_person_read(routes):
    route = routes['mcp-codelist-doubts-count']
    plugins = route['plugins']
    schema = plugins['request-validation']['body_schema']
    fields = schema['properties']
    assert fields['CapabilityID'] == {'const': 'codelist.doubt.count'} and fields['Owner'] == {'const': 'udp'}
    assert fields['OperationClass'] == {'const': 'READ'}
    assert fields['Identity']['properties']['ActorType'] == {'enum': ['HUMAN']}
    arguments = Draft7Validator(fields['Arguments'])
    assert arguments.is_valid({'view': 'NOTICE'}) and arguments.is_valid({'view': 'SUMMARY'})
    for wrong in ({}, {'view': 'VALUES'}, {'view': 'SUMMARY', 'value': 'x'}):
        assert not arguments.is_valid(wrong)
    code, = plugins['serverless-post-function']['functions']
    LuaRuntime().compile(code)
    for constant in ('OWNER_PATH = "/api/udp/v1/operations/codelist-doubts"', 'REQUIRED_SCOPE = "codelist.doubt.count"',
                     'RECEIPT_DOMAIN = "ouf-udp-codelist-doubts-owner-v1."', 'OPERATION = "READ"'):
        assert 'local ' + constant in code


def test_drifted_count_arguments_stop_the_release(routes):
    items = [{'kind': 'routes', 'id': k, 'body': json.loads(json.dumps(v))} for k, v in routes.items()]
    count, = (i for i in items if i['id'] == 'mcp-codelist-doubts-count')
    count['body']['plugins']['request-validation']['body_schema']['properties']['Arguments']['additionalProperties'] = True
    with pytest.raises(ValueError, match='codelist doubts contract'):
        verify_dispatch_arguments(items)
