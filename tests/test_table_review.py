"""Onboarding's private table-review calls, using the released APISIX hooks."""
import base64
import hmac
import json

import pytest

from tests.release_bundle_fixture import ci_profile, load_release_routes
from tests.test_execute_delegation import Denied, Engine, INSTALL, KEY, human
from tests.test_ths_page_route_contract import covers
from tests.test_value_type_schemas import matched_route_context
from tools.gateway_release_bundle import generate

BASE = '/api/internal/v1/mcp/table-review/'
ID = 'bbbbbbbb-1111-4444-aaaa-111111111111'
PREFIX = 'ouf.source.analysis.table-review.'
CLIENT = 'review-ths'
ACTIONS = ('read', 'patch', 'submit', 'confirm')
PAGE = '?limit=8&maxBytes=8192'


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    directory = tmp_path_factory.mktemp('table-review')
    args = directory, '1' * 40, '.github/workflows/ci.yml', '1088'
    generate(*args, table_review=True)
    profile = ci_profile(dict(INSTALL, installationId='lab', revision='1',
                              publicApiBaseUrl='https://gateway.invalid'), 8080)
    profile['iam.thsClientId'] = CLIENT
    profile['services.bindings.ouf-mcp-server'] = 'mcp.internal'
    return {r['id']: r for r in load_release_routes(*args, profile)}


def invoke(route, path, claims, query='', body=b'{}', **headers):
    engine = Engine(claims, headers, uri=path)
    engine.body = body
    ctx = matched_route_context(engine, route)
    ngx = engine.lua.globals()[b'ngx']
    ngx.var.request_uri = (path + query).encode()
    ngx.var.request_method = route['methods'][0].encode()
    ngx.req.get_method = lambda: ngx.var.request_method
    for plugin in ('serverless-pre-function', 'serverless-post-function'):
        hook = route['plugins'][plugin]
        if hook['phase'] in ('rewrite', 'access'):
            for source in hook['functions']:
                engine.lua.execute(source.encode())(None, ctx)
    return engine


@pytest.mark.parametrize('action', ACTIONS)
def test_private_delegation(routes, action):
    route = routes['ths-table-review-' + action]
    uri = BASE + ID + ('' if action == 'read' else '/' + action)
    method = 'GET' if action == 'read' else 'POST'
    assert [r['id'] for r in routes.values() if covers(r, method, uri)] == [route['id']]
    assert route['labels']['ouf-exposure'] == 'internal'
    assert route['upstream']['nodes'] == [{'host': 'mcp.internal', 'port': 8080, 'weight': 1}]
    assert route['upstream']['retries'] == 0
    plugins = route['plugins']
    assert 'proxy-rewrite' not in plugins
    oidc = plugins['openid-connect']
    assert oidc['bearer_only'] and oidc['use_jwks'] and oidc['ssl_verify']
    assert oidc['required_scopes'] == [PREFIX + action]
    assert oidc['claim_validator']['audience']['match_with_client_id']
    assert oidc['claim_validator']['issuer']['valid_issuers'] == [INSTALL['issuerUrl']]
    assert PREFIX not in routes['public-mcp-endpoint']['plugins']['openid-connect']['scope']
    claims = dict(human(), azp=CLIENT, scope=PREFIX + action, externalRoleRefs=['reader'])
    body = b'' if method == 'GET' else b'{"commandKey":"same","expectedRevision":1}'.ljust(32768)
    query = PAGE + '&cursor=next_1-a' if method == 'GET' else ''
    headers = {'X-OUF-Principal-ID': 'spoof', 'X-OUF-Delegation': 'spoof', 'X-OUF-Unknown': 'spoof',
               'X-OUF-Analysis-Batch-Start': 'spoof', 'X-OUF-External-Role-Refs': 'spoof',
               'X-OUF-Granted-Scopes': claims['scope'], 'Cookie': 'session',
               'X-Access-Token': 'spoof', 'Content-Type': 'application/json'}
    engine = invoke(route, uri, claims, query, body, **headers)
    assert engine.body == body
    payload, signature = engine.headers.pop(b'x-ouf-delegation').split(b'.')
    mac = hmac.digest(KEY.encode(), b'ouf-mcp-delegation-v1.' + payload, 'sha256')
    assert signature == base64.urlsafe_b64encode(mac).rstrip(b'=')
    assert json.loads(base64.urlsafe_b64decode(payload + b'==')) == dict(
        v=1, purpose='mcp-execute', aud='gateway', iss=INSTALL['issuerUrl'], workload='workload',
        iat=1000, exp=1060, principal='human-a', tenant='tenant-a', actor='HUMAN', acr='1',
        client=CLIENT, scope=claims['scope'], roles='reader')
    assert engine.headers == {
        b'content-type': b'application/json', b'x-ouf-gateway-verified': b'true',
        b'x-ouf-service-principal': CLIENT.encode(), b'x-ouf-principal-id': b'human-a',
        b'x-ouf-tenant-id': b'tenant-a', b'x-ouf-actor-type': b'HUMAN',
        b'x-ouf-authentication-context-ref': b'1', b'x-ouf-token-issuer': INSTALL['issuerUrl'].encode(),
        b'x-ouf-token-audience': b'gateway', b'x-ouf-granted-scopes': claims['scope'].encode(),
        b'x-ouf-external-role-refs': b'reader',
    }
    for changes in (dict(scope='mcp.connect'), dict(scope=claims['scope'] + '.other'),
                    dict(scope=' '.join(PREFIX + a for a in ACTIONS if a != action)),
                    dict(ouf_actor_type='AI_AGENT'), dict(ouf_actor_type='SERVICE'),
                    dict(azp='chatgpt'), dict(azp='workload'), dict(client_id='other')):
        with pytest.raises(Denied, match='403'):
            invoke(route, uri, {**claims, **changes}, query, body, **headers)
    for changes in (dict(exp=999), dict(iss='https://other.invalid'), dict(aud='other')):
        with pytest.raises(Denied, match='401'):
            invoke(route, uri, {**claims, **changes}, query, body, **headers)
    if method == 'POST':
        assert plugins['client-control']['max_body_size'] == 32768
        with pytest.raises(Denied, match='413'):
            invoke(route, uri, claims, body=body + b' ', **headers)
        with pytest.raises(Denied, match='400'):
            invoke(route, uri, claims, '?action=confirm', body, **headers)


def test_selectors_and_read_limits(routes):
    for method, suffix in [('GET', ID + '/read'), ('POST', ID), ('GET', ID + '/patch'),
                           ('POST', ID + '/patch/extra'), ('POST', ID + '/decision'),
                           ('GET', ID.upper()), ('GET', '-' * 36), ('GET', ID + '/')]:
        assert not any(covers(r, method, BASE + suffix) for r in routes.values())
    route = routes['ths-table-review-read']
    claims = dict(human(), scope=PREFIX + 'read', azp=CLIENT)
    invoke(route, BASE + ID, claims, body=b'')
    invoke(route, BASE + ID, claims, '?limit=1&maxBytes=1', b'')
    invoke(route, BASE + ID, claims, PAGE + '&cursor=next.page%3D', b'')
    for query in ('?limit=9&maxBytes=8192', '?limit=8&maxBytes=8193', PAGE + '&cursor=',
                  PAGE + '&limit=1', PAGE + '&cursor=x&other=y', PAGE + '&cursor=%00'):
        with pytest.raises(Denied, match='400'):
            invoke(route, BASE + ID, claims, query, b'')
    with pytest.raises(Denied, match='413'):
        invoke(route, BASE + ID, claims, PAGE, **{'Content-Length': '2'})


@pytest.mark.parametrize('status,after,expected', [
    (408, None, b'5'), (502, None, b'5'), (502, b'0', b'5'), (502, b'wrong', b'5'), (502, b'137', b'137'),
    (504, None, b'5'), (503, b'47', b'47'), (429, b'90', b'90'), (403, None, None), (409, None, None),
])
def test_mcp_unavailable(routes, status, after, expected):
    for action in ACTIONS:
        plugins = routes['ths-table-review-' + action]['plugins']
        hook, = [v for v in plugins.values() if v.get('phase') == 'header_filter']
        e = Engine(human())
        ngx = e.lua.globals()[b'ngx']
        ngx.status = status
        ngx.header[b'Retry-After'] = after
        for source in hook['functions']:
            e.lua.execute(source.encode())(None, None)
        assert ngx.status == status
        assert ngx.header[b'Retry-After'] == expected


def test_semantic_from_ths_without_csv(routes):
    route = routes['semantic-human-proposal-read']
    path = '/api/semantic/v1/proposal-commands/read'
    context = 'a' * 64
    body = json.dumps({'reviewContextRef': context}).encode()
    claims = dict(human(), scope='ouf.semantic.proposal.read', azp=CLIENT)
    assert covers(route, 'POST', path)
    assert route['plugins']['openid-connect']['required_scopes'] == [claims['scope']]
    engine = invoke(route, path, claims, body=body, **{'Idempotency-Key': 'table:' + context + ':context'})
    assert engine.body == body and b'authorization' in engine.headers
    page = json.dumps({'reviewBatchId': ID, 'itemsOffset': 10}).encode()
    assert invoke(route, path, claims, body=page, **{'Idempotency-Key': 'table:' + ID + ':items:10'}).body == page
    with pytest.raises(Denied, match='403'):
        invoke(route, path, dict(claims, azp='chatgpt'), body=body)
    decision = routes['semantic-human-decision']
    assert covers(decision, 'POST', '/api/trusted-human/v1/semantic-approval-challenges/' + ID + '/decision')
    assert decision['plugins']['openid-connect']['required_scopes'] == ['ouf.semantic.approve']
    for api in (route, decision):
        assert api['labels']['ouf-exposure'] == 'internal'
        assert api['upstream']['retries'] == 0
    assert not any(covers(r, 'GET', BASE[:-1] + '-context') for r in routes.values())
