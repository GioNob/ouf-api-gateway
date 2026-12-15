"""Gateway selectors from the owner contracts and clients, independent of the generator."""
import csv
import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft7Validator

from tests import test_row_model_gateway as gw
from tests.test_execute_delegation import Denied, Engine, workload

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures'
FILE = 'onboarding-managed-file-read'
RECOVERY = 'mcp-generic-recovery'
HOSTS = dict(private='private-host', exchange='exchange.invalid', public='127.0.0.1', shared=None)
CLIENTS = dict(mcp=gw.MCP, ingestion='test-ingestion', udp='test-udp', semantic='test-semantic',
               onboarding='test-managed-file-consumer', authorization='test-authorization')
CLIENTS['source-onboarding'] = 'test-preflight-consumer'


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    # The bench enables signed starts, v2 and exchange, without the API conversation.
    return gw.release_routes(tmp_path_factory, True, conversation=False, v2=True, exchange=True)


def contracts():
    for channel in json.loads((FIXTURES / 'row-model-exchange.json').read_bytes())['channels']:
        uri = channel['uri']
        caller = channel['caller']
        yield ('exchange' if '{handoffId}' in uri else 'private', channel['method'],
               '|'.join(caller) if isinstance(caller, list) else caller,
               uri.replace('{sourceId}/active', '*').replace('{handoffId}', '*'))
    with (FIXTURES / 'csv-gateway-routes.csv').open(encoding='utf-8', newline='') as stream:
        for row in csv.DictReader(stream):
            yield row['host'], row['method'], row['caller'], row['uri']


@pytest.mark.parametrize('plane,method,caller,uri', list(contracts()))
def test_csv_contract(routes, plane, method, caller, uri):
    route, = (r for r in routes.values() if r.get('uri') == uri and r.get('host') == HOSTS[plane]
              and r['methods'] == method.split('|'))
    assert route.get('status', 1) == 1 and 'hosts' not in route
    labels = route['labels']
    if uri == '/mcp':
        assert caller == 'HUMAN' and route['plugins']['openid-connect']['required_scopes'] == ['mcp.connect']
        assert 'ouf-analysis-start-key-env' in labels
        return
    if plane == 'shared' and caller == 'HUMAN':
        if uri == '/api/udp/v1/governance/identity/preflight':
            assert labels['ouf-r4a'] == 'identity-preflight'
            assert 'HUMAN' in route['plugins']['serverless-post-function']['functions'][0]
        else:
            assert labels['ouf-surface'].startswith('TRUSTED_HUMAN_')
        return
    expected = {role.removesuffix('+HUMAN').lower() for role in caller.split('|')}
    assert ('ouf-delegation-key-env' in labels) == ('+HUMAN' in caller)
    if 'ouf-caller' in labels:
        assert set(labels['ouf-caller'].split('-or-')) == expected
    elif plane == 'private':
        assert caller == 'mcp+HUMAN'
    else:
        assert {k[4:-9] for k in labels if k.endswith('-workload')} == expected
    for role in expected - {'human'}:
        assert labels[f'ouf-{role}-workload'] == CLIENTS[role]


def test_profile_file(routes, tmp_path_factory):
    own = routes[FILE + '-own']
    private = routes[FILE]
    legacy = gw.release_routes(tmp_path_factory, False, conversation=False)[FILE]
    assert {r.get('host') for r in routes.values() if r.get('uri') == legacy['uri']} == {
        HOSTS['public'], HOSTS['private']}
    assert own['vars'] == [['host', '~=', HOSTS['private']]]
    assert own['upstream'] == legacy['upstream']
    for plugin in ('openid-connect', 'limit-count', 'proxy-rewrite', 'request-id'):
        assert own['plugins'][plugin] == legacy['plugins'][plugin]
    pre = 'serverless-pre-function'
    assert own['plugins'][pre]['functions'][1:] == legacy['plugins'][pre]['functions']
    assert private['upstream']['scheme'] == 'https' and private['upstream']['retries'] == 0
    token = dict(workload(), scope='ouf.internal.object-storage.read', acr='1', azp=CLIENTS['onboarding'])

    def profile(**changes):
        engine = Engine({**token, **changes}, uri=own['uri'])
        engine.lua.globals()[b'ngx'][b'var'][b'request_uri'] = (own['uri'] + '?ref=object://managed/file.csv').encode()
        gw.execute(engine, own, ('serverless-pre-function', 'serverless-post-function'))
        assert b'x-ouf-source-binding' not in engine.headers

    profile()
    for change in (dict(mtls=False), dict(certificate='onboarding')):
        with pytest.raises(Denied):
            gw.mediate(private, dict(token, azp=CLIENTS['ingestion']), None, {},
                       uri=private['uri'] + '?ref=object://managed/file.csv', **change)
    for client in (set(CLIENTS.values()) - {token['azp']}) | {'other'}:
        with pytest.raises(Denied):
            profile(azp=client)
    for changes in (dict(ouf_actor_type='HUMAN'), dict(acr='')):
        with pytest.raises(Denied):
            profile(**changes)


def test_recovery_policy(routes):
    route = routes[RECOVERY]
    spec = yaml.safe_load((ROOT / 'ouf-config/protocol/mcp-generic-recovery.yaml').read_bytes())['spec']
    policy, plugins = spec['policy'], route['plugins']
    assert spec['match'] == dict(method=route['methods'][0], path=route['uri'])
    assert policy['identity'] == 'M2M'
    assert policy['serviceIdentityRef'] == 'installation://iam.workloadClients.mcpServer'
    assert plugins['openid-connect']['bearer_only'] and plugins['openid-connect']['ssl_verify']
    assert route['upstream']['nodes'] == routes['mcp-related-search']['upstream']['nodes']
    assert plugins['openid-connect']['required_scopes'] == [policy['requiredScope']]
    assert plugins['client-control']['max_body_size'] == policy['maxRequestBytes']
    assert route['upstream']['timeout'] == dict.fromkeys(('connect', 'send', 'read'), policy['timeoutSeconds'])
    assert route['upstream']['retries'] == 0
    assert plugins['limit-count']['count'] == 120 and plugins['limit-count']['time_window'] == 60
    assert plugins['request-validation']['body_schema']['additionalProperties'] is False


def recovery(routes, *, claims=None, changes=None, correlation='correlation-recovery-1'):
    route = routes[RECOVERY]
    query = json.loads((FIXTURES / 'mcp-recovery-request.json').read_bytes())
    query.update(changes or {})
    token = dict(workload(), scope='mcp.attempt.recover', acr='1')
    engine = Engine({**token, **(claims or {})}, {'X-Correlation-ID': correlation, 'Cookie': 'untrusted',
                    'X-OUF-Principal-ID': 'forged'}, query, uri=route['uri'])
    ngx = engine.lua.globals()[b'ngx']
    ngx[b'HTTP_GET'] = 2
    ngx[b'req'][b'set_method'] = lambda method: setattr(engine, 'method', method)
    ngx[b'var'][b'request_uri'] = route['uri'].encode()
    core = engine.modules[b'apisix.core']
    check = Draft7Validator(route['plugins']['request-validation']['body_schema'])
    core[b'schema'] = engine.lua.table_from({b'check': lambda *_: check.is_valid(query)})
    ctx = engine.modules[b'cjson.safe'][b'decode'](gw.wire(dict(matched_route=dict(value=route), var={})))
    for code in route['plugins']['serverless-post-function']['functions']:
        engine.lua.execute(code.encode())(None, ctx)
    return engine, ctx


def test_recovery_only_authoritative_read(routes):
    with pytest.raises(Denied, match='404') as missing:
        recovery(routes, changes=dict(Owner='onboarding', CapabilityID='ouf.managed-source.onboarding.create'))
    assert json.loads(missing.value.response_body) == {'code': 'RECOVERY_BINDING_NOT_FOUND'}
    engine, ctx = recovery(routes)
    assert engine.method == 2 and engine.body == b''
    assert ctx[b'var'][b'upstream_uri'] == b'/internal/v1/attempt-outcomes/udp-request-1'
    assert engine.headers[b'x-ouf-recovery-for'] == b'udp-request-1'
    assert not {b'authorization', b'cookie', b'x-ouf-principal-id'} & engine.headers.keys()
    for options, status in [
        (dict(claims=dict(azp='other')), 403), (dict(claims=dict(ouf_actor_type='HUMAN')), 403),
        (dict(claims=dict(client_id='other')), 403), (dict(claims=dict(exp=999)), 403),
        (dict(claims=dict(scope='mcp.connect')), 403), (dict(correlation='other'), 409),
        (dict(changes=dict(Owner='onboarding')), 409), (dict(changes=dict(BackendRequestID='..')), 400),
        (dict(changes=dict(extra=True)), 400),
    ]:
        with pytest.raises(Denied, match=str(status)):
            recovery(routes, **options)


def test_recovery_filters_owner_evidence(routes):
    engine, ctx = recovery(routes)
    code, = routes[RECOVERY]['plugins']['serverless-pre-function']['functions']
    check = engine.lua.execute(code.encode())
    ngx = engine.lua.globals()[b'ngx']

    def filtered(body, status=200):
        ctx[b'ouf_recovery_body'] = ctx[b'ouf_recovery_overflow'] = None
        ngx[b'status'] = status
        for chunk, eof in ((body[:13], False), (body[13:], True)):
            ngx[b'arg'] = engine.lua.table_from([chunk, eof])
            check(None, ctx)
            if not eof:
                assert ngx[b'arg'][1] is None
        return ngx[b'arg'][1]

    proof = dict(BackendRequestID='udp-request-1', Outcome='NOT_DISPATCHED',
                 OutcomeCode='OWNER_PROVES_NO_DISPATCH', ActualToolCalls=0)
    for outcome in ('SUCCEEDED', 'FAILED', 'UNKNOWN', 'NOT_DISPATCHED'):
        raw = gw.wire(dict(proof, Outcome=outcome))
        assert filtered(raw) == raw
    for changes in (dict(BackendRequestID='other'), dict(Outcome='other'), dict(ActualToolCalls=1),
                    dict(OutcomeCode='NOT_FOUND'), dict(extra=True), dict(ActualResultBytes=-1),
                    dict(Outcome='UNKNOWN', ActualToolCalls=1)):
        assert filtered(gw.wire({**proof, **changes})) is None
    assert filtered(raw, 503) is None
    assert filtered(raw + b' ' * 65536) is None
    assert filtered(b'{"Outcome":"SUCCEEDED",' + raw[1:]) is None
