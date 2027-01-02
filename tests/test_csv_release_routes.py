"""Gateway selectors from the owner contracts and clients, independent of the generator."""
import csv
import json
import re
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft7Validator

from tests import test_csv_discovery_gateway as draft, test_csv_execution_gateway as lots
from tests import test_row_model_gateway as gw
from tests.release_bundle_fixture import OPEN_DATA_PROFILE, historical_ths_bundle
from tests.test_execute_delegation import Denied, Engine, human, proof, workload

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
    directory = tmp_path_factory.mktemp('csv-routes')
    args = ('1' * 40, '.github/workflows/ci.yml', '11')
    gw.generate(directory, *args, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, include_row_model_exchange=True, publishedData=True,
                open_data=True, verified_meaning_terms=True, csv_external_discovery_v2=True)
    return gw.resolve_routes(directory, args, v2=True, exchange=True, overrides={
        **OPEN_DATA_PROFILE, 'gateway.rowModel.meaningVerifyPort': '18080',
        'gateway.rowModel.meaningTokenFile': '/run/test-token'})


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


# Private routes take precedence over these historical hostless fallbacks.
FALLBACKS = {
    'row-model-create': 'mcp-managed-file-create',
    'row-model-managed-review-prepare': 'mcp-managed-file-review-prepare',
    'row-model-adopt': 'mcp-semantic-discovery-adopt',
    'row-model-get': 'mcp-semantic-get',
    'row-model-publication': 'r2b-publication-resolution',
    'row-model-publication-active': 'r2b-publication-resolution',
}


def matches(route, host, method, path):
    if route.get('status', 1) != 1 or method not in route.get('methods', [method]):
        return False
    if host not in route.get('hosts', [route.get('host', host)]):
        return False
    if not any(path.startswith(u[:-1]) if u.endswith('*') else path == u
               for u in route.get('uris', [route.get('uri', '')])):
        return False
    assert not {'remote_addr', 'remote_addrs', 'filter_func'} & route.keys()
    for field, op, value in route.get('vars', []):
        actual = {'host': host, 'uri': path}[field]
        assert op in ('==', '~=', '~~'), (field, op)
        if op == '~~' and not re.search(value, actual):
            return False
        if op != '~~' and (actual == value) != (op == '=='):
            return False
    return True


def reachable(routes, plane, method, uri):
    host = HOSTS[plane] or HOSTS['public']
    suffix = {'private': 'csv-source/active', 'exchange': 'api:' + 'a'*64}.get(plane, lots.ID)
    path = uri.replace('*', suffix)
    if uri == '/trusted-human/onboarding/*':
        path = '/trusted-human/onboarding/api/' + suffix  # Shared card GET and rows POST use distinct paths.
    candidates = [r for r in routes.values() if r.get('uri') == uri and r.get('host') == HOSTS[plane]
                  and r.get('methods') == method.split('|')]
    assert len(candidates) == 1
    selected, = candidates
    assert 'hosts' not in selected
    name = selected['id']
    expected = {name}
    if name in FALLBACKS:
        fallback = routes[FALLBACKS[name]]
        if name == 'row-model-publication':
            # APISIX tries exact paths before prefix matches.
            assert uri.endswith('/resolve') and fallback['uri'] == uri.removesuffix('resolve') + '*'
        else:
            assert selected.get('priority', 0) > fallback.get('priority', 0)
        expected.add(fallback['id'])
    for verb in method.split('|'):
        target = path + '/rows' if uri == '/trusted-human/onboarding/*' and verb == 'POST' else path
        actual = {key for key, route in routes.items() if matches(route, host, verb, target)}
        assert actual == expected, (host, verb, path, actual, expected)
    return selected


@pytest.mark.parametrize('plane,method,caller,uri', list(contracts()))
def test_csv_contract(routes, plane, method, caller, uri):
    route = reachable(routes, plane, method, uri)
    labels = route['labels']
    if uri == '/mcp':
        assert caller == 'HUMAN' and route['plugins']['openid-connect']['scope'].split()[0] == 'mcp.connect'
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
    if route['id'] == 'row-model-meaning-current':
        # The key reference only checks key separation. The service never delegates a person.
        assert caller == 'semantic' and 'ouf-verify-key-env' in labels
        assert not any(matches(r, HOSTS['public'], method, uri) for r in routes.values())
    else:
        assert ('ouf-delegation-key-env' in labels) == ('+HUMAN' in caller)
    if 'ouf-caller' in labels:
        assert set(labels['ouf-caller'].split('-or-')) == expected
    elif plane == 'private':
        assert caller == 'mcp+HUMAN'
    else:
        assert {k[4:-9] for k in labels if k.endswith('-workload')} == expected
    for role in expected - {'human'}:
        assert labels[f'ouf-{role}-workload'] == CLIENTS[role]


ACCESS_COMMAND = {
    'configurationHash': 'sha256:47845d5b00fb36f5f07d3b98682f92b08e597588c9b4aa69f59ce48b8f7db02d',
    'expectedVersion': 4, 'commandKey': '10000000-0000-4000-8000-000000000009', 'openOrdinals': [1],
}
CHALLENGE_ID = '10000000-0000-4000-8000-000000000003'
ACCESS_PAGE = '/trusted-human/onboarding/api/' + CHALLENGE_ID + '/access'
ACCESS_OWNER = '/api/trusted-human/v1/approval-challenges/' + CHALLENGE_ID + '/review/access'
ACCESS_SCOPE = 'ouf.onboarding.configuration.write'


@pytest.mark.parametrize('path,route_id', [
    (ACCESS_PAGE, 'trusted-human-onboarding-review'),
    (ACCESS_OWNER, 'trusted-human-onboarding-approvals-post'),
])
def test_csv_access_only_through_ths(routes, path, route_id):
    for host in ('public', 'private', 'exchange'):
        assert [key for key, route in routes.items() if matches(route, HOSTS[host], 'POST', path)] == [route_id]
    route = routes[route_id]
    assert route['labels']['ouf-capability'] == ACCESS_SCOPE
    assert route['upstream']['retries'] == 0
    plugins = route['plugins']
    assert 'proxy-rewrite' not in plugins
    headers = {'Cookie': 'session=demo', 'X-CSRF-TOKEN': 'demo', 'X-OUF-Principal-ID': 'forged',
               'X-OUF-CSV-Personal-Checked': '1'}
    ths = dict(human(), azp='cometa-ths_2.demo', scope=ACCESS_SCOPE)

    def invoke(claims, size, target=path, command=ACCESS_COMMAND, method='POST'):
        engine = Engine(claims, headers, command, uri=target)
        engine.lua.globals()[b'ngx'][b'req'][b'get_method'] = lambda: method.encode()
        engine.lua.globals()[b'ngx'][b'var'][b'request_method'] = method.encode()
        engine.lua.globals()[b'ngx'][b'var'][b'request_uri'] = target.encode()
        engine.body = original = engine.body.ljust(size)
        phases = ('serverless-pre-function', 'serverless-post-function')
        gw.execute(engine, route, [phase for phase in phases if phase in plugins])
        assert engine.body == original and b'x-ouf-principal-id' not in engine.headers
        return engine.headers

    if path == ACCESS_OWNER:
        assert plugins['openid-connect']['required_scopes'] == [ACCESS_SCOPE]
        invoke(dict(ths, client_id=ths['azp']), 0)
        for bad in (human(), dict(ths, azp=None, client_id=ths['azp']), dict(ths, client_id='other'),
                    dict(ths, azp='ouf-ths'), dict(ths, azp=ths['azp'] + '-other'),
                    dict(ths, azp=ths['azp'].upper()), dict(ths, ouf_actor_type='SERVICE')):
            with pytest.raises(Denied, match='403'):
                invoke(dict(bad, scope=ACCESS_SCOPE), 0)
    for ordinals in ([], list(range(1024))):
        invoke(ths, 0, command=dict(ACCESS_COMMAND, openOrdinals=ordinals))
    with pytest.raises(Denied, match='422'):
        invoke(ths, 0, command=dict(ACCESS_COMMAND, openOrdinals=list(range(1025))))
    sent = invoke(ths, 16384)
    assert sent[b'x-ouf-csv-personal-checked'] == b'1'
    if path == ACCESS_PAGE:
        assert b'authorization' not in sent and 'openid-connect' not in plugins
        assert sent[b'cookie'] == b'session=demo' and sent[b'x-csrf-token'] == b'demo'
    with pytest.raises(Denied, match='413'):
        invoke(ths, 16385)
    sibling = invoke(human(), 16385, path.removesuffix('access') + 'changes')
    if path == ACCESS_PAGE:
        assert b'x-ouf-csv-personal-checked' not in sibling
        with pytest.raises(Denied, match='404'):
            invoke(ths, 0, method='GET')
        for bad in ('1,unknown', '1' * 5121):
            headers['X-OUF-CSV-Personal-Checked'] = bad
            with pytest.raises(Denied, match='422'):
                invoke(ths, 0)
    del headers['X-OUF-CSV-Personal-Checked']
    assert b'x-ouf-csv-personal-checked' not in invoke(ths, 0)


def test_csv_client_is_bound_at_installation(tmp_path):
    args = ('1' * 40, '.github/workflows/ci.yml', '152')
    gw.generate(tmp_path, *args, include_row_model_v2=True)
    bundle = json.loads((tmp_path / 'bundle.json').read_bytes())
    assert {'name': 'iam.thsClientId', 'type': 'string'} in bundle['placeholders']
    for client in ('cometa-ths_2.demo', 'luna-THS'):
        resolved = gw.resolve_routes(tmp_path, args, v2=True, exchange=False, overrides={'iam.thsClientId': client})
        route = resolved['trusted-human-onboarding-approvals-post']
        assert route['labels']['ouf-ths-client-id'] == client
        engine = Engine(dict(human(), azp=client, scope=ACCESS_SCOPE), body=ACCESS_COMMAND, uri=ACCESS_OWNER)
        gw.execute(engine, route, ['serverless-post-function'])
        denied = Engine(dict(human(), azp='ouf-ths', scope=ACCESS_SCOPE), body=ACCESS_COMMAND, uri=ACCESS_OWNER)
        with pytest.raises(Denied, match='403'):
            gw.execute(denied, route, ['serverless-post-function'])


@pytest.mark.parametrize('bad', ['', "a'b", 'a"b', 'a\\b', 'a\n', 'a\r', '*', None])
def test_invalid_installed_client_denied_even_if_azp_matches(routes, bad):
    route = routes['trusted-human-onboarding-approvals-post']
    labels = {**route['labels'], 'ouf-ths-client-id': bad}
    denied = Engine(dict(human(), azp=bad, scope=ACCESS_SCOPE), body=ACCESS_COMMAND, uri=ACCESS_OWNER)
    with pytest.raises(Denied, match='403'):
        gw.execute(denied, dict(route, labels=labels), ['serverless-post-function'])


@pytest.mark.parametrize('option', ['--include-row-model-v2', '--table-review'])
def test_csv_site_profile_checked_before_writing_portable_bundle(tmp_path, monkeypatch, capsys, option):
    from tools import gateway_release_bundle

    profile, output = tmp_path / 'profile.json', tmp_path / 'release'
    monkeypatch.setattr('sys.argv', ['gateway_release_bundle', '--output', str(output),
                                    '--workflow-path', '.github/workflows/ci.yml', '--run-id', '152',
                                    option, '--check-site-profile', str(profile)])
    for values in ({}, {'iam.thsClientId': ''}, {'iam.thsClientId': "secret'\n"}, {'iam.thsClientId': 'x'*257}):
        profile.write_text(json.dumps({'gateway': {'values': values}}))
        with pytest.raises(SystemExit) as exc:
            gateway_release_bundle.main()
        err = capsys.readouterr().err
        assert exc.value.code == 2 and 'iam.thsClientId' in err and 'secret' not in err
        assert not output.exists()
    gateway_release_bundle.require_ths_client_id('x'*256)
    profile.write_text(json.dumps({'gateway': {'values': {'iam.thsClientId': 'luna-THS'}}}))
    gateway_release_bundle.main()
    assert 'iam.thsClientId' in json.loads((output / 'manifest.json').read_bytes())['placeholders']
    assert all(b'luna-THS' not in p.read_bytes() for p in output.iterdir())


def test_without_csv_access_unchanged(tmp_path):
    from hashlib import sha256

    gw.generate(tmp_path, '1' * 40, '.github/workflows/ci.yml', '152')
    # Unmodified 19fa9bf, identical source and workflow metadata.
    assert {name: sha256(data).hexdigest() for name, data in historical_ths_bundle(tmp_path).items()} == {
        'bundle.json': 'af3e366cb32bc30d3c2ea244837a7030bf8988e0b7665d97067fd9a52bf3a6b1',
        'manifest.json': '65ce844a09db1c0f3014ae97a57490ccaa6aa96f96b14dd646e5573f578cad13',
        'SHA256SUMS': '5f26f245a83470547bc9bf73f9567767c9f863a2c2e79581b71067be365a0cdd',
    }


@pytest.mark.parametrize('name', [FILE + '-own', RECOVERY])
@pytest.mark.parametrize('defect', ['excluded', 'overlap'])
def test_unreachable_or_ambiguous(routes, name, defect):
    route = routes[name]
    changed = routes.copy()
    if defect == 'excluded':
        changed[name] = dict(route, vars=[*route.get('vars', []), ['host', '~=', route['host']]])
    else:
        changed['competitor'] = dict(route, id='competitor', methods=['GET', 'POST'])
    with pytest.raises(AssertionError):
        reachable(changed, 'public', route['methods'][0], route['uri'])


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
        claims = {k: v for k, v in {**token, **changes}.items() if v is not None}
        engine = Engine(claims, uri=own['uri'])
        engine.lua.globals()[b'ngx'][b'var'][b'request_uri'] = (own['uri'] + '?ref=object://managed/file.csv').encode()
        gw.execute(engine, own, ('serverless-pre-function', 'serverless-post-function'))
        assert b'x-ouf-source-binding' not in engine.headers

    profile()
    profile(client_id=CLIENTS['onboarding'], azp=None)
    profile(client_id=CLIENTS['onboarding'])
    for client, azp in (('onboarding', 'ingestion'), ('ingestion', 'onboarding')):
        with pytest.raises(Denied, match='403'):
            profile(client_id=CLIENTS[client], azp=CLIENTS[azp])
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


@pytest.mark.parametrize('tenant', [lots.ID, 'Ente:Trieste', 'è'*256, '😀'*128],
                         ids=['uuid', 'opaque', 'bmp-limit', 'utf16-limit'])
def test_opaque_tenant(routes, tenant):
    head = dict(lots.HEAD, scope=dict(lots.SCOPE, tenant=tenant))
    sent = lots.deliver(routes, 'udp-lot-head-ingestion', head, claims=dict(tenant_id=tenant))
    assert json.loads(sent.body)['scope']['tenant'] == tenant
    other = tenant.swapcase() if tenant == 'Ente:Trieste' else 'other'
    with pytest.raises(Denied, match='403'):
        lots.deliver(routes, 'udp-lot-head-ingestion', head, claims=dict(tenant_id=other))


@pytest.mark.parametrize('tenant', ['', 'a b', 'a\tb', 'a\u00a0b', 'a\u2003b', 'x'*257, '😀'*128 + 'x'],
                         ids=['empty', 'space', 'tab', 'nbsp', 'em-space', 'too-long', 'utf16-overflow'])
def test_invalid_tenant(routes, tenant):
    head = dict(lots.HEAD, scope=dict(lots.SCOPE, tenant=tenant))
    with pytest.raises(Denied):
        lots.deliver(routes, 'udp-lot-head-ingestion', head, claims=dict(tenant_id=tenant))


@pytest.mark.parametrize('action', ['pin', 'source'])
def test_person_and_service_scopes(routes, action):
    route = routes['row-model-' + action]
    assert route['plugins']['openid-connect']['required_scopes'] == [draft.PIN_READ]

    def read(person, service):
        headers = {'X-OUF-Delegation': proof(dict(human(), tenant_id=draft.TENANT, scope=person))}
        return draft.service(route, 'mcp', service, source=None,
                             uri=route['uri'] + draft.SELECTORS, headers=headers)

    with pytest.raises(Denied, match='403'):
        read(draft.PIN_READ, draft.PIN_READ)
    with pytest.raises(Denied, match='403'):
        read(draft.PREVIEW, draft.PREVIEW)
    sent = read(draft.PREVIEW, draft.PIN_READ)
    receipt = draft.verify_binding(sent.headers[b'x-ouf-source-api-receipt'].decode(), gw.OWNER_KEY.encode(),
                                   'ouf-source-api-owner-v1', 'invalid')
    assert receipt['capability'] == draft.PIN_READ and receipt['scope'] == draft.PREVIEW
    if action == 'pin':
        technical = draft.service(route, 'semantic', draft.PIN_READ, source=None, uri=route['uri'] + draft.SELECTORS)
        assert technical.headers.keys() == {b'authorization'}


@pytest.mark.parametrize('action,args', [(a, args) for a, cap, args, _ in draft.PRIVATE_CSV_CASES
                                         if cap == draft.CSV_READ])
def test_other_delegated_reads(routes, action, args):
    route = routes['row-model-' + action]
    draft.delegated(route, draft.CSV_READ, args)
    with pytest.raises(Denied, match='403'):
        draft.delegated(route, draft.CSV_READ, args, scope=draft.PREVIEW)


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


def recovery(routes, *, claims=None, changes=None, correlation='correlation-recovery-1',
             status=200, body=b'', read_error=False, delay=None):
    route = routes[RECOVERY]
    query = json.loads((FIXTURES / 'mcp-recovery-request.json').read_bytes())
    query.update(changes or {})
    token = dict(workload(), scope='mcp.attempt.recover', acr='1')
    engine = Engine({**token, **(claims or {})}, {'X-Correlation-ID': correlation, 'Cookie': 'untrusted',
                    'X-OUF-Principal-ID': 'forged'}, query, uri=route['uri'])
    ngx = engine.lua.globals()[b'ngx']
    calls = []
    node, = route['upstream']['nodes']
    chunks = iter((body[:13], body[13:]))
    engine.lua.globals()[b'os'][b'getenv'] = {b'OUF_CODELIST_CLIENT_CERT': b'cert', b'OUF_CODELIST_CLIENT_KEY': b'key'}.get
    client = engine.lua.table()

    def connect(_, options):
        assert options[b'host'] == node['host'].encode() and options[b'port'] == node['port']
        assert options[b'scheme'] == route['upstream']['scheme'].encode()
        if options[b'scheme'] == b'https':
            assert (options[b'ssl_cert'], options[b'ssl_key']) == (b'cert', b'key')
        return True

    def request(_, options):
        calls.append(options)
        if status is None:
            return None, b'timeout'
        return engine.lua.table_from({b'status': status, b'body_reader': read,
                                      b'headers': engine.lua.table_from({b'Retry-After': delay})})

    def read(limit):
        if read_error:
            return None, b'closed'
        assert 0 < limit <= 65537
        return next(chunks, None) or None

    client[b'connect'], client[b'request'] = connect, request
    client[b'set_timeouts'] = lambda _, *args: setattr(engine, 'timeouts', args)
    client[b'close'] = lambda _: setattr(engine, 'closed', True)
    engine.modules[b'resty.http'] = engine.lua.table_from({b'new': lambda: client})
    decode = engine.modules[b'cjson.safe'][b'decode']

    def safe_decode(raw):
        try:
            return decode(raw)
        except (ValueError, UnicodeError):
            return None

    engine.modules[b'cjson.safe'][b'decode'] = safe_decode
    # OpenResty commits status on the first write. A subsequent body_filter
    # or ngx.exit cannot change the status already seen by the client.
    def write(value):
        assert not ngx[b'headers_sent']
        engine.status = ngx[b'status'] or 200
        ngx[b'headers_sent'] = True
        engine.response_body = value

    ngx[b'print'] = ngx[b'say'] = write
    ngx[b'var'][b'request_uri'] = route['uri'].encode()
    core = engine.modules[b'apisix.core']
    check = Draft7Validator(route['plugins']['request-validation']['body_schema'])
    core[b'schema'] = engine.lua.table_from({b'check': lambda *_: check.is_valid(query)})
    ctx = engine.modules[b'cjson.safe'][b'decode'](gw.wire(dict(matched_route=dict(value=route), var={})))
    with pytest.raises(Denied) as exit_call:
        for plugin in ('serverless-pre-function', 'serverless-post-function'):
            hook = route['plugins'][plugin]
            if hook['phase'] in ('rewrite', 'access'):
                for code in hook['functions']:
                    engine.lua.execute(code.encode())(None, ctx)
    if not calls:
        if ngx[b'headers_sent']:
            assert engine.status == exit_call.value.args[0]
        raise exit_call.value
    assert ngx[b'headers_sent'] and engine.closed and engine.timeouts == (5000, 5000, 5000)
    assert exit_call.value.args == (engine.status,)
    call, = calls
    return engine, call


def test_recovery_only_authoritative_read(routes):
    with pytest.raises(Denied, match='404') as missing:
        recovery(routes, changes=dict(Owner='onboarding', CapabilityID='ouf.managed-source.onboarding.create'))
    assert json.loads(missing.value.response_body) == {'code': 'RECOVERY_BINDING_NOT_FOUND'}
    assert missing.value.response_status == 404
    _, call = recovery(routes)
    assert call[b'method'] == b'GET' and call[b'body'] is None
    assert call[b'path'] == b'/internal/v1/attempt-outcomes/udp-request-1'
    assert dict(call[b'headers']) == {b'Accept': b'application/json', b'X-OUF-Recovery-For': b'udp-request-1',
                                     b'X-Correlation-ID': b'correlation-recovery-1',
                                     b'X-OUF-Capability-ID': b'urban.object.related_search'}
    for options, status in [
        (dict(claims=dict(azp='other')), 403), (dict(claims=dict(ouf_actor_type='HUMAN')), 403),
        (dict(claims=dict(client_id='other')), 403), (dict(claims=dict(exp=999)), 403),
        (dict(claims=dict(scope='mcp.connect')), 403), (dict(correlation='other'), 409),
        (dict(changes=dict(Owner='onboarding')), 409), (dict(changes=dict(BackendRequestID='..')), 400),
        (dict(changes=dict(extra=True)), 400),
    ]:
        with pytest.raises(Denied, match=str(status)):
            recovery(routes, **options)


@pytest.mark.parametrize('status', [403, 404, 503, 301, 204, None, 200])
def test_owner_failure_before_headers(routes, status):
    engine, _ = recovery(routes, status=status, body=b'private', read_error=status == 200)
    assert engine.status == 503
    assert json.loads(engine.response_body) == {'code': 'OWNER_RECOVERY_UNAVAILABLE'}


def test_recovery_filters_owner_evidence(routes):
    def invalid(body):
        engine, _ = recovery(routes, body=body)
        assert engine.status == 502
        assert json.loads(engine.response_body) == {'code': 'INVALID_OWNER_EVIDENCE'}

    proof = dict(BackendRequestID='udp-request-1', Outcome='NOT_DISPATCHED',
                 OutcomeCode='OWNER_PROVES_NO_DISPATCH', ActualToolCalls=0)
    for outcome in ('SUCCEEDED', 'FAILED', 'UNKNOWN', 'NOT_DISPATCHED'):
        raw = gw.wire(dict(proof, Outcome=outcome))
        engine, _ = recovery(routes, body=raw.ljust(65536))
        assert engine.status == 200 and engine.response_body == raw.ljust(65536)
    for changes in (dict(BackendRequestID='other'), dict(Outcome='other'), dict(ActualToolCalls=1),
                    dict(OutcomeCode='NOT_FOUND'), dict(extra=True), dict(ActualResultBytes=-1),
                    dict(Outcome='UNKNOWN', ActualToolCalls=1)):
        invalid(gw.wire({**proof, **changes}))
    for body in (b'', b'{', raw.ljust(65537), b'{"Outcome":"SUCCEEDED",' + raw[1:]):
        invalid(body)
