"""Onboarding's exact transport on the private exchange host."""
import hashlib
import io
import json
import subprocess
import sys
import zipfile
from copy import deepcopy
from pathlib import Path
from urllib.parse import urlencode

import pytest

from tests.csv_chat_vectors import projected

from tests.release_bundle_fixture import before_csv_policy, before_tls_identity, historical_ths_bundle

from tests import test_execute_delegation as lua
from tests import test_row_model_gateway as gw

ROOT = Path(__file__).resolve().parents[1]
INVALID = b'{"code":"CODELIST_RESPONSE_INVALID"}'
INVALID_SUMMARY = b'{"code":"CODELIST_RESPONSE_INVALID","reason":"Riepilogo della pratica non conforme.","summaryOrdinal":0}'


def rejected(status, body):
    if status == 502:
        return json.loads(body)['code'] == 'CODELIST_RESPONSE_INVALID'
    return status >= 400 and not body


PACKAGE = ROOT / 'contracts/ouf.codelist-exchange.v1'
ROUTES = json.loads((PACKAGE / 'routes.json').read_bytes())['routes']
OWNER_CASES = json.loads((PACKAGE / 'vectors.json').read_bytes())
CASES = projected(OWNER_CASES)


# Integration changed the THS approval guard and the new attestation of a lot (D-166) after the v1 evidence was sealed.
# Then the search receipt began to carry the rows in quarantine (D-202).
# Task 1052 adds the public CSV projection. Reproduce the earlier fingerprints separately.
INTEGRATED = {
    False: ('66b1e21ce4cc29902414d051e0a6c990d63746bb982bf5861c443bd6c3ce9d5f',
            '79e5286b5fdf5bc2257bcb84be12ba7e27766b83091270229fefdc364da220ae'),
    True: ('3bb7711414f31716c5d32620e0bbda9bd169ff8906c44731c882322b79e41bd9',
           'eed4db57167a346b4a7010395de0c95f43afa78438dad96358809334d94ae7e8'),
}


def test_release_fingerprints(tmp_path):
    pins = json.loads((ROOT / 'evidence/codelist-exchange-v1.json').read_bytes())
    for enabled in (False, True):
        gw.generate(tmp_path, '1'*40, '.github/workflows/ci.yml', '11', include_analysis_batch_start=True,
                    include_row_model=True, include_row_model_v2=True, include_row_model_exchange=enabled)
        raw = (tmp_path / 'bundle.json').read_bytes()
        manifest = json.loads(historical_ths_bundle(tmp_path)['manifest.json'])
        assert (manifest['resourcesSha256'], manifest['bundleSha256']) == INTEGRATED[enabled]
        assert manifest['retiredSha256'] == pins['exchange' if enabled else 'disabled']['retiredSha256']
        assert (b'ouf.codelist-exchange.v1' in raw) == enabled
        # Both profiles use client TLS to validate the owner before sending headers.
        assert b'OUF_CODELIST_CLIENT_CERT' in raw
        assert (pins['ownerManifest'].encode() in raw) == enabled


def test_original_release_fingerprints(tmp_path):
    """Reproduce the pre-chat compiler on the original release inputs, never deploy this fixture."""
    revision = '10cd2ca145c4741620fbf154a28da0ff32fbcb5a'
    if subprocess.run(['git', 'cat-file', '-e', revision], cwd=ROOT, capture_output=True).returncode:
        pytest.skip('original release requires full Git history')
    archive = subprocess.check_output(['git', 'archive', '--format=zip', revision,
                                       'tools', 'ops', 'schemas', 'config', 'contracts', 'ouf-config',
                                       'vendor', 'deploy', 'helm'], cwd=ROOT)
    with zipfile.ZipFile(io.BytesIO(archive)) as files:
        files.extractall(tmp_path)
    # The historical snapshots predate the public projection and D-219.
    compiler_revision = '818ee0f6c3662238f54270ddbd8cc8108fde1327'

    def historical(path):
        return subprocess.check_output(['git', 'show', compiler_revision + ':' + path], cwd=ROOT)

    for name in ('release_family_codelist.py', 'csv_lua.py', 'large_files.py', 'apisix_request_schema.py',
                 'mcp_dispatch_contract.py', 'shared_contracts.py'):
        source = historical('tools/' + name)
        if name == 'mcp_dispatch_contract.py':
            source = before_csv_policy(source.replace(b'\r\n', b'\n'))
        (tmp_path / 'tools' / name).write_bytes(source)
    (tmp_path / 'config/shared-contracts.json').write_bytes(historical('config/shared-contracts.json'))
    for path in (ROOT / 'tools/lua').glob('codelist*.lua'):
        (tmp_path / 'tools/lua' / path.name).write_bytes(historical('tools/lua/' + path.name))
    from tools.csv_lua import lua_source
    exchange = tmp_path / 'tools/lua/codelist_exchange.lua'
    exchange.write_text(before_tls_identity(lua_source('tls_identity.lua') + '\n' + exchange.read_text().replace(
        '__GATEWAY_CLIENT__', lua_source('codelist_client.lua').rstrip())))
    compiler = tmp_path / 'tools/release_family_codelist.py'
    source = compiler.read_text().replace("'tls_identity.lua', ", '')
    # The original compiler predates explicit exposure on private exchange routes.
    exposure = "'ouf-exposure': 'internal',"
    assert source.count(exposure) == 1
    compiler.write_text(source.replace(exposure, ''))
    subprocess.run([sys.executable, '-c', """
from pathlib import Path
from tools.gateway_release_bundle import generate
for enabled in (False, True):
    generate(Path(str(enabled)), '1'*40, '.github/workflows/ci.yml', '11', include_analysis_batch_start=True,
             include_row_model=True, include_row_model_v2=True, include_row_model_exchange=enabled)
"""], cwd=tmp_path, check=True)
    pins = json.loads((ROOT / 'evidence/codelist-exchange-v1.json').read_bytes())
    for enabled in (False, True):
        manifest = json.loads((tmp_path / str(enabled) / 'manifest.json').read_bytes())
        assert {k: manifest[k] for k in ('resourcesSha256', 'bundleSha256', 'retiredSha256')} == (
            pins['exchange' if enabled else 'disabled'])


def test_owner_bytes():
    manifest = (PACKAGE / 'manifest.json').read_bytes()
    assert hashlib.sha256(manifest).hexdigest() == 'da4d8704c46e654e672a374adfec8951e4d3a9564f8d7960ab66325b33681a03'
    assert json.loads(manifest)['files'] == {
        p.name: 'sha256:' + hashlib.sha256(p.read_bytes()).hexdigest()
        for p in PACKAGE.iterdir() if p.name != 'manifest.json'}


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    return gw.release_routes(tmp_path_factory, True, False, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


def select(routes, q):
    route, = (r for r in routes.values() if r.get('host') == 'exchange.invalid'
              and r.get('uri') == q['path'] and r['methods'] == [q['method']])
    return route


@pytest.mark.parametrize('name', CASES)
def test_route(routes, name):
    route = select(routes, CASES[name]['request'])
    assert route['upstream']['scheme'] == 'https' and route['upstream']['retries'] == 0
    assert route['plugins']['client-control']['max_body_size'] == ROUTES[name]['requestBytes']


ROLES = dict(M='mcp', O='onboarding', S='semantic', I='ingestion', U='udp')
CSV = CASES['PIN_CSV']['response']['body']
API = CASES['PIN_API']['response']['body']


def wire(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def digest(value):
    return 'sha256:' + hashlib.sha256(wire(value)).hexdigest()


# Tokens as the real clients obtain them. Onboarding admits source_id on its inverse reads and requires it
# on API verification. Its pins, the CSV routes, MCP and the readers' per-scope files never carry one.
SOURCE_BOUND = {'FIRST_LOT', 'VERIFY', 'VERIFY_ABSTAIN', 'MANDATE', 'PROBE_MANDATE', 'SNAPSHOT', 'PROBE_SNAPSHOT'}
PINS = [n for n in CASES if n.startswith(('PIN_', 'SOURCE_CHAT'))]


def source_of(name):
    """The source named by the request, wherever its schema puts it."""
    body = CASES[name]['request'].get('body') or {}
    for part in (body, body.get('request'), body.get('scope'), (body.get('mapping') or {}).get('scope'),
                 ((body.get('Arguments') or {}).get('basis') or {}).get('source')):
        if part and 'sourceId' in part:
            return part['sourceId']


def service_claims(name):
    native = name in SOURCE_BOUND | {'CATALOG', 'PROJECT', 'SUMMARY_API', 'PIN_API',
                                     'ARTIFACT_I_localMap', 'ARTIFACT_U_localMap'}
    claims = dict(tenant_id=(API if native else CSV)['tenant'])
    if name in SOURCE_BOUND:
        claims['source_id'] = source_of(name)
    return claims


ABSENT = object()


def preserve_nulls(engine):
    env = engine.lua.globals()
    # The generic harness drops null object members. Use a distinct cjson.null here.
    cj = engine.modules[b'cjson.safe']
    null = cj[b'null'] = engine.lua.table()
    setmeta = env[b'setmetatable']

    def convert(x):
        if x is None:
            return null
        if isinstance(x, list):
            return setmeta(engine.lua.table_from([convert(v) for v in x]), cj[b'array_mt'])
        if isinstance(x, dict):
            return engine.lua.table_from({k.encode(): convert(v) for k, v in x.items()})
        return x.encode() if isinstance(x, str) else x

    def decode(data):
        try:
            return convert(json.loads(data))
        except ValueError:
            return None

    cj[b'decode'] = decode
    return convert


def invoke(routes, name, *, request=None, response=None, uri=None, raw=None, certificate=None, token=None,
           delegated=True, owner_raw=None, registry=None, mtls=True, outage=False, refused=None,
           pem=(b'gateway', b'private'), cases=CASES, mounted=None):
    q = request or cases[name]['request']
    s = response or cases[name]['response']
    route = select(routes, q)
    labels = route['labels']
    role = ROLES[ROUTES[name]['from']]
    claims = dict(lua.workload(), azp=labels['ouf-'+role+'-workload'], scope=q['scope'])
    claims.update(service_claims(name))
    claims.update(token or {})
    headers = dict(q['headers'])
    if role == 'mcp' and delegated:
        scope = 'ouf.managed-source.preview' if q['method'] == 'GET' else q['scope']
        tenant = CSV['tenant'] if claims['tenant_id'] is ABSENT else claims['tenant_id']
        headers['X-OUF-Delegation'] = lua.proof(dict(lua.human(), tenant_id=tenant, sub='operator',
                                                   azp='mcp', acr='session', scope=scope))
    target = uri or q['path'] + ('?' + urlencode(q['query']) if 'query' in q else '')
    engine = lua.Engine({k: v for k, v in claims.items() if v is not ABSENT}, headers, uri=q['path'])
    if q['method'] == 'HEAD':
        engine.headers.pop(b'authorization')
        if q['scope'] != labels['ouf-capability']:
            certificate = 'unassigned'
    engine.body = raw if raw is not None else (wire(q['body']) if q['body'] is not None else b'')
    env = engine.lua.globals()
    ngx = env[b'ngx']
    ngx[b'var'][b'request_uri'] = target.encode()
    ngx[b'var'][b'ouf_source_api_tls_verified'] = b'1'
    ngx[b'var'][b'ssl_client_verify'] = b'SUCCESS' if mtls else b'NONE'
    ngx[b'var'][b'ssl_client_raw_cert'] = (certificate or role).encode()
    ngx[b'req'][b'get_method'] = lambda: q['method'].encode()
    ngx[b'req'][b'get_body_file'] = lambda: None
    ngx[b'send_headers'] = lambda: None
    ngx[b'print'] = lambda v: setattr(engine, 'response_body', v)
    engine.modules[b'ngx.ssl'] = engine.lua.table_from({
        b'cert_pem_to_der': lambda pem: None if pem == b'malformed' else pem})
    convert = preserve_nulls(engine)
    native = cases['FIRST_LOT']['request']['body']
    ref = digest({k: native[k] for k in ('tenant', 'sourceId', 'collection', 'generation')})
    bindings = {ref: dict(host='native.invalid', port=7443)} if registry is None else registry
    env[b'owner_key'] = gw.OWNER_KEY.encode()
    env[b'native'] = wire(bindings)
    env[b'client_cert'], env[b'client_key'] = pem
    def open_pem(path, mode):
        assert mode == b'rb'
        if mounted and path in mounted:
            return engine.lua.table_from({b'read': lambda _, n: mounted[path][:n], b'close': lambda _: None})

    env[b'io'][b'open'] = open_pem
    engine.lua.execute(b"""os.getenv=function(k)
        if k=='OUF_CODELIST_NATIVE_BINDINGS' then return native end
        if k=='OUF_CODELIST_CLIENT_CERT' then return client_cert end
        if k=='OUF_CODELIST_CLIENT_KEY' then return client_key end
        if k=='OWNER' or k=='OWNER_KEY' then return owner_key end
        return TEST_KEY end""")
    # Synthetic preflight certificate digest is supplied by the TLS fixture.
    openssl = engine.modules[b'resty.openssl.digest']
    fingerprint = cases['PREFLIGHT']['request']['body']['gatewayCertificateSha256']
    openssl[b'new'] = lambda _: engine.lua.table_from({
        b'final': lambda _, data: bytes.fromhex(fingerprint[7:]) if data == b'gateway' else hashlib.sha256(data).digest()})
    calls, connections = [], []
    payload = owner_raw if owner_raw is not None else (wire(s['body']) if s['body'] is not None else b'')
    answer_headers = {'Content-Length': str(len(payload)), **s['headers']}
    stream = io.BytesIO(payload)

    def send(_, outbound):
        if b'?' in outbound[b'path']:
            return None, b'invalid characters found in path'  # as the real client, the query is separate
        calls.append(outbound)
        if outage:
            return None
        return engine.lua.table_from({b'status': s['status'], b'headers': convert(answer_headers),
                                      b'body_reader': stream.read})

    engine.modules[b'resty.http'] = engine.lua.table_from({b'new': lambda: engine.lua.table_from({
        b'set_timeouts': lambda *_: None, b'close': lambda *_: None,
        b'connect': lambda _, opts: connections.append(opts) or ((None, refused.encode()) if refused else True),
        b'request': send})})
    with pytest.raises(lua.Denied) as exit:
        gw.execute(engine, route, ('serverless-pre-function', 'serverless-post-function'))
    assert len(calls) <= 1
    return exit.value.args[0], engine.response_body, dict(ngx[b'header'].items()), calls, connections


@pytest.mark.parametrize('name', CASES)
def test_exchange(routes, name):
    v = CASES[name]
    q = v['request']
    for key in ('response', 'waiting', 'abstention'):
        if key not in v:
            continue
        s = v[key]
        status, body, headers, calls, connections = invoke(routes, name, response=s)
        assert status == s['status'], (name, key, len(calls), status)
        assert body == (wire(s['body']) if s['body'] is not None else b'')
        assert headers == {(b'content_type' if k == 'Content-Type' else k.encode()): val.encode()
                           for k, val in s['headers'].items()}
        sent, = calls
        connection, = connections
        # The options read by api7-lua-resty-http 0.2.3. It ignores any other name without an error.
        assert {k: v for k, v in connection.items() if k not in (b'host', b'port')} == {
            b'scheme': b'https', b'ssl_verify': True, b'ssl_server_name': connection[b'host'],
            b'ssl_cert': b'gateway', b'ssl_key': b'private'}
        # Without source_id Ingestion and UDP demand the existing CSV obligation, elsewhere it is forbidden.
        assert sent[b'headers'][b'X-OUF-Source-Binding'] == (
            b'OWNER' if name in ('PREFLIGHT', 'CHECK_I', 'CHECK_U') else None)
        assert sent[b'method'] == q['method'].encode()
        assert sent[b'path'] == q['path'].encode()
        assert sent[b'query'] == (urlencode(q['query']).encode() if 'query' in q else None)
        assert sent[b'body'] == (wire(q['body']) if q['body'] is not None else None)
        for header, value in q['headers'].items():
            assert sent[b'headers'][header.encode()] == value.encode()
        if 'Idempotency-Key' not in q['headers']:
            assert sent[b'headers'][b'Idempotency-Key'] is None
        if ROUTES[name]['to'] == 'SOURCE':
            assert connection[b'host'] == b'native.invalid'
        if ROUTES[name]['from'] == 'M':
            opening = ROUTES[name]['request'] == 'open'
            receipt = b'X-OUF-Managed-File-Receipt' if opening else b'X-OUF-Source-Api-Receipt'
            assert sent[b'headers'][receipt] and not sent[b'headers'][b'X-OUF-Delegation']
            domain = 'ouf-managed-file-owner-v1' if opening else 'ouf-source-api-owner-v1'
            signed = gw.verify_binding(sent[b'headers'][receipt].decode(), gw.OWNER_KEY.encode(), domain, 'bad')
            assert signed['path'] == q['path'] + ('?' + urlencode(q['query']) if 'query' in q else '') and signed['method'] == q['method']
            assert signed['bodyHash'] == gw.digest(sent[b'body'] or b'') and signed['capability'] == q['scope']


def mutate(name, change, *, cases=CASES):
    vector = deepcopy(cases[name])
    *path, key = change['path'].split('/')[1:]
    node = vector
    for part in path:
        node = node[int(part)] if isinstance(node, list) else node.setdefault(part, {})
    node[key] = change['set']
    return vector


@pytest.mark.parametrize('state,step,status', [
    ('VERIFYING', 1, 200), ('PASS', 2, 200), ('BLOCKED', 2, 200),
    ('VERIFYING', 2, 409), ('PASS', 1, 409), ('PASS', 3, 409),
])
def test_proposal_can_return_the_verdict(routes, state, step, status):
    """Semantic may attest before Onboarding answers: the verdict is one version later."""
    case = CASES['PROPOSE_MIXED']
    answer = deepcopy(case['response'])
    answer['body'].update(state=state, version=case['request']['body']['Arguments']['expectedVersion'] + step)
    assert invoke(routes, 'PROPOSE_MIXED', response=answer)[0] == status


def test_source_projection_has_its_own_hash(routes):
    """A real file has one hash for the projection and another for the unit structure."""
    response = deepcopy(CASES['SOURCE_CHAT']['response'])
    response['body']['schemaHash'] = 'sha256:' + 'a'*64
    assert response['body']['unitProfileRef']['schemaHash'] != response['body']['schemaHash']
    status, body, _, calls, _ = invoke(routes, 'SOURCE_CHAT', response=response)
    assert rejected(status, body) and len(calls) == 1


GROUP = ('practiceRef', 'batchId', 'analysisId', 'expectedRevision')
# Valid, coherent requests for the wrong resource. Only the recipient holds the current grant or state.
RECIPIENT = {
    'PIN_CSV': {'/request/query/profileVersion'}, 'PIN_API': {'/request/query/profileVersion'},
    'PIN_CHAT': {'/request/query/profileVersion'},
    'PIN_CHAT_MIXED': {'/request/query/'+k for k in ('batchId', 'analysisId', 'expectedRevision')},
    'PIN_CSV_MIXED': {'/request/query without group', *('/request/query/'+k for k in GROUP)},
    'RECHECK': {'/request/body/target/'+k for k in ('bundleRef', 'generation', 'approvalRef')},
    'VERIFY_MIXED': {'/request/body without group', '/request/body/batchId', '/request/body/expectedRevision'},
    'VERIFY_PAGE_MIXED': {'/request/body without group'},
    'VERIFY_FINAL_MIXED': {'/request/body without group', '/request/body/batchId', '/request/body/expectedRevision'},
    **{'ARTIFACT_'+n: {'/request/body/generation'} for n in ('I_receipt', 'I_evidence', 'U_receipt', 'U_evidence')}}
# Digests of data absent from this exchange. The caller compares them with what it already verified.
CONSUMER = {
    'OPEN_MIXED': {'/response/body/onboardingVersionId'},
    'PIN_CHAT_MIXED': {'/response/body/typedColumns/proofHash'},
    'PIN_CSV': {'/response/body/profileHash'}, 'PIN_API': {'/response/body/profileHash'},
    'PAGE_I': {'/response/body/concepts/0/iri'}, 'PAGE_U': {'/response/body/concepts/0/iri'},
    'SNAPSHOT': {'/response/body/page/inputHash'}, 'SUMMARY': {'/response/body/basisHash', '/response/body/version'}}


@pytest.mark.parametrize('name', CASES)
def test_mutations(routes, name):
    recipient, consumer = set(RECIPIENT.get(name, ())), set(CONSUMER.get(name, ()))
    for change in CASES[name]['reject']:
        v = mutate(name, change)
        path = change['path']
        if path.startswith('/history/'):
            # No history in the HTTP body. Replay the owner's version sequence separately.
            h = v['history']
            first = h['firstProposal']
            assert (first['expectedVersion'] != CASES['OPEN']['response']['body']['version']
                    or h['review']['state'] != 'CHANGES_REQUESTED'
                    or any(h[step]['expectedVersion'] != i for i, step in
                           enumerate(('assessment', 'prepare', 'review'), 2)))
            continue
        if isinstance(change['set'], dict) and not change['set'].keys() & set(GROUP):
            path += ' without group'
        malformed = path.endswith('/generation') and ':' not in change['set']
        if path in recipient and not malformed:
            recipient.remove(path)
            refusal = dict(status=403, headers={}, body={'private': 'reason'})
            status, body, _, calls, _ = invoke(routes, name, request=v['request'], response=refusal)
            assert (status, body, len(calls)) == (403, b'', 1), (name, path)
            continue
        token = None
        if name == 'SOURCE_CHAT_MIXED':
            token = dict(source_id=CASES['PIN_CHAT_MIXED']['response']['body']['sourceId'])
        status, body, _, calls, _ = invoke(routes, name, request=v['request'], response=v['response'], token=token)
        if path in consumer:
            consumer.remove(path)
            assert (status, body) == (200, wire(v['response']['body'])), (name, path)
            if name.endswith('_MIXED'):
                assert not reader_context_matches(routes, name, json.loads(body))
            continue
        assert rejected(status, body), (name, path, status)
        if name == 'PIN_CHAT_MIXED' and path in (
                '/request/query/profileVersion', '/request/query/practiceRef', '/request/query without group'):
            # Valid selectors, but the returned pin cannot answer this query.
            assert status == 502 and len(calls) == 1
            continue
        if path.startswith('/request/'):
            assert not calls, (name, path)
    assert not recipient and not consumer


def reader_context_matches(routes, changed=None, answer=None):
    def read(name):
        if name == changed:
            return answer
        status, body, *_ = invoke(routes, name)
        assert status == 200
        return json.loads(body)

    opened, pin, envelope = (read(n) for n in ('OPEN_MIXED', 'PIN_CHAT_MIXED', 'SOURCE_CHAT_MIXED'))
    proof = envelope['readerProofs']
    return (opened['onboardingVersionId'] == pin['practiceRef']
            and opened['sourceId'] == pin['sourceId'] == envelope['source']['sourceId']
            and opened['profileHash'] == pin['profileHash'] == proof['profileHash']
            and pin['unitProfileRef'] == envelope['source']['unitProfileRef']
            and pin['typedColumns']['proofHash'] == digest(proof))


def test_reader_context(routes):
    assert reader_context_matches(routes)


@pytest.mark.parametrize('path,value', [
    ('readerProofs/rowCount', 3), ('readerProofs/columns/0/ordinal', 1),
    ('source/observed/columns/numero/nullCount', 1),
    ('readerProofs/columns/0/INTEGER_V1/leadingZeroCount', 1),
    ('readerProofs/unitProfileRef/profileVersion', 2),
])
def test_nested_reader_context(routes, path, value):
    name = 'SOURCE_CHAT_MIXED'
    v = mutate(name, dict(path='/response/body/'+path, set=value))
    assert rejected(*invoke(routes, name, response=v['response'])[:2])


@pytest.mark.parametrize('name', CASES)
def test_identity_and_limits(routes, name):
    q = CASES[name]['request']
    wrong = 'semantic' if ROUTES[name]['from'] != 'S' else 'onboarding'
    for options in [dict(mtls=False), dict(certificate=wrong),
                    dict(uri=q['path']+'?extra=1'), dict(raw=b' '*(ROUTES[name]['requestBytes']+1))]:
        status, body, _, calls, _ = invoke(routes, name, **options)
        assert not calls and not body and status >= 400
    if ROUTES[name]['from'] == 'M':
        assert not invoke(routes, name, delegated=False)[3]
    if q['method'] != 'HEAD':
        assert not invoke(routes, name, token=dict(scope=q['scope']+' other'))[3]
        for field, value in (('tenant_id', ABSENT), ('azp', 'other'), ('ouf_actor_type', 'HUMAN'), ('exp', 999)):
            assert not invoke(routes, name, token={field: value})[3]


@pytest.mark.parametrize('name', ['VERIFY_MIXED', 'VERIFY_PAGE_MIXED', 'VERIFY_FINAL_MIXED', 'PIN_CSV_MIXED'])
def test_partial_duplicate_extra(routes, name):
    q = CASES[name]['request']
    selectors = ('practiceRef', 'batchId', 'analysisId', 'expectedRevision')
    key = 'query' if 'query' in q else 'body'
    for mask in range(1, 15):
        bad = deepcopy(q)
        for i, k in enumerate(selectors):
            if mask & (1<<i):
                del bad[key][k]
        assert not invoke(routes, name, request=bad)[3]
    if key == 'query':
        pairs = list(q[key].items())
        for fields in (pairs[:2]+pairs[2:][::-1], pairs+[pairs[-1]], pairs+[('extra', '1')]):
            assert not invoke(routes, name, uri=q['path']+'?'+urlencode(fields))[3]
        for alias in ('017', '+17', '%31%37', '2147483648'):
            assert not invoke(routes,name,uri=q['path']+'?'+urlencode(q[key])[:-2]+alias)[3]
    else:
        for extra in (b'"expectedRevis\\u0069on":17,', b'"extra":1,', b'"practiceRef":"duplicate",'):
            assert not invoke(routes, name, raw=b'{'+extra+wire(q[key])[1:])[3]


@pytest.mark.parametrize('name', ['READY_FIRST_LOT', 'READY_VERIFY'])
@pytest.mark.parametrize('cause', ['SOURCE_RATE_LIMITED', 'SOURCE_UNAVAILABLE', 'SOURCE_OUTCOME_UNKNOWN'])
def test_pause_restart_probe(routes, name, cause):
    v = deepcopy(CASES[name])
    q, s = v['request'], v['response']
    q['headers']['OUF-Ready-Cause'] = s['headers']['OUF-Ready-Cause'] = cause
    for status in (429, 500, 502, 503, 504):
        error = dict(status=status, headers={'Retry-After': '3600'}, body={'token': 'diagnostic'})
        code, body, h, calls, _ = invoke(routes, name, request=q, response=error)
        assert code == status and not body and h[b'Retry-After'] == b'3600' and len(calls) == 1
        assert calls[0][b'headers'][b'OUF-Ready-Cause'] == cause.encode()
    for after in ('0', '-1', '1, 2', ['10', '20']):
        error = dict(status=429, headers={'Retry-After': after}, body=None)
        code, _, h, _, _ = invoke(routes, name, request=q, response=error)
        assert code == 429 and b'Retry-After' not in h
    for status in (501, 507):
        error = dict(status=status, headers={'Retry-After': '7200'}, body={'token': 'diagnostic'})
        code, body, h, _, _ = invoke(routes, name, request=q, response=error)
        assert code == 503 and not body and h[b'Retry-After'] == b'7200'
    assert invoke(routes, name, request=q, outage=True)[0] == 504
    assert not invoke(routes, name, request=q, mtls=False)[3]
    assert invoke(routes, name, request=q, response=s)[0] == 204


def test_native_binding_and_polling(routes):
    for name in ('SNAPSHOT', 'PROBE_SNAPSHOT'):
        assert not invoke(routes, name, registry={})[3]
        assert not invoke(routes, name, token=dict(source_id='other'))[3]
    for name in ('FIRST_LOT', 'RECHECK'):
        v = CASES[name]
        assert invoke(routes, name, response=dict(v['waiting'], headers={}))[0] == 409
        for status in (429, 503):
            error = dict(status=status, headers={'Retry-After': '60'}, body={'diagnostic': 'private'})
            code, body, h, calls, _ = invoke(routes, name, response=error)
            assert code == status and not body and h[b'Retry-After'] == b'60' and len(calls) == 1

def test_install_and_installed(routes):
    from tests.test_csv_source_binding import send
    pre = CASES['PREFLIGHT']['request']['body']
    proofs = [CASES['CHECK_'+owner]['response']['body'] for owner in ('I', 'U')]
    candidate = deepcopy(CASES['CHECK_I']['request']['body'])
    assert pre['candidateHash'] == digest(candidate)
    candidate['evidence']['attestations'] = proofs
    doc = dict(candidate=candidate, eventId=gw.uid(), asset=candidate['asset'],
               **{k: pre['scope'][k] for k in ('tenant', 'sourceId', 'bundleRef')})
    def install(value):
        return send(routes, 'udp-onboarding-install', body=value, token=dict(tenant_id=doc['tenant']),
                    extra={'Idempotency-Key': doc['eventId']})
    assert json.loads(install(doc).body) == doc
    for path in ('evidence.extensions', 'publication.extensions', 'evidence.attestations.0.extensions',
                 'evidence.attestations.1.extensions'):
        bad = deepcopy(doc)
        node = bad['candidate']
        for k in path.split('.')[:-1]:
            node = node[int(k) if k.isdecimal() else k]
        del node['extensions']
        with pytest.raises(lua.Denied):
            install(bad)
    for key in ('generation', 'bundleHash'):
        bad = deepcopy(doc)
        bad['candidate']['mapping'][key] = digest('other')
        with pytest.raises(lua.Denied):
            install(bad)
    query = dict(tenant=doc['tenant'], sourceId=doc['sourceId'], bundleRef=doc['bundleRef'],
                 candidateHash=pre['candidateHash'], attestationRef=proofs[1]['attestationRef'],
                 extensions=pre['extensions'])
    for owner in ('onboarding', 'authorization'):
        assert json.loads(send(routes, 'udp-installed-'+owner, body=query,
                               token=dict(tenant_id=doc['tenant'])).body) == query

def test_periodic_grant(routes):
    from tests.test_csv_execution_gateway import deliver, GRANT
    periodic = dict(GRANT, receiptId=gw.uid(), scopeId=gw.uid(), dueAt='2026-03-01T10:00:00Z', snapshotGeneration=1)
    assert json.loads(deliver(routes, 'lot-grant', periodic).body) == periodic
    for field in periodic.keys() - GRANT.keys():
        bad = periodic.copy()
        del bad[field]
        with pytest.raises(lua.Denied):
            deliver(routes, 'lot-grant', bad)
    with pytest.raises(lua.Denied):
        deliver(routes, 'lot-grant', periodic, claims=dict(source_id=None))


def test_query_boundaries_and_no_downgrade(routes):
    name = 'PIN_CSV_MIXED'
    q = deepcopy(CASES[name]['request'])
    for revision in (0, 2147483647):
        q['query'].update(expectedRevision=revision, profileVersion=2147483647)
        status, _, _, calls, _ = invoke(routes, name, request=q)
        # Request accepted. The owner returns the stale profileVersion 1.
        assert status == 409 and len(calls) == 1
        assert len(calls[0][b'query']) == (270 if revision else 261)
    # Onboarding knows whether the practice has proofs. Its refusal passes, a mixed answer never does.
    q['query'] = {k: CASES[name]['request']['query'][k] for k in ('profileId', 'profileVersion')}
    assert invoke(routes, name, request=q, response=dict(status=403, headers={}, body=None))[0] == 403
    assert invoke(routes, name, request=q)[:2] == (409, b'')
    q = CASES['PIN_CSV']['request']
    assert invoke(routes, 'PIN_CSV', request=dict(q, query=CASES[name]['request']['query']))[:2] == (409, b'')


def test_framing_and_safe_diagnostics(routes):
    for name in ('VERIFY', 'FIRST_LOT', 'PAGE_I', 'MANIFEST_U', 'PIN_CSV', 'SOURCE_CHAT', 'ARTIFACT_U_receipt',
                 'OPEN_MIXED', 'PIN_CHAT_MIXED', 'SOURCE_CHAT_MIXED'):
        s = deepcopy(CASES[name]['response'])
        s['headers']['Content-Length'] = str(ROUTES[name]['responseBytes']+1)
        assert invoke(routes, name, response=s)[:2] == (413, b'')
        s['headers'].pop('Content-Length')
        s['headers']['Content-Encoding'] = 'gzip'
        assert invoke(routes, name, response=s)[:2] == (409, b'')
        body = wire(s['body'])
        assert invoke(routes, name, owner_raw=b'{"extra":1,"extra":2,'+body[1:])[0] == (
            502 if '_CHAT' in name else 409)
    for status in (400, 401, 403, 404, 409, 410, 413, 415, 422):
        s = dict(status=status, headers={}, body={'debug': 'private'})
        assert invoke(routes, 'PROPOSE', response=s)[:2] == (status, b'')


@pytest.mark.parametrize('name,probe', [('FIRST_LOT', 'READY_FIRST_LOT'), ('VERIFY', 'READY_VERIFY')])
def test_owner_resumes_after_outage(tmp_path, routes, name, probe):
    """Simulated owner checkpoint, fresh Lua VM for each request. No Gateway retry authority."""
    state = tmp_path / 'owner.json'
    intent = CASES[name]['request']
    failure = dict(status=429, headers={'Retry-After': '14400'}, body=None)
    code, _, h, sent, _ = invoke(routes, name, response=failure)
    assert code == 429
    scope = CASES[probe]['request']['headers']['OUF-Ready-Scope']
    state.write_bytes(wire(dict(next=int(h[b'Retry-After']), epoch=1, request=intent, attempts=128, scope=scope)))

    def tick(now, epoch):
        saved = json.loads(state.read_bytes())
        if now < saved['next']:
            return []
        answer = deepcopy(CASES[probe]['response'])
        answer['headers']['OUF-Ready-Epoch'] = str(epoch)
        code, _, h, _, _ = invoke(routes, probe, response=answer)
        saved['next'] = now + 3600
        if code != 204 or int(h[b'OUF-Ready-Epoch']) <= saved['epoch'] or h[b'OUF-Ready-Scope'].decode() != saved['scope']:
            state.write_bytes(wire(saved))
            return []
        saved.update(epoch=epoch, attempts=saved['attempts']+1)
        state.write_bytes(wire(saved))
        return invoke(routes, name, request=saved['request'])[3]

    assert not tick(14399, 2) and not tick(14400, 1) and not tick(17999, 2)
    resumed, = tick(18000, 2)
    assert resumed[b'body'] == sent[0][b'body']
    assert resumed[b'headers'][b'Idempotency-Key'] == sent[0][b'headers'][b'Idempotency-Key']
    assert json.loads(state.read_bytes())['attempts'] == 129 and not tick(18000, 2)

def test_fresh_authority_does_not_replace_validation(routes):
    for name in ('OPEN', 'PROJECT', 'SUMMARY', 'PROPOSE_MIXED'):
        for field in ('GatewayBindingRef', 'RequestHash'):
            q = deepcopy(CASES[name]['request'])
            q['body'][field] = 'a'*64
            assert not invoke(routes, name, request=q)[3]
    for name in ('VERIFY', 'VERIFY_PAGE', 'VERIFY_FINAL', 'RECHECK', 'READ', 'SNAPSHOT'):
        doc = CASES[name]['request']['body']
        for field, value in (('source_id', 'other'), ('tenant_id', 'other'), ('exp', 999)):
            assert not invoke(routes, name, token={field: value})[3]
        assert not invoke(routes, name, request=dict(CASES[name]['request'], body=dict(doc, extra=True)))[3]


def test_exchange_crossed_paths_and_raw_keys(routes):
    for first, second in [('READ', 'PROBE_READ'), ('RECHECK', 'PROBE_RECHECK'), ('MANDATE', 'SNAPSHOT'),
                          ('PROBE_MANDATE', 'PROBE_SNAPSHOT'), ('FIRST_LOT', 'RECHECK')]:
        assert not invoke(routes, first, token=dict(scope=CASES[second]['request']['scope']))[3]
    for name, crossed in [('PIN_CHAT', 'PIN_CSV'), ('PIN_CSV', 'PIN_CHAT')]:
        assert invoke(routes, name, response=CASES[crossed]['response'])[0] == (502 if name == 'PIN_CHAT' else 409)
    for name in ('FIRST_LOT', 'PREFLIGHT'):
        q = CASES[name]['request']
        raw = json.dumps(q['body'], indent=1).encode()
        assert invoke(routes, name, raw=raw)[3][0][b'body'] == raw
        assert not invoke(routes, name, request=dict(q, headers={'Content-Type': 'application/json'}))[3]
    for name in ('PIN_CHAT', 'PIN_API', 'SOURCE_CHAT'):
        q = dict(CASES[name]['request'], query=CASES['PIN_CSV_MIXED']['request']['query'])
        status, body, _, calls, _ = invoke(routes, name, request=q)
        # Both pin callers support extended selectors. The source route only accepts short ones.
        assert rejected(status, body) and len(calls) == (name != 'SOURCE_CHAT')


@pytest.mark.parametrize('name', [n for n in CASES if CASES[n]['request']['method'] != 'HEAD'])
def test_source_claim_follows_the_services(routes, name):
    source = source_of(name)
    if name in PINS:
        # The request names no source. Onboarding refuses the claim, the answer must still agree with it.
        answer = CASES[name]['response']['body']
        assert invoke(routes, name, token=dict(source_id=answer.get('source', answer)['sourceId']))[0] == 200
        assert invoke(routes, name, token=dict(source_id='other'))[0] == (502 if '_CHAT' in name else 409)
        return
    if not source:
        return
    status, _, _, (sent,), _ = invoke(routes, name, token=dict(source_id=source))
    assert status == 200 and sent[b'headers'][b'X-OUF-Source-Binding'] is None
    for value in ('other', '', None, 7):
        status, _, _, calls, _ = invoke(routes, name, token=dict(source_id=value))
        assert status == 403 and not calls
    status, _, _, calls, _ = invoke(routes, name, token=dict(source_id=ABSENT))
    assert (status, len(calls)) == ((403, 0) if name in SOURCE_BOUND else (200, 1))


def test_request_and_answer_share_one_context(routes):
    """One tenant, source and generation in the whole exchange, without knowing the practice in advance."""
    for name in ('CHECK_I', 'CHECK_U'):
        for part in (('evidence', 'generation'), ('mapping', 'generation'), ('evidence', 'scope', 'sourceId')):
            q = deepcopy(CASES[name]['request'])
            node = q['body']
            for key in part[:-1]:
                node = node[key]
            node[part[-1]] = 'sha256:' + '0'*64
            assert not invoke(routes, name, request=q)[3]
    for name in ('MANDATE', 'SNAPSHOT', 'READ', 'PROBE_READ', 'PROBE_RECHECK', 'ARTIFACT_I_receipt'):
        s = deepcopy(CASES[name]['response'])
        (s['body'].get('content') or s['body'])['generation'] = 'urn:other'
        assert invoke(routes, name, response=s)[:2] == (409, b'')


@pytest.mark.parametrize('reason,status', [
    ('certificate host mismatch', 409),
    ('10: certificate has expired', 503),
    ('9: certificate is not yet valid', 503),
    ('20: unable to get local issuer certificate', 503),
    ('18: self-signed certificate', 503),
    ('ssl/tls set client certificate failed', 503),
    ('PEM_read_bio_X509_AUX() failed', 503),
    ('handshake failed', 503), ('connection refused', 503), ('timeout', 504)])
def test_only_another_server_identity_is_a_refusal(routes, reason, status):
    for name in ('VERIFY', 'PAGE_I', 'READY_VERIFY'):
        code, body, _, calls, connections = invoke(routes, name, refused=reason)
        assert code == status and not body and not calls and connections[0][b'ssl_verify'] is True


def test_mounted_identity(routes):
    files = {b'/lab/gateway.pem': b'gateway', b'/lab/gateway.key': b'private'}
    def call(pem=(None, None)):
        return invoke(routes, 'PREFLIGHT', pem=pem, mounted=files)
    connection, = call()[-1]
    assert (connection[b'ssl_cert'], connection[b'ssl_key']) == (b'gateway', b'private')
    assert call((None, b'private'))[0] == 503
    files[b'/lab/gateway.pem'] = b'renewed'
    assert call()[0] == 409
    assert call((b'gateway', b'private'))[-1][0][b'ssl_cert'] == b'gateway'


def test_missing_or_unreadable_client_certificate_waits(routes):
    for name in ('VERIFY', 'PREFLIGHT', 'READY_FIRST_LOT'):
        for pem in ((None, b'private'), (b'gateway', None), (None, None)):
            assert invoke(routes, name, pem=pem)[0::3] == (503, [])
    assert invoke(routes, 'PREFLIGHT', pem=(b'malformed', b'private'))[0::3] == (503, [])
    # A renewed certificate no longer matches the attested one. Only a new preflight can say so.
    assert invoke(routes, 'PREFLIGHT', pem=(b'renewed', b'private'))[0::3] == (409, [])


def test_no_unobtainable_claim(routes):
    exchange = [r for r in routes.values() if r.get('host') == 'exchange.invalid' and r['labels'].get('ouf-mediation') == 'ouf.codelist-exchange.v1']
    assert len(exchange) == 24
    assert 'ouf_codelist' not in json.dumps(exchange)
