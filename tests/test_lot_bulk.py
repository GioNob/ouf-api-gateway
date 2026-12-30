"""Bulk delivery of a lot (ouf.lot-bulk.v1). The generated Lua decides from the headers and never reads the body."""
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from tests import test_execute_delegation as lua
from tests import test_row_model_gateway as gw
from tests.test_published_data import bundle
from tests.test_row_model_qualification import ci_package
from tests.test_ths_page_route_contract import covers

FOLDER = Path(__file__).resolve().parents[1] / 'contracts/ouf.lot-bulk.v1'
CONTRACT = json.loads((FOLDER / 'routes.json').read_bytes())
IDS = {'ORIGINAL': 'lot-bulk-original', 'MANIFEST': 'lot-bulk-manifest', 'GROUP': 'lot-bulk-group'}
CSV, API = (json.loads((FOLDER / 'vectors' / (name + '.json')).read_bytes()) for name in ('csv', 'api'))
EXCHANGE = dict(include_row_model=True, include_row_model_v2=True, include_row_model_exchange=True)
RATES = {'gateway.rateLimits.lotBulk.count': 700, 'gateway.rateLimits.lotBulk.timeWindowSeconds': 30}
SCREEN = 'serverless-pre-function'
DECISION = 'row-model-onboarding-ingestion-decision'
CUSTODY = 'lot-bulk-original-custody'
NOTICE = '{"reason":"INVALID","since":"2026-12-24T14:14:06Z","state":"CLOSED"}'


def cases():
    for name, vector in (('csv', CSV), ('api', API)):
        for message in (*vector['originals'], *vector['manifests'], *vector['groups']):
            message.setdefault('path', CONTRACT['routes'][message['route']]['path'])
            yield pytest.param(name, message, id=f"{name}-{message['route']}-{message['headers']['Idempotency-Key'][-6:]}")


MESSAGES = list(cases())
SAMPLES = {m['route']: m for m in (CSV['originals'][0], CSV['manifests'][0], CSV['groups'][0])}


def resources(**options):
    return {r['id']: r['body'] for r in json.loads(bundle(**options)['bundle.json'])['resources']}


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    directory = tmp_path_factory.mktemp('bundle')
    args = ('1' * 40, '.github/workflows/ci.yml', '11')
    gw.generate(directory, *args, include_source_api_conversation=True, lot_bulk=True, **EXCHANGE)
    return gw.resolve_routes(directory, args, v2=True, exchange=True, overrides=RATES)


def send(routes, message, *, claims=None, headers=None, uri=None, **options):
    """Pass one request through every generated function. Reading the body is a failure of the test."""
    route = routes[IDS[message['route']]]
    token = dict(lua.workload(), azp=route['labels']['ouf-ingestion-workload'], scope=route['labels']['ouf-capability'],
                 tenant_id='tenant')
    token.update(claims or {})
    sent = {k: v for k, v in {**message['headers'], **(headers or {})}.items() if v is not None}
    return gw.mediate(route, token, None, sent, uri=uri or message['path'], body_forbidden=True, **options)


def refusal(status, code, call):
    with pytest.raises(lua.Denied, match=str(status)) as denied:
        call()
    body = denied.value.response_body
    assert (json.loads(body) if body else None) == (code and {'code': code})
    if code:
        assert denied.value.response_content_type == b'application/json' and denied.value.response_status == status


def test_contract_copy_is_the_published_one():
    assert hashlib.sha256((FOLDER / 'manifest.json').read_bytes()).hexdigest() == (
        '7049fa144927dcf643d063e0495cb421a3268920960e6259ea397828e21d84a6')
    subprocess.run(['node', 'verify.mjs'], cwd=FOLDER, check=True, stdout=subprocess.DEVNULL)


@pytest.mark.parametrize('options', [{}, EXCHANGE, {**EXCHANGE, 'include_source_api_conversation': True,
                                                   'codelist_v3': True, 'csv_reader_proofs': True}])
def test_switch_adds_four_routes_and_the_state_of_the_lot(options):
    baseline = bundle(**options)
    assert baseline == bundle(lot_bulk=False, **options)
    for name in ('lot-bulk', 'lotBulk', 'lot-manifests', 'lot-handoff-groups', 'lake/originals', 'original-custody'):
        assert name.encode() not in baseline['bundle.json'] + baseline['manifest.json']
    if not options:
        with pytest.raises(ValueError, match='--lot-bulk requires --include-row-model-exchange'):
            bundle(lot_bulk=True)
        with pytest.raises(ValueError, match='lot_bulk must be boolean'):
            bundle(lot_bulk='false')
        return
    enabled = resources(lot_bulk=True, **options)
    added = {*IDS.values(), CUSTODY}
    assert added <= enabled.keys()
    others, before = {k: v for k, v in enabled.items() if k not in added}, resources(**options)
    # The state of the lot travels with the decision, and only there.
    assert {k for k in others.keys() | before.keys() if others.get(k) != before.get(k)} == {DECISION}


@pytest.mark.parametrize('literal', ['true', 'TRUE', '1', ''])
def test_ci_switch_needs_the_literal(tmp_path, literal):
    result = ci_package(tmp_path, '445', v2='true', exchange='true', lot_bulk=literal)
    assert result.returncode == 0, result.stderr
    options = json.loads((tmp_path / 'gateway-release-options.json').read_bytes())['options']
    raw = (tmp_path / 'gateway-release-bundle/bundle.json').read_bytes()
    assert ('--lot-bulk' in options) == (b'lot-bulk-group' in raw) == (literal == 'true')


def test_ci_switch_requires_the_exchange(tmp_path):
    failed = ci_package(tmp_path, '446', v2='true', lot_bulk='true')
    assert failed.returncode == 2 and '--lot-bulk requires --include-row-model-exchange' in failed.stderr


def test_routes_follow_the_contract(routes):
    for name, spec in CONTRACT['routes'].items():
        route = routes[IDS[name]]
        path, method = SAMPLES[name]['path'], spec['method']
        everywhere = [{k: v for k, v in r.items() if k != 'host'} for r in routes.values()]
        assert route['host'] == routes['row-model-lot-handoffs']['host']
        assert sum(covers(r, method, path) for r in everywhere) == 1
        assert not any(covers(r, other, path) for r in everywhere
                       for other in {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'} - {method})
        plugins, upstream = route['plugins'], route['upstream']
        assert plugins['openid-connect']['required_scopes'] == [spec['scope']]
        assert plugins['client-control']['max_body_size'] == spec['maxBytes']
        assert plugins['proxy-control'] == {'request_buffering': False}
        # The coded refusal comes before the anonymous one of the size plugin. The quota comes after the admission.
        assert plugins['client-control']['_meta']['priority'] < 10000 and plugins['limit-count']['_meta']['priority'] < -2000
        assert 'request-validation' not in plugins and 'proxy-cache' not in plugins
        assert plugins['limit-count'].items() >= dict(key=IDS[name], key_type='constant', count=700, time_window=30,
                                                      rejected_code=429, allow_degradation=False).items()
        assert upstream['scheme'] == 'https' and upstream['retries'] == 0 and upstream['timeout']['read'] == 30
        assert upstream['nodes'] == routes['row-model-lot-handoffs']['upstream']['nodes']
        assert plugins['response-rewrite']['headers']['set']['Cache-Control'] == 'no-store'


@pytest.mark.parametrize('mode,message', MESSAGES)
def test_every_vector_passes_from_its_headers(routes, mode, message):
    source = message['headers']['X-OUF-Source-Id']
    kept = {**message['headers'], 'Authorization': None, 'X-Correlation-ID': 'trace'}
    for claim, binding in ((None, b'OWNER'), (source, None)):
        engine = send(routes, message, claims={'source_id': claim},
                      headers={'X-Correlation-ID': 'trace', 'X-OUF-Tenant-ID': 'forged', 'X-OUF-Gateway-Verified': 'true',
                               'X-Forwarded-User': 'forged', 'Cookie': 'a=b'})
        assert engine.headers.get(b'x-ouf-source-binding') == binding
        assert {k for k in engine.headers if k != b'x-ouf-source-binding'} == {k.lower().encode() for k in kept}
        assert all(engine.headers[k.lower().encode()] == v.encode() for k, v in kept.items() if v)


@pytest.mark.parametrize('name', IDS)
def test_source_of_the_header_must_be_the_one_of_the_token(routes, name):
    """Test 16. Without a source in the token the obligation passes to UDP."""
    message = SAMPLES[name]
    for claim in ('other', message['headers']['X-OUF-Source-Id'].upper(), '', ' '):
        refusal(403, None, lambda: send(routes, message, claims={'source_id': claim}))
    refusal(403, None, lambda: send(routes, message, headers={'X-OUF-Source-Id': 'other'},
                                    claims={'source_id': message['headers']['X-OUF-Source-Id']}))
    assert send(routes, message).headers[b'x-ouf-source-binding'] == b'OWNER'


@pytest.mark.parametrize('name', IDS)
def test_only_ingestion_with_its_certificate_and_scope(routes, name):
    message, labels = SAMPLES[name], routes[IDS[name]]['labels']
    for claims in (dict(scope='other'), dict(scope=labels['ouf-capability'] + ' other'), dict(ouf_actor_type='HUMAN'),
                   dict(azp=labels['ouf-onboarding-workload']), dict(azp=labels['ouf-udp-workload']),
                   dict(client_id='other'), dict(tenant_id=None), dict(sub=None), dict(sub=' '), dict(iss='https://other.invalid'),
                   dict(aud='other'), dict(exp=1), dict(exp=None)):
        refusal(403, None, lambda: send(routes, message, claims=claims))
    refusal(403, None, lambda: send(routes, message, mtls=False))
    refusal(403, None, lambda: send(routes, message, certificate='onboarding'))
    refusal(503, None, lambda: send(routes, message, tls=False))


@pytest.mark.parametrize('name', IDS)
def test_length_is_declared_and_within_the_limit(routes, name):
    """Test 17. The refusal comes before the body, also for a caller without a valid token."""
    message, limit = SAMPLES[name], CONTRACT['routes'][name]['maxBytes']
    send(routes, message, headers={'Content-Length': str(limit)})
    for length in (str(limit + 1), '9' * 400):
        for options in ({}, dict(claims={'scope': 'other'}), dict(mtls=False)):
            refusal(413, 'UDP_LOT_TOO_LARGE', lambda: send(routes, message, headers={'Content-Length': length}, **options))
    for extra in ({}, {'Transfer-Encoding': 'chunked'}):
        refusal(411, 'UDP_LOT_LENGTH_REQUIRED', lambda: send(routes, message, headers={'Content-Length': None, **extra}))
    for length in ('-1', '1e3', '0x10', '+1', ' 1', '1.0'):
        refusal(400, 'UDP_LOT_HEADER_INVALID', lambda: send(routes, message, headers={'Content-Length': length}))


@pytest.mark.parametrize('name', IDS)
def test_headers_are_complete_and_single(routes, name):
    message, spec = SAMPLES[name], CONTRACT['routes'][name]
    required = [h for h in CONTRACT['requiredHeaders'] + spec['headers'] if h != 'Content-Length']
    wrong = [{h: value} for h in required for value in (None, '', [message['headers'][h]] * 2)
             if (h, value) != ('Content-Type', None)]  # The engine always supplies one. See the live test.
    wrong += [{h: 'gzip'} for h in CONTRACT['forbiddenHeaders']]
    wrong += [{'Content-Type': 'text/plain'}, {'Content-Type': spec['contentType'] + 'x'}, {'Idempotency-Key': 'a, b'},
              {'X-OUF-Source-Id': 'a b'}, {'X-OUF-Source-Id': 'a\u00a0b'}, {'X-OUF-Source-Id': 'x' * 4097}]
    if name == 'ORIGINAL':
        wrong += [{'X-OUF-Media-Type': value} for value in ('text/html', 'text/csv; charset=utf-8', 'TEXT/CSV')]
        for media in spec['mediaTypes']:
            send(routes, message, headers={'X-OUF-Media-Type': media})
    for headers in wrong:
        refusal(400, 'UDP_LOT_HEADER_INVALID', lambda: send(routes, message, headers=headers))
    send(routes, message, headers={'Content-Type': spec['contentType'] + '; charset=utf-8'})


@pytest.mark.parametrize('name', IDS)
def test_target_is_exact(routes, name):
    message = SAMPLES[name]
    path = message['path']
    wrong = [path + '?a=1', path + '?', path + '/', path + '/x', path.replace('/v1/', '/v1//'), path.replace('/v1/', '/v1/./'),
             path.replace('l', '%6c', 1)]
    if name == 'ORIGINAL':
        run = message['headers']['X-OUF-Run-Id']
        base = '/api/internal/v1/lake/originals/'
        wrong += [base + run + '/parts/' + n for n in ('0', '01', '-1', '100001', '1000000', '1a', '')]
        wrong += [base + bad + '/parts/1' for bad in (run.upper().replace('2', 'A'), run[:-1], run + '0', '..', '*')]
        for part in ('9', '10', '99999', '100000'):
            send(routes, message, uri=base + run + '/parts/' + part)
    for uri in wrong:
        refusal(400, 'UDP_LOT_HEADER_INVALID', lambda: send(routes, message, uri=uri))


def decision(routes, route_id, value):
    route = routes[route_id]
    labels = route['labels']
    token = dict(lua.workload(), azp=labels['ouf-ingestion-workload'], scope=labels['ouf-capability'],
                 tenant_id='tenant', source_id='source')
    return gw.mediate(route, token, None, {'X-OUF-Lot-State': value}, uri=route['uri'] + '?scopeHash=' + 'a' * 64)


@pytest.mark.parametrize('route_id, value, kept', [
    (DECISION, NOTICE, True), (DECISION, NOTICE.ljust(1024), True), (DECISION, NOTICE.ljust(1025), False),
    (DECISION, NOTICE + '\t', False), (DECISION, NOTICE + 'è', False), (DECISION, '', False),
    ('row-model-authorization-ingestion-decision', NOTICE, False),
])
def test_the_state_of_a_lot_reaches_only_onboarding_and_never_stops_the_decision(routes, route_id, value, kept):
    sent = decision(routes, route_id, value)
    assert sent.headers.get(b'x-ouf-lot-state') == (value.encode() if kept else None)


def test_a_state_sent_twice_is_refused_as_any_other_header(routes):
    with pytest.raises(lua.Denied, match='400'):
        decision(routes, DECISION, [NOTICE] * 2)


RUN = '390978ca-df5a-4662-8367-e8e45af9b093'
QUESTION = dict(contract='ouf.original-custody.v1', sourceId='csv-' + RUN, ingestionRunId=RUN)


def ask(routes, body=None, *, claims=None, headers=None, route=None, **options):
    route = route or routes[CUSTODY]
    token = dict(lua.workload(), azp=route['labels']['ouf-onboarding-workload'], tenant_id='tenant',
                 scope='ouf.udp.original-custody.read')
    token.update(claims or {})
    return gw.mediate(route, token, QUESTION if body is None else body, headers or {}, **options)


def test_onboarding_asks_whether_the_original_is_safe(routes):
    route, head = routes[CUSTODY], routes['row-model-udp-lot-head-onboarding']
    path = '/api/internal/v1/lake/original-custody'
    everywhere = [{k: v for k, v in r.items() if k != 'host'} for r in routes.values()]
    assert sum(covers(r, 'POST', path) for r in everywhere) == 1
    assert not any(covers(r, method, path) for r in everywhere for method in ('GET', 'PUT', 'PATCH', 'DELETE', 'HEAD'))
    assert head['upstream']['timeout']['read'] == 35
    expected = {**head['upstream'], 'timeout': {**head['upstream']['timeout'], 'read': 30}}
    assert (route['host'], route['upstream']) == (head['host'], expected)
    plugins = route['plugins']
    assert plugins['openid-connect']['required_scopes'] == ['ouf.udp.original-custody.read']
    assert plugins['limit-count']['key'] == CUSTODY
    assert plugins['client-control']['max_body_size'] == plugins['request-validation']['max_req_body_size'] == 4096
    assert plugins['response-rewrite']['headers']['set']['Cache-Control'] == 'no-store'
    sent = ask(routes, headers={'X-OUF-Tenant-ID': 'forged', 'Cookie': 'a=b'})
    assert json.loads(sent.body) == QUESTION
    assert sent.headers[b'x-ouf-source-binding'] == b'OWNER'
    assert not {b'x-ouf-tenant-id', b'cookie'} & set(sent.headers)


def test_custody_admits_only_onboarding_and_only_the_closed_question(routes):
    labels = routes[CUSTODY]['labels']
    wrong = [dict(claims=claims) for claims in (
        dict(azp=labels['ouf-ingestion-workload']), dict(azp=labels['ouf-udp-workload']), dict(azp=labels['ouf-mcp-workload']),
        dict(scope='ouf.udp.lot.onboarding.head.read'), dict(scope='ouf.udp.original-custody.read other'),
        dict(source_id=QUESTION['sourceId']), dict(tenant_id=None), dict(ouf_actor_type='HUMAN'), dict(exp=1), dict(aud='other'))]
    wrong += [dict(body=body) for body in (
        {}, dict(QUESTION, contract='ouf.original-custody.v2'), dict(QUESTION, ingestionRunId='x'), dict(QUESTION, sourceId='a b'),
        dict(QUESTION, sourceId=None), dict(QUESTION, extra=1), dict(QUESTION, tenant='tenant'))]
    wrong += [dict(mtls=False), dict(tls=False), dict(certificate='ingestion'), dict(headers={'Idempotency-Key': 'a'}),
              dict(uri='/api/internal/v1/lake/original-custody?a=1'), dict(uri='/api/internal/v1/lake/original-custody/'),
              dict(raw=json.dumps(QUESTION).encode().ljust(4097)), dict(raw=b'{"contract":"x",' + json.dumps(QUESTION).encode()[1:])]
    for options in wrong:
        with pytest.raises(lua.Denied):
            ask(routes, **options)
    # A fetch scope equal to this one would let the same token open both routes.
    clash = json.loads(json.dumps(routes[CUSTODY]))
    clash['labels']['ouf-fetch-scope'] = 'ouf.udp.original-custody.read'
    with pytest.raises(lua.Denied, match='503'):
        ask(routes, route=clash)
