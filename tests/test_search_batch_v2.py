"""D-187 shared examples and release compatibility."""
import base64
import hashlib
import json
import os
import random
from copy import deepcopy
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

from tests import test_csv_discovery_gateway as csv
from tests.release_bundle_fixture import historical_ths_bundle
from tests.test_semantic_search_release import send, Denied, dispatch_body
from tools import analysis_batch_protocol as protocol
from tools.apisix_request_schema import apisix_dialect
from tools.mcp_dispatch_contract import column_contract
from tools.gateway_release_bundle import generate

ARGS = ('1' * 40, '.github/workflows/ci.yml', '11')
CSV = dict(include_analysis_batch_start=True, include_row_model=True, include_row_model_v2=True)
VECTORS = json.loads(Path(__file__).with_name('fixtures').joinpath('semantic-search-batch-v2.json').read_bytes())
REQUEST, RESPONSE = VECTORS['request'], VECTORS['response']
SEARCH = 'semantic.search.batch'


def test_examples():
    protocol.table_arguments(SEARCH, REQUEST, None, {}, column_meaning=True)
    protocol.batch_response(REQUEST, json.dumps(RESPONSE).encode(), 262144)


@pytest.mark.parametrize('profile,expected', enumerate([
    'fc67cfbe5035c767b5148688beee8fe7d73c7e3e7dd3d4ba58cf8ae2cdc8eead',
    '85570789d8d326040da89bd7662ba2198695bc8bea1cd644c8a2fd284cc436a6',
    'a82484b76d3b7a2ea38c62d5e075d0b9aa5fa0f12329f25b702b10a988fe59b9',
    '9e5186d78829dfe22c71c02721cdc0d7356e5891765675d4b094221e66020a5f',
]))
def test_disabled_bytes(tmp_path, profile, expected):
    options = dict(CSV, include_row_model_exchange=True, codelist_v2=profile == 2,
                   codelist_v3=profile == 3) if profile else {}
    generate(tmp_path, *ARGS, **options)
    files = historical_ths_bundle(tmp_path)
    assert hashlib.sha256(b''.join(files[name] for name in sorted(files))).hexdigest() == expected


@pytest.fixture(scope='module')
def enabled(tmp_path_factory):
    path = tmp_path_factory.mktemp('columns')
    generate(path, *ARGS, **CSV, column_meaning=True, csv_reader_proofs=True)
    return csv.gw.resolve_routes(path, ARGS, v2=True, exchange=False)


@pytest.fixture(scope='module')
def route(enabled):
    return enabled['mcp-semantic-search-batch']


def changed(source, key, value):
    doc = deepcopy(source)
    parts = key.split('.')
    target = doc
    for part in parts[:-1]:
        target = target[int(part) if part.isdigit() else part]
    target[parts[-1]] = value
    return doc


def schema(route):
    return route['plugins']['request-validation']['body_schema']


def invoke(route, args, raw, expected, limit=262144, status=200, *, connected=True, profile=None, delay=None,
           code='SEM_BATCH_REQUEST_FAILED', expected_delay=None, missing_reader=False, length=None):
    body = dict(dispatch_body(schema(route), args), MaxResultBytes=limit)
    Draft202012Validator(schema(route)).validate(body)
    calls, connections, responses = [], [], []

    def setup(engine):
        lua = engine.lua
        if profile:
            engine.headers.update(profile)
        def table(**values):
            return lua.table_from({k.encode(): v for k, v in values.items()})

        codec = engine.modules[b'cjson.safe']
        encode = codec[b'encode']
        ngx = lua.globals()[b'ngx']
        ngx[b'parse_http_time'] = lambda value: ngx[b'time']() + 7200 if value == b'Thu, 01 Jan 1970 02:16:40 GMT' else None
        ngx[b'print'] = lambda data: setattr(engine, 'response_body', data)

        def check(source, doc):
            return Draft202012Validator(json.loads(encode(source))).is_valid(json.loads(encode(doc)))

        def request(_, req):
            calls.append(req[b'body'])
            assert req[b'body'] == engine.body
            forwarded = json.loads(engine.body)
            if 'rowCount' not in args:
                assert forwarded.pop('verification') == 'PROFILE_VERIFIED'
            assert forwarded == body
            assert not any(key.lower().startswith(b'x-ouf-csv-') for key in req[b'headers'])
            signed = req[b'headers'][b'X-OUF-Semantic-Read-Receipt']
            payload = signed.split(b'.')[0]
            assert json.loads(base64.urlsafe_b64decode(payload + b'==='))['bodyHash'] == hashlib.sha256(engine.body).hexdigest()
            chunks = iter([raw[:100], raw[100:], None])
            responses.append(ngx[b'header'])
            return table(status=status, headers=lua.table_from({b'Retry-After': delay, b'Content-Length': length}),
                         body_reader=None if missing_reader else lambda n: next(chunks))

        engine.modules[b'apisix.core'][b'schema'] = table(check=check)
        getenv = lua.globals()[b'os'][b'getenv']
        client_env = {b'OUF_CODELIST_CLIENT_CERT': b'cert', b'OUF_CODELIST_CLIENT_KEY': b'key'}
        lua.globals()[b'os'][b'getenv'] = lambda name: client_env.get(name) or getenv(name)

        def connect(_, opts):
            assert not connections
            connections.append(opts)
            assert opts[b'scheme'] == route['upstream']['scheme'].encode()
            if opts[b'scheme'] == b'https':
                assert (opts[b'ssl_cert'], opts[b'ssl_key']) == (b'cert', b'key')
                assert opts[b'ssl_verify'] is True
                assert opts[b'ssl_server_name'] == opts[b'host'] == route['upstream']['nodes'][0]['host'].encode()
            return connected

        client = table(connect=connect, set_timeouts=lambda *_: None,
                           close=lambda *_: None, request=request)
        engine.modules[b'resty.http'] = table(new=lambda: client)

    with pytest.raises(Denied, match=str(expected)) as error:
        send(route, body, setup=setup)
    assert len(calls) == ((status == 403 or expected not in (400, 403)) and connected)
    if 'rowCount' not in args and expected in (403, 503):
        assert not connections
    if expected == 200:
        assert error.value.response_body == raw
    if expected == 502 and status != 502:
        assert json.loads(error.value.response_body)['code'] == protocol.INVALID_BATCH
    if delay or expected_delay:
        assert responses[0][b'Retry-After'] == (expected_delay or delay)
    if status >= 400 and expected == status:
        assert json.loads(error.value.response_body) == {'code': code}


@pytest.mark.parametrize('status,code', [
    (422, 'SEM_BATCH_RESULT_TOO_LARGE'), (413, 'SEM_BATCH_REQUEST_TOO_LARGE'),
    (403, 'SEM_READ_RECEIPT_OR_POLICY_DENIED'),
    (429, 'SEM_BATCH_RATE_LIMITED'), (409, 'SEM_BATCH_CATALOG_CHANGED'),
    (409, 'CATALOG_CHANGED'), (409, 'SEM_ASSESS_BINDING_STALE'), (404, 'SEMANTIC_REFERENCE_NOT_FOUND'),
])
def test_closed_diagnostic(route, status, code):
    raw = json.dumps(dict(code=code, detail='private')).encode()
    invoke(route, REQUEST, raw, status, status=status, code=code)
    invoke(route, REQUEST, raw, 503, status=503)


def test_catalog_and_untrusted_errors(route):
    invoke(route, REQUEST, b'', 409, status=409, code='SEM_BATCH_CATALOG_CHANGED')
    for raw in (b'{"code":"private"}', b'{"code":"SEM_BATCH_RESPONSE_INVALID"}',
                b'{"code":"private","code":"SEM_BATCH_RESULT_TOO_LARGE"}'):
        invoke(route, REQUEST, raw, 422, status=422)


def test_wait_response(route):
    for delay, expected in [(b'Thu, 01 Jan 1970 02:16:40 GMT', b'7200'), (b'invalid', b'5')]:
        invoke(route, REQUEST, b'{}', 503, status=503, delay=delay, expected_delay=expected)
    invoke(route, REQUEST, b'', 504, status=504, delay=b'137', missing_reader=True)
    for status in (408, 425, 429, 500, 502, 503, 504, 599):
        invoke(route, REQUEST, b'{}', 503 if status == 408 else status, status=status, delay=b'137')


def test_verified_https(route):
    secure = deepcopy(route)
    secure['upstream']['scheme'] = 'https'
    invoke(secure, REQUEST, json.dumps(RESPONSE).encode(), 200)
    invoke(secure, REQUEST, b'', 503, connected=False)


PREFIX = 'intents.0.summary.'
READERS = PREFIX + 'readers.'
HIT = 'results.0.hits.0.'
BAD_SCHEMA = [
    ('contract', 'unknown'), ('rowCount', 10001), ('extra', 1), ('values', []), ('intents.0.sampleValues', []), (PREFIX + 'values', []),
    (PREFIX + 'frequencies', {}), (READERS + 'min', 1), ('intents.0.summary', None),
    ('intents.0.intentId', 'c2\n'), ('intents.0.intent', 'a'*257), ('intents.0.requestedArtifactType', 'CLASS'),
    ('limitPerIntent', 6), ('limitPerIntent', 0), ('maxDepth', 4), ('rowCount', 2**53),
    ('rowClassRef', 'relative'), ('rowClassRef', 'urn:'+'a'*509), ('publicationSetId', 'bad'),
    ('intents', REQUEST['intents']*5), ('intents.0.preferredLanguages', ['it', 'it']),
    (READERS + 'blankCount', 10001), (PREFIX + 'dataType', 'FLOAT'),
]
BAD_COUNTS = [
    ('intents.1.intentId', 'c2'), ('intents.0.preferredLanguages', ['it', 'IT']),
    (PREFIX + 'nullCount', 1), ('intents.1.summary.distinctCount', 101),
    (READERS + 'INTEGER_V1.validCount', 1), (READERS + 'DATE_ISO_V1.invalidCount', 99),
    (READERS + 'INTEGER_V1.leadingZeroCount', 1),
]
BAD_RESULT_SCHEMA = [
    ('contract', 'unknown'), ('ruleVersion', 'other'), ('extra', 1), ('results.0.state', 'NONE'),
    ('results.0.state', 'INCOMPLETE'), ('results.0.hits', []), ('results.1.hits', {}),
    (HIT+'score', 13001), (HIT+'label', 'x'*91),
    (HIT+'reader', 'OTHER'), (HIT+'sampleValues', []), (HIT+'reasons', ['OTHER']),
    (HIT+'reasons', ['CLASS_LABEL']*2), (HIT+'path', ['urn:a', 'urn:a', RESPONSE['results'][0]['hits'][0]['semanticId']]),
]


# These pass the schema and fail only against the request or the other hits.
BAD_BINDING = [
    ('results.0.hits', RESPONSE['results'][0]['hits']*2), ('results.0.intentId', 'c3'),
    ('results', RESPONSE['results'][::-1]), ('results', RESPONSE['results'][:1]),
    ('publicationSetId', 'abcdef12-1234-4234-8234-123456789abc'),
    (HIT+'path', ['urn:different']),
]
BAD_RESULT = BAD_RESULT_SCHEMA + BAD_BINDING


def test_gate_and_dispatch(tmp_path, route):
    with pytest.raises(ValueError, match='row-model-v2'):
        generate(tmp_path, *ARGS, column_meaning=True)
    with pytest.raises(protocol.Denied):
        protocol.table_arguments(SEARCH, REQUEST, None, {})
    validator = Draft202012Validator(schema(route))
    for args in (REQUEST, csv.BATCH):
        validator.validate(dispatch_body(schema(route), args))
        protocol.table_arguments(SEARCH, args, None, {}, column_meaning=True)
    send(route, dispatch_body(schema(route), csv.BATCH))
    for change in (dict(actor='AI_AGENT'), dict(scope='ouf.semantic.search.batch')):
        with pytest.raises(Denied, match='403'):
            send(route, dispatch_body(schema(route), REQUEST), **change)
    for key, value in BAD_SCHEMA + BAD_COUNTS:
        args = changed(REQUEST, key, value)
        with pytest.raises(protocol.Denied):
            protocol.table_arguments(SEARCH, args, None, {}, column_meaning=True)
        if (key, value) in BAD_SCHEMA:
            assert not validator.is_valid(dispatch_body(schema(route), args)), key
        else:
            invoke(route, args, b'', 400)


def generated_requests():
    rng = random.Random(775)
    for i in rng.sample(range(len(REQUEST['intents'])), len(REQUEST['intents'])):
        yield changed(REQUEST, f'intents.{i}.extra', True)


def test_generated_requests(route):
    for args in generated_requests():
        with pytest.raises(ValidationError):
            invoke(route, args, json.dumps(RESPONSE).encode(), 200)


def test_generated_results(route):
    for doc in generated_results():
        invoke(route, REQUEST, json.dumps(doc).encode(), 502)


def generated_results():
    rng = random.Random(775)
    for i in range(len(RESPONSE['results'])):
        for key in rng.sample(['state', 'intentId', 'hits'], 3):
            doc = deepcopy(RESPONSE)
            del doc['results'][i][key]
            yield doc


def test_short_columns(route):
    invoke(route, REQUEST, b'{', 503, length=b'2', expected_delay=b'5')
    invoke(route, REQUEST, b'{', 502, length=b'1')


def test_results(route):
    raw = json.dumps(RESPONSE).encode()
    invoke(route, REQUEST, raw, 200)
    invoke(route, REQUEST, b'{}', 503, status=503)
    second = deepcopy(RESPONSE)
    hits = second['results'][0]['hits']
    hits.append(dict(hits[0], path=hits[0]['path'][1:], score=8999))
    second['results'][0].update(state='INCOMPLETE', complete=False)
    two = json.dumps(second).encode()
    protocol.batch_response(REQUEST, two, 262144)
    invoke(route, REQUEST, two, 200)
    invalid = [(REQUEST, json.dumps(changed(RESPONSE, k, v)).encode(), 262144) for k, v in BAD_RESULT]
    invalid.extend([(REQUEST, b'{', 262144), (REQUEST, raw, len(raw)-1),
                    (REQUEST, raw + b' '*262144, 262144),
                    (dict(REQUEST, limitPerIntent=1), two, 262144),
                    (dict(REQUEST, maxDepth=1), raw, 262144),
                    (REQUEST, json.dumps(changed(second, HIT+'score', 8998)).encode(), 262144)])
    for args, data, limit in invalid:
        with pytest.raises(protocol.Denied) as error:
            protocol.batch_response(args, data, limit)
        assert error.value.status == 502
        invoke(route, args, data, 502, limit)


@pytest.mark.parametrize('status,raw,expected', [
    (422, b'{"code":"SEM_BATCH_RESULT_TOO_LARGE","detail":"private"}', 'SEM_BATCH_RESULT_TOO_LARGE'),
    (403, b'{"code":"SEM_READ_RECEIPT_OR_POLICY_DENIED","detail":"private"}', 'SEM_READ_RECEIPT_OR_POLICY_DENIED'),
    (403, b'{"code":"SEM_DISCOVERY_RECEIPT_OR_POLICY_DENIED"}', 'SEMANTIC_REQUEST_FAILED'),
    (409, b'{"code":"SEM_READ_RECEIPT_OR_POLICY_DENIED"}', 'SEMANTIC_REQUEST_FAILED'),
    (409, b'', 'SEM_BATCH_CATALOG_CHANGED'),
    (429, b'{"code":"SEM_BATCH_RATE_LIMITED"}', 'SEM_BATCH_RATE_LIMITED'),
])
def test_mandate_diagnostic(enabled, status, raw, expected):
    peers = csv.Peers()
    peers.start((None, enabled))
    peers.settings.column_meaning = True
    peers.send = lambda *args, **kwargs: (status, raw, {})
    assert peers.dispatch(SEARCH, REQUEST, status) == {'code': expected}


@pytest.mark.parametrize('operation,args,context', [
    (csv.ASSESS, csv.ARGS, dict(tableContext=csv.CONTEXT)), (csv.CLASS, csv.CLASSES, {}),
])
@pytest.mark.parametrize('status,code', [
    (403, 'SEM_DISCOVERY_RECEIPT_OR_POLICY_DENIED'),
    (409, 'SEM_DISCOVERY_RECEIPT_OR_POLICY_DENIED'),
    (403, 'SEM_READ_RECEIPT_OR_POLICY_DENIED'),
])
def test_discovery_diagnostic(enabled, operation, args, context, status, code):
    peers = csv.Peers()
    peers.start((None, enabled))
    peers.send = lambda *a, **kw: (status, json.dumps(dict(code=code, detail='private')).encode(), {})
    expected = code if status == 403 and code.startswith('SEM_DISCOVERY_') else 'SEMANTIC_REQUEST_FAILED'
    assert peers.dispatch(operation, args, status, **context) == {'code': expected}


def test_rate_limit_transport(enabled):
    from tests.test_analysis_batch_v3 import transport
    peers = csv.Peers()
    peers.start((None, enabled))
    peers.settings.column_meaning = True
    endpoint, connection = transport(status=429, data=b'{"code":"SEM_BATCH_RATE_LIMITED"}')
    peers.send = endpoint.send
    assert peers.dispatch(SEARCH, REQUEST, 429) == {'code': 'SEM_BATCH_RATE_LIMITED'}
    connection.getresponse.return_value.read.assert_not_called()


def test_mandate(enabled):
    peers = csv.Peers()
    peers.start((None, enabled))
    peers.dispatch(SEARCH, REQUEST, 400)
    peers.settings.column_meaning = True
    peers.expected_args = REQUEST
    peers.column_response = json.dumps(RESPONSE).encode()
    peers.outage = True
    peers.dispatch(SEARCH, REQUEST, 503)
    peers.now += 4 * 3600_000
    peers.restart()
    assert not peers.sent
    peers.outage = False
    assert peers.dispatch(SEARCH, REQUEST) == RESPONSE
    peers.column_response = b'{}'
    peers.dispatch(SEARCH, REQUEST, 502)
    peers.view['state'] = 'REVOKED'
    peers.restart()
    peers.dispatch(SEARCH, REQUEST, 403)
    assert len(peers.sent) == 2


def test_postgres_reader_counts():
    """Project only reader counts from the isolated V85 fixture."""
    dsn = os.getenv('OUF_TEST_READER_DSN')
    if not dsn:
        pytest.skip('requires isolated reader practice')
    import psycopg
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.read_only = True
        row = db.execute("""
            select r.transport, r.proof_hash, k.reader_pin_hash, k.document
            from ouf_onboarding.csv_reader_proofs r join ouf_onboarding.csv_pin k using (practice_id)
            where k.practice_id=%s and k.version=1
        """, (os.environ['OUF_TEST_READER_PRACTICE'],)).fetchone()
    assert row is not None
    transport, proof_hash, pin_hash, document = row
    proof, pin = json.loads(transport), json.loads(document)
    assert csv.v2.H(proof) == proof_hash == pin['typedColumns']['proofHash']
    assert csv.v2.H(pin) == pin_hash
    args = deepcopy(REQUEST)
    args['rowCount'] = proof['rowCount']
    for intent, column in zip(args['intents'], proof['columns'][:2], strict=True):
        readers = {key: column[key] for key in ('nonNullCount', 'blankCount', 'INTEGER_V1', 'DATE_ISO_V1')}
        # The first two columns of the shared CSV have distinct non-null entries.
        intent['summary'].update(readers=readers, nullCount=column['nullCount'],
                                 distinctCount=args['rowCount'] - column['nullCount'])
    protocol.table_arguments(SEARCH, args, None, {}, column_meaning=True)
    args['intents'][0]['summary']['readers']['blankCount'] += 1
    with pytest.raises(protocol.Denied):
        protocol.table_arguments(SEARCH, args, None, {}, column_meaning=True)


@pytest.mark.skipif(os.getenv('OUF_APISIX_LIVE_TEST') != '1', reason='requires APISIX image')
def test_apisix_batch_schemas(tmp_path, route):
    from tests.test_apisix_lua_schema_parity import evaluate

    output = apisix_dialect(column_contract()['outputSchema'], csv_local_key=True)
    schemas = {'request': schema(route), 'response': output}
    cases = [('request', dispatch_body(schema(route), args), True, 'ok') for args in (REQUEST, csv.BATCH)]
    cases.extend(('request', dispatch_body(schema(route), changed(REQUEST, k, v)), False, k)
                 for k, v in BAD_SCHEMA)
    cases.extend(('request', dispatch_body(schema(route), args), False, i)
                 for i, args in enumerate(generated_requests()))
    cases.append(('response', RESPONSE, True, 'ok'))
    cases.extend(('response', doc, False, i) for i, doc in enumerate(generated_results()))
    # Empty Lua tables need the array metatable check in the access hook.
    cases.extend(('response', changed(RESPONSE, k, v), False, k) for k, v in BAD_RESULT_SCHEMA
                 if not isinstance(v, dict))
    cases.extend(('response', changed(RESPONSE, k, v), True, k) for k, v in BAD_BINDING)
    for (_, _, expected, key), (_, verdict, error) in zip(cases, evaluate(tmp_path, schemas, cases), strict=True):
        assert (verdict == '1') == expected, (key, error)
