"""Private probes and D-219. Run the same validation hooks installed in each release."""
import hashlib
import json
from pathlib import Path
from copy import deepcopy

import pytest
from jsonschema import Draft202012Validator

from tests import test_codelist_exchange as exchange, test_codelist_dual as v2, test_codelist_triple as v3
from tests.test_codelist_exchange import routes
from tests.test_codelist_dual import dual
from tests.test_codelist_triple import triple
from tests.test_semantic_human_routes import routes as human_routes
from tools import release_family_codelist as family
from tests.test_search_batch_v2 import enabled
from tools.ths_browser import session_paths

VECTORS = Path(__file__).with_name('fixtures') / 'csv-chat-v1.json'
CASES = json.loads(VECTORS.read_bytes())['cases']


@pytest.mark.parametrize('fixture,cases', [('routes', exchange.CASES), ('dual', v2.CASES), ('triple', v3.CASES)])
@pytest.mark.parametrize('op,states', [
    ('READ', ['REVOKED', 'DELETED', 'SUPERSEDED', 'STALE_TARGET']),
    ('MANDATE', ['REVOKED', 'EXPIRED']),
])
def test_probe(request, fixture, cases, op, states):
    live = request.getfixturevalue(fixture)
    name = 'PROBE_' + op
    response = cases[name]['response']

    def send(doc):
        return exchange.invoke(live, name, cases=cases, response=dict(response, body=doc))[:3]

    assert send(response['body'])[0] == 200
    for status in states:
        terminal = dict(response['body'], contract=f'ouf.codelist.probe-{op.lower()}-terminal.v1',
                        healthy=False, status=status)
        assert send(terminal)[:2] == (200, exchange.wire(terminal))
    for key, value in dict(contract='other', status='CURRENT', healthy=True, authorized=False, fence=0,
                           pin=[], extra=1, operation='OTHER', dependency='OTHER', generation='other',
                           requestHash='sha256:' + '0'*64).items():
        code, raw, headers = send(dict(terminal, **{key: value}))
        assert code == 503 and headers[b'Retry-After'] == b'5' and b'other' not in raw, key


def test_human_routes():
    selected = {r['uri']: r for r in human_routes()}
    base = '/api/semantic/v1/proposal-commands/'
    assert base + 'adopt' not in selected
    for action, permission in {'create': 'propose', 'validate': 'review.prepare',
                               'review': 'approval.request', 'read': 'proposal.read'}.items():
        route = selected[base + action]
        assert route['methods'] == ['POST']
        assert route['plugins']['openid-connect']['required_scopes'] == ['ouf.semantic.' + permission]
    _, get, post = session_paths(csv=True)
    plan = 'onboarding/api/:id/term-plan'
    assert plan in get and {plan, plan + '/advance', plan + '/decision'} <= set(post)


def expand(value, index=None):
    if isinstance(value, dict):
        if value.get('repeat') == 512:
            items = [expand(value['item'], i) for i in range(512)]
            if value['kind'] == 'map':
                return {expand(value['key'], i): item for i, item in enumerate(items)}
            return items
        return {k: expand(v, index) for k, v in value.items()}
    if isinstance(value, list):
        return [expand(v, index) for v in value]
    if isinstance(value, str) and index is not None:
        return index if value == '$i' else value.replace('$i', str(index))
    return value


def test_owner_vectors():
    assert hashlib.sha256(VECTORS.read_bytes()).hexdigest() == '0b52b169b830d35ba83bc55179a49215439b4391276104b687e8a689c712da38'
    schema = family.reader_versions(family.load_exchange(family.PACKAGE_V3, family.MANIFEST_V3)[1])
    defs = family.exchange_chat(schema, True)
    from tools.csv_chat import proofs
    from tools.csv_version import CsvVersion
    legacy = family.exchange_chat(family.load_exchange()[1], False)
    assert len(CASES) == 24
    for case in CASES:
        doc = expand(case['expected'])
        key = {'PIN_CHAT': 'pinChatWithReaders' if 'typedColumns' in doc else 'pinChat',
               'SOURCE_CHAT': 'sourceWithReaders' if 'source' in doc else 'source',
               'PIN_SEMANTIC': 'pinCsvAnswer', 'ROW_READ': 'chat', 'source.onboarding.create': 'opened'}.get(case['route'])
        if key:
            Draft202012Validator({'$defs': defs, **defs[key]}).validate(doc)
        elif case['route'] == 'READER_PROOFS':
            Draft202012Validator(proofs(doc['contract'])).validate(doc)
        elif case['route'] in ('CODELIST_SUMMARIES', 'CODELIST_ABSTAIN'):
            for summary in doc if isinstance(doc, list) else doc['codelists']:
                graph = legacy if summary['contract'].endswith('.v1') else defs
                Draft202012Validator({'$defs': graph, **graph['summary']}).validate(summary)
        elif case['route'] == 'DESTINATIONS':
            version = CsvVersion(10000, 1, True, True, True)
            for item in doc:
                Draft202012Validator(version.schema('destination')['oneOf'][1]).validate(item['destination'])
        else:
            assert case['route'] == 'source.onboarding.read'
            resume = defs['opened']['oneOf'][1]['properties']['resume']
            Draft202012Validator({'$defs': defs, **resume}).validate(doc['resume'])
            assert doc['resume']['arguments']['onboardingVersionId'] == doc['practiceRef']


def test_mandate_binding(enabled):
    from tests import test_csv_discovery_gateway as csv, test_search_batch_v2 as batch
    from tests.test_execute_delegation import human
    from tools.analysis_batch_protocol import sign_binding

    peers = csv.Peers()
    peers.start((None, enabled))
    peers.settings.column_meaning = True
    args = deepcopy(batch.REQUEST)
    del args['rowCount']
    for intent in args['intents']:
        intent['summary'] = dict(dataType='STRING')
    peers.expected_args = args
    peers.column_response = json.dumps(batch.RESPONSE).encode()
    practice = csv.gw.uid()
    pin = dict(issuer=csv.gw.ISSUER, workload=csv.gw.MCP, audience=csv.gw.AUDIENCE, subject=human()['sub'],
               tenant=csv.TENANT, assetId=peers.plan['assetId'], unitProfileRef=csv.UNIT, batchId=csv.gw.BATCH,
               practiceRef=practice, publicationSetId=args['publicationSetId'], iat=1000, exp=1030)

    def send(status, **changes):
        proof = sign_binding(peers.settings.owner_keys['read'], 'ouf-csv-profile-binding-v1', dict(pin, **changes))
        return peers.dispatch(batch.SEARCH, args, status, profileBinding=proof, practiceRef=practice)

    peers.dispatch(batch.SEARCH, args, 400, verification='PROFILE_VERIFIED')
    peers.dispatch(batch.SEARCH, args, 503)
    for key in ('assetId', 'tenant', 'subject', 'practiceRef', 'batchId', 'publicationSetId', 'unitProfileRef'):
        send(403, **{key: 'other'})
    send(503, exp=999, iat=980)
    assert not peers.sent
    assert send(200) == batch.RESPONSE
    peers.view['state'] = 'REVOKED'
    send(403)
    assert len(peers.sent) == 1


@pytest.fixture(scope='module')
def readers(tmp_path_factory):
    from tests.test_csv_reader_proofs_v2 import exchange_release
    return exchange_release(tmp_path_factory.mktemp('typed-exchange'), codelist_v3=True, csv_reader_proofs=True, column_meaning=True)


def test_private_pin_and_targets(readers):
    triple = readers
    doc = CASES[5]['expected']
    case = v3.CASES['PIN_CSV_MIXED']
    selector = dict(case['request']['query'], practiceRef=doc['pin']['practiceRef'],
                    profileId=doc['pin']['unitProfileRef']['profileId'])
    def send(answer):
        return exchange.invoke(triple, 'PIN_CSV_MIXED', cases=v3.CASES,
                               request=dict(case['request'], query=selector),
                               token={'tenant_id': doc['pin']['tenant']},
                               response=dict(case['response'], body=answer))[:2]

    assert send(doc) == (200, exchange.wire(doc))
    for key in ('assetId', 'practiceRef', 'profileHash', 'generation'):
        altered = deepcopy(doc)
        altered['csvPin'][key] = v3.CASES['PIN_CHAT_MIXED']['response']['body'][key]
        assert send(altered)[0] >= 400, key

    summary = deepcopy(v3.CASES['SUMMARY']['response'])
    body = summary['body']
    column = dict(ordinal=1, revisionId=exchange.gw.uid(), semanticId='urn:test:property', semanticVersion='1.0.0')
    targets = dict(contract='ouf.csv.meaning-targets.v1', requestId=exchange.gw.uid(),
                   originRevision=body['revision'], originBasisHash=body['basisHash'][7:],
                   publicationSetId=exchange.gw.uid(), columns=[column])
    def read(**changes):
        body['meaningTargets'] = dict(targets, **changes)
        return exchange.invoke(triple, 'SUMMARY', cases=v3.CASES, response=summary)[:2]

    assert read() == (200, exchange.wire(body))
    for change in (dict(columns=[]), dict(columns=[column, dict(column, semanticVersion='2')]),
                   dict(columns=[dict(column, values=[])]), dict(originRevision=0),
                   dict(originBasisHash='0'*64), dict(count=1), dict(requestId='other')):
        assert read(**change)[0] == 502


def test_human_credentials_and_headers():
    from tests.test_execute_delegation import Engine, Denied, human, workload
    route = next(r for r in human_routes() if r['uri'].endswith('/proposal-commands/create'))
    def send(claims, key=b'csv1:example:C', body=None):
        engine = Engine(claims, {'X-OUF-Semantic-Proposal-Receipt': 'untrusted', 'X-OUF-Delegation': 'untrusted',
                                 'X-OUF-Principal-ID': 'untrusted'}, body or {'artifactType': 'PROPERTY'}, uri=route['uri'])
        engine.headers[b'idempotency-key'] = key
        before = engine.body
        exchange.gw.execute(engine, route, ('serverless-pre-function', 'serverless-post-function'))
        assert engine.body == before and engine.headers[b'idempotency-key'] == key
        assert b'authorization' in engine.headers and not any(k.startswith(b'x-ouf-') for k in engine.headers)
    claims = dict(human(), azp='ths')
    route['labels'].pop('ouf-ths-client-id', None)
    with pytest.raises(Denied, match='403'):
        send(claims)
    route['labels']['ouf-ths-client-id'] = claims['azp']
    send(claims)
    for client in (human(), workload(), dict(claims, client_id='other'),
                   dict(claims, azp=route['labels']['ouf-mcp-workload'])):
        with pytest.raises(Denied, match='403'):
            send(client)
    for key in (b'', b'a,b', b'x'*129, b'one two'):
        with pytest.raises(Denied, match='400'):
            send(claims, key)
    with pytest.raises(Denied, match='400'):
        send(claims, body={'Arguments': {}})


def test_profile_issuer(readers):
    from tools.analysis_batch_protocol import verify_binding
    name = 'PIN_CHAT_MIXED'
    case = v3.CASES[name]
    code, _, headers, *_ = exchange.invoke(readers, name, cases=v3.CASES)
    assert code == 200
    pin = case['response']['body']
    proof = headers[b'X-OUF-CSV-Profile-Binding']
    value = verify_binding(proof.decode(), b'56' * 32, 'ouf-csv-profile-binding-v1', 'invalid')
    assert value['practiceRef'] == pin['practiceRef'] and value['profileHash'] == pin['profileHash']
    assert value['batchId'] == case['request']['query']['batchId'] and value['exp'] - value['iat'] <= 30
    bad = dict(case['response'], body=dict(pin, practiceRef=exchange.gw.uid()))
    code, _, headers, *_ = exchange.invoke(readers, name, cases=v3.CASES, response=bad)
    assert code >= 400 and b'X-OUF-CSV-Profile-Binding' not in headers


@pytest.mark.parametrize('name', ['PROBE_SNAPSHOT', 'PROBE_RECHECK', 'READY_FIRST_LOT', 'READY_VERIFY'])
def test_unrecognized_probe(routes, name):
    response = deepcopy(exchange.CASES[name]['response'])
    if name.startswith('READY'):
        response['headers'].pop('OUF-Ready-Epoch')
    else:
        response['body'].update(contract='ouf.codelist.probe-read-terminal.v1', healthy=False, status='REVOKED')
    code, raw, headers, *_ = exchange.invoke(routes, name, response=response)
    assert (code, raw, headers[b'Retry-After']) == (503, b'', b'5')
    response['headers']['Retry-After'] = '127'
    code, raw, headers, *_ = exchange.invoke(routes, name, response=response)
    assert (code, raw, headers[b'Retry-After']) == (503, b'', b'127')


def test_plan_session():
    from lupa import LuaRuntime
    from tools.ths_browser import session_guard
    lua = LuaRuntime()
    lua.execute("""
        ngx={var={},exit=function(code) return code end,
             req={get_headers=function() return headers end,clear_header=function(k) headers[k]=nil end}}
    """)

    def visit(method='POST', suffix='', query='', cookie=True, csrf=True, csv=True):
        g = lua.globals()
        g.headers = lua.table_from({'authorization': 'caller', 'x-ouf-delegation': 'caller'})
        if cookie:
            g.headers.cookie = 'session'
        if csrf:
            g.headers['x-csrf-token'] = 'csrf'
        uri = '/trusted-human/onboarding/api/' + exchange.gw.uid() + '/term-plan' + suffix
        g.ngx.var.uri, g.ngx.var.request_method, g.ngx.var.request_uri = uri, method, uri + query
        code = lua.execute(session_guard(csv=csv))()
        assert g.headers.authorization is None and g.headers['x-ouf-delegation'] is None
        return code

    assert visit('GET', csrf=False) is None
    assert visit('GET', cookie=False) == 401
    assert visit('GET', '/advance') == visit('GET', '/decision') == 404
    assert visit(csv=False) == visit(suffix='/adopt') == 404
    for suffix in ('', '/advance', '/decision'):
        assert visit(suffix=suffix) is None
        assert visit(suffix=suffix, query='?actor=caller') == 400
        assert visit(suffix=suffix, cookie=False) == 401
        assert visit(suffix=suffix, csrf=False) == 403


def test_verified_pin_to_reduced_batch(readers):
    from tests import test_search_batch_v2 as batch
    from tests.test_execute_delegation import human
    caller = human()
    name = 'PIN_CHAT_MIXED'
    response = deepcopy(v3.CASES[name]['response'])
    pin = response['body']
    pin['tenant'] = caller['tenant_id']
    pin['catalog']['publicationSetId'] = batch.REQUEST['publicationSetId']
    code, _, headers, *_ = exchange.invoke(readers, name, cases=v3.CASES, response=response,
                                           token={'tenant_id': pin['tenant']}, subject=caller['sub'])
    assert code == 200
    relay = {b'x-ouf-csv-profile-binding': headers[b'X-OUF-CSV-Profile-Binding'],
             b'x-ouf-csv-practice-ref': pin['practiceRef'].encode(),
             b'x-ouf-csv-profile-hash': pin['profileHash'].encode()}
    args = deepcopy(batch.REQUEST)
    del args['rowCount']
    for intent in args['intents']:
        intent['summary'] = dict(dataType='STRING')
    route = readers['mcp-semantic-search-batch']
    raw = json.dumps(batch.RESPONSE).encode()
    batch.invoke(route, args, raw, 200, profile=relay)
    relay[b'x-ouf-csv-practice-ref'] = exchange.gw.uid().encode()
    batch.invoke(route, args, raw, 403, profile=relay)
