"""Run the generated route guards on the private CSV version messages."""
import base64
import hashlib
import hmac
import json
import random
from copy import deepcopy
from pathlib import Path

import pytest

from tests import test_large_files as large
from tests import test_row_model_gateway as gw
from tests.test_execute_delegation import Denied, human, workload


PACKAGE = Path(__file__).resolve().parents[1] / 'contracts/ouf.csv-version.v1'
EXAMPLES = [json.loads(path.read_bytes()) for path in sorted(PACKAGE.glob('0*.json'))]
NEW, REPLACE, KEPT, LINKED, RENAMED = EXAMPLES
OPS = ('start', 'group', 'resume', 'finish', 'lookup', 'differences', 'lists')


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    return large.resolved(tmp_path_factory, csv_version=True, csv_max_rows=100000, publishedData=True,
                          csv_local_key=True)


FIXTURES = Path(__file__).parent / 'fixtures/d245'
PAGE_BYTES = (FIXTURES / 'b-differences-request.json').read_bytes()
SELECTOR = json.loads(PAGE_BYTES)
PAGE = json.loads((FIXTURES / 'b-differences-page.json').read_bytes())
RECEIPT = json.loads((FIXTURES / 'b-receipt.json').read_bytes())
DELEGATION = 'X-OUF-Onboarding-Delegation'
OWNER_HEADER = 'X-OUF-UDP-Csv-Differences-Receipt'
DIFF = 'row-model-csv-version-differences'


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def signed(payload, domain='ouf-onboarding-human-delegation-v1.', key=gw.lua.KEY):
    part = encode(payload if isinstance(payload, bytes) else json.dumps(payload).encode())
    return part + '.' + encode(hmac.digest(key.encode(), (domain + part).encode(), 'sha256'))


def delegation(route, raw, now=1000):
    doc = json.loads(raw)
    oidc = route['plugins']['openid-connect']
    binding = dict(RECEIPT['binding'], comparisonRef=doc['comparisonRef'], comparisonHash=doc['comparisonHash'])
    return dict(RECEIPT, purpose='onboarding-human-delegation', tenant='test', iat=now, exp=now+30,
                issuer=oidc['claim_validator']['issuer']['valid_issuers'][0], audience=oidc['client_id'],
                workload=route['labels']['ouf-onboarding-workload'], binding=binding,
                bodyHash=hashlib.sha256(raw).hexdigest(),
                requestHash=hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()).hexdigest())


def check_receipt(token, proof):
    part, _ = token.split('.')
    raw = base64.urlsafe_b64decode(part + '==')
    assert token == signed(raw, 'ouf-udp-csv-differences-owner-v1.', gw.OWNER_KEY)
    receipt = json.loads(raw)
    assert receipt == dict(proof, purpose=RECEIPT['purpose'], iat=receipt['iat'])
    assert proof['iat'] <= receipt['iat'] < receipt['exp'] <= proof['exp']


def send(route, doc, *, headers=None, role='onboarding', claims=None, **options):
    labels = route['labels']
    token = dict(workload(), tenant_id='test', azp=labels['ouf-' + role + '-workload'],
                 scope=labels['ouf-capability'])
    token.update(claims or {})
    if route['id'].startswith('row-model-csv-version-'):
        route = deepcopy(route)
        route['plugins']['serverless-post-function']['functions'].pop()  # run separately with a synthetic owner
    if headers is None and route['id'] == DIFF:
        headers = {DELEGATION: signed(delegation(route, json.dumps(doc).encode()))}
    return gw.mediate(route, token, doc, headers or {}, **options)


CHOICE = 'c' * 64
DESTINATION = dict(mode='REPLACE', sourceId='csv-' + gw.uid(), basePracticeRef=gw.uid(), basePublicationRef='bundle:1:sha256:' + 'b' * 64)


def plan_start(routes, *, unit='table:0', **choice):
    profile = dict(profileId=gw.uid(), profileVersion=1, unitRef=unit, schemaHash='sha256:' + 'a' * 64)
    plan = dict(mode='BATCH_V1', unitProfileRef=profile, assetId=gw.uid(), commandKey=gw.uid(),
                tableDiscoveryVersion=1, **choice)
    claims = dict(human(), scope='ouf.managed-source.preview ouf.semantic.discovery', auth_time=970, tenant_id='test')
    return gw.sign({True: routes}, plan, claims=claims)


@pytest.mark.parametrize('choice', [{}, dict(csvChoice=CHOICE), dict(destination=DESTINATION)])
def test_the_answer_on_the_list_enters(routes, choice):
    assert plan_start(routes, **choice)


@pytest.mark.parametrize('choice', [
    dict(csvChoice=CHOICE, destination=DESTINATION), dict(csvChoice='C' * 64), dict(csvChoice='c' * 63),
    dict(csvChoice=1), dict(destination='REPLACE'), dict(destination=dict(DESTINATION, mode='NEW')),
    dict(destination=dict(DESTINATION, extra=True)), dict(destination=dict(DESTINATION, sourceId='suap')),
    dict(destination=dict(DESTINATION, basePublicationRef='a b')),
    dict(destination={k: v for k, v in DESTINATION.items() if k != 'basePracticeRef'}),
    dict(csvChoice=CHOICE, unit='sheet:0'),
])
def test_a_malformed_answer_on_the_list_is_refused(routes, choice):
    with pytest.raises(Denied):
        plan_start(routes, **choice)


def test_the_answer_on_the_list_needs_its_switch(tmp_path_factory):
    plain = large.resolved(tmp_path_factory, csv_version=False, csv_max_rows=100000, publishedData=True, csv_local_key=True)
    assert plan_start(plain)
    for choice in (dict(csvChoice=CHOICE), dict(destination=DESTINATION)):
        with pytest.raises(Denied):
            plan_start(plain, **choice)


@pytest.mark.parametrize('op', OPS)
def test_private(routes, op):
    route = routes['row-model-csv-version-' + op]
    role = 'ingestion' if op == 'lists' else 'onboarding'
    assert route['uri'] == '/api/internal/v1/udp/csv-version/' + op
    assert route['methods'] == ['POST']
    pins = json.loads((PACKAGE / 'impronte.json').read_bytes())
    assert 'sha256:' + route['labels']['ouf-csv-version-sha256'] == pins['ouf.csv-version.v1.schema.json']
    assert route['plugins']['openid-connect']['required_scopes'] == [
        'udp.candidate.write' if op == 'lists' else 'ouf.udp.mapping.check']
    for case in EXAMPLES:
        doc = case['groups'][0] if op == 'group' else case[op]
        sent = send(route, doc, role=role)
        assert json.loads(sent.body) == doc
        assert sent.headers[b'x-ouf-source-binding'] == b'OWNER'
        for other in {'mcp', 'ingestion', 'onboarding', 'udp'} - {role}:
            with pytest.raises(Denied):
                send(route, doc, role=other)
        for claims in [{'source_id': 'other'}, {'scope': 'wrong'}, {'ouf_actor_type': 'HUMAN'}]:
            with pytest.raises(Denied):
                send(route, doc, role=role, claims=claims)
        with pytest.raises(Denied):
            send(route, dict(doc, extra=True), role=role)


@pytest.mark.parametrize('case', [NEW, REPLACE], ids=['new', 'replace'])
def test_create(routes, case):
    from tests import test_csv_discovery_gateway as draft
    route = routes['row-model-create']

    def open_csv(args, source=None):
        return draft.delegated(route, draft.PRIVATE_CSV_CASES[0][1], args, source=source)

    base = case['create']
    for vocabulary in ({}, dict(extensions=['ouf.codelist.v2'], sourceCurrent=True),
                       dict(extensions=['ouf.codelist.v3'], sourceCurrent=False, confirmedDateField='date')):
        for readers in [{}, *[dict(readerProofsContract='ouf.csv-reader-proofs.v' + v, batchId='b'*64,
                                    analysisId=gw.uid(), expectedRevision=1) for v in '123']]:
            args = dict(base, **readers, **vocabulary)
            assert json.loads(open_csv(args).body)['Arguments'] == args
    for changes in (dict(destination={'mode': 'NEW', 'sourceId': NEW['start']['sourceId']}),
                    dict(destination=dict(REPLACE['create']['destination'], basePracticeRef=None)),
                    dict(destination={'mode': 'REPLACE'}), dict(destination=dict(REPLACE['create']['destination'],
                                                                                 mode='NEW')),
                    dict(destination={'mode': 'NEW', 'extra': 1}), dict(sourceCurrent=True),
                    dict(readerProofsContract='ouf.csv-reader-proofs.v1'), dict(extra=False)):
        with pytest.raises(Denied):
            open_csv(dict(base, **changes))
    with pytest.raises(Denied):
        open_csv(base, 'other')


def test_destinations(routes):
    from tests import test_csv_discovery_gateway as draft
    route = deepcopy(routes['row-model-destinations'])
    response = route['plugins']['serverless-post-function']['functions'].pop()
    scope = draft.CSV_READ + ' ' + draft.REVIEW

    def request(args, grants=scope):
        return draft.delegated(route, draft.CSV_READ, args, source=None, scope=grants)

    assert route['uri'] == '/api/internal/v2/onboarding/row-model/destinations'
    sent = request({})
    assert b'x-ouf-source-api-receipt' in sent.headers
    item = {'destination': REPLACE['create']['destination'], 'visibleSince': '2026-01-11T00:00:00Z'}
    answer(sent, response, [item])
    answer(sent, response, [item, dict(item, name='PRIVATE')], expected=502)
    for rows in (0, 100000, 100001, 2**53 - 1):
        answer(sent, response, [dict(item, visibleRows=rows)], expected=502)
    for field in item:
        answer(sent, response, [{k: v for k, v in item.items() if k != field}], expected=502)
    for rows in (-1, 2**53, 1.5, True, '1', None):
        answer(sent, response, [item, dict(item, visibleRows=rows)], expected=502)
    for since in (None, '2026-01-11', '2026-01-11T00:00:00.1Z', '2026-01-11T00:00:00+00:00'):
        answer(sent, response, [dict(item, visibleSince=since)], expected=502)
    answer(sent, response, [dict(item, keyHash='private')], expected=502)
    with pytest.raises(Denied):
        request({}, draft.CSV_READ)
    for field in ('tenant', 'subject', 'sourceId', 'comparisonRef'):
        with pytest.raises(Denied):
            request({field: 'outside'})


SELECTION_REF = '00000000-0000-4000-8000-000000000022'


def test_destination_selection(routes):
    """The question and the answer are those of the caller (B3) and of the owner (CsvDestinationSelection)."""
    from tests import test_csv_discovery_gateway as draft
    route = deepcopy(routes['row-model-destination-selection'])
    twin = routes['row-model-destinations']
    response = route['plugins']['serverless-post-function']['functions'].pop()
    scope = draft.CSV_READ + ' ' + draft.REVIEW

    def request(args, grants=scope, **options):
        return draft.delegated(route, draft.CSV_READ, args, source=None, scope=grants, **options)

    assert route['uri'] == '/api/internal/v2/onboarding/row-model/destination-selection'
    assert (route['host'], route['methods'], route['upstream']) == (twin['host'], ['POST'], twin['upstream'])
    opening = dict(analysisId='a' * 64, selectionRevision=1, commandKey=gw.uid())
    reading = dict(selectionRef=SELECTION_REF)
    for args in (opening, dict(opening, selectionRevision=2**53 - 1), reading):
        sent = request(args)
        assert json.loads(sent.body)['Arguments'] == args
        assert b'x-ouf-source-api-receipt' in sent.headers
    for bad in ({}, dict(opening, **reading), dict(reading, name='private'), dict(selectionRef=None),
                dict(selectionRef='x'), dict(opening, analysisId='A' * 64), dict(opening, commandKey='x'),
                *(dict(opening, selectionRevision=n) for n in (0, -1, 1.5, '1', None, 2**53)),
                *({k: v for k, v in opening.items() if k != field} for field in opening)):
        with pytest.raises(Denied):
            request(bad, request_hash='0' * 64)
    with pytest.raises(Denied):
        request(reading, draft.CSV_READ)

    replace = json.loads((FIXTURES / 'b-destination-replace.json').read_bytes())
    pending = dict(selectionRef=SELECTION_REF, state='PENDING', expiresAt='2026-12-30T09:15:00Z', destination=None)
    chosen = [dict(pending, state='SELECTED', destination=choice) for choice in ({'mode': 'NEW'}, replace)]
    for args in (opening, reading):
        sent = request(args)
        for body in (pending, dict(pending, state='STALE'), dict(pending, state='EXPIRED'), *chosen,
                     dict(pending, expiresAt='2026-12-30T09:15:00.123456789Z')):
            answer(sent, response, body)
        for body in ([], [pending], dict(pending, state='OTHER'), dict(pending, name='PRIVATE'),
                     dict(pending, destination=replace), dict(chosen[0], destination=None),
                     dict(chosen[0], destination=dict(replace, name='PRIVATE')),
                     dict(pending, expiresAt='2026-12-30'), dict(pending, selectionRef='x'),
                     {k: v for k, v in pending.items() if k != 'destination'}):
            answer(sent, response, body, expected=502)
    # Only the page that was asked for may answer.
    answer(request(reading), response, dict(pending, selectionRef=gw.uid()), expected=502)
    answer(request(opening), response, dict(pending, selectionRef=gw.uid()))


def test_every_row_model_address_of_the_owner_and_of_the_caller_is_served(routes):
    """An address without a route answers 404 only on an installed site, when a person gets there."""
    import os
    import re
    served = {route['uri'] for route in routes.values() if 'uri' in route}
    base = '/api/internal/v2/onboarding/row-model/'
    known = 0
    for key, name, pattern in (
            ('OUF_ONBOARDING_CHECKOUT', 'src/main/java/it/comune/trieste/ouf/onboarding/api/RowModelApi.java',
             r'@(?:Get|Post)Mapping\((?:value ?= ?)?"/([a-z-]+)"'),
            ('OUF_MCP_CHECKOUT', 'internal/adapter/httpclient/clients.go', r'root ?\+ ?"([a-z-]+)"')):
        folder = os.environ.get(key)
        if folder:
            found = set(re.findall(pattern, (Path(folder) / name).read_text(encoding='utf-8')))
            assert 'destination-selection' in found
            assert {base + address for address in found} <= served
            known += 1
    assert known == 2 or os.environ.get('OUF_REQUIRE_PEERS') != '1'
    if not known:
        pytest.skip('OUF_ONBOARDING_CHECKOUT and OUF_MCP_CHECKOUT are not available')


def install(doc):
    m = doc['mapping']
    proofs = [dict(consumer=name, attestationRef=ref, compatible=True, expiresAt='2027-01-01T00:00:00Z',
                   **{k: m[k] for k in ('bundleHash', 'configRevision', 'configurationHash')})
              for name, ref in [('INGESTION_RUNTIME', 'ingestion:' + large.ordinary.digest(doc)[7:]), ('UDP', 'udp:test')]]
    return dict(eventId=gw.uid(), asset=deepcopy(doc['asset']),
                candidate=dict(doc, evidence=dict(doc['evidence'], attestations=proofs)),
                **{k: m['scope'][k] for k in ('tenant', 'sourceId', 'bundleRef')})


def check_install(routes, request):
    return large.ordinary.send(routes, 'udp-onboarding-install', body=request, token=dict(tenant_id='test'),
                               extra={'Idempotency-Key': request['eventId']})


@pytest.mark.parametrize('case', [NEW, REPLACE], ids=['new', 'replace'])
def test_check_install(routes, case):
    doc = case['candidate']
    assert large.ordinary.digest(doc) == case['candidateHash']
    for action in large.ordinary.CHECKS:
        assert json.loads(send(routes['row-model-' + action], doc).body) == doc
    request = install(doc)
    assert json.loads(check_install(routes, request).body) == request
    for change in (dict(comparisonRef=gw.uid()), dict(comparisonHash='sha256:' + 'b'*64),
                   dict(confirmedCounts=dict(doc['asset']['version']['confirmedCounts'], kept=2)),
                   dict(visibilityBase=dict(number=1, stateHash='sha256:' + '0'*64))):
        bad = deepcopy(request)
        bad['asset']['version'].update(change)
        with pytest.raises(Denied):
            check_install(routes, bad)
        bad['candidate']['asset']['version'].update(change)
        with pytest.raises(Denied):
            check_install(routes, bad)


IDENTITY = {b'OUF_CODELIST_CLIENT_CERT': b'certificate', b'OUF_CODELIST_CLIENT_KEY': b'key'}


def ask(engine, script, body=b'', status=200, delay=None, *, broken=None, sent=1, identity=IDENTITY, framing=None, reader=None):
    """Run the last hook against a synthetic owner. Return the status, the bytes and the delay given to the caller."""
    import io
    calls, output, logs = [], [], []
    raw = body if isinstance(body, bytes) else large.proofs.exchange.wire(body)
    lua = engine.lua
    ngx = lua.globals()[b'ngx']
    ngx[b'header'] = lua.table()
    ngx[b'log'] = lambda *args: logs.append(args)
    ngx[b'print'] = output.append
    h = {b'Content-Type': b'application/json', b'Content-Length': str(len(raw)).encode(),
         b'Retry-After': delay and delay.encode()}

    def request(_, outbound):
        calls.append(outbound)
        assert outbound[b'body'] == engine.body
        headers = outbound[b'headers']
        if outbound[b'path'] == RECEIPT['path'].encode():
            assert not headers[DELEGATION.encode()]
            assert headers[OWNER_HEADER.encode()] == engine.request_context[b'ouf_differences_receipt']
        if b'authorization' in engine.headers:
            assert headers[b'X-OUF-Source-Binding'] == b'OWNER'
            assert headers[b'Authorization'] == engine.headers[b'authorization']
        else:
            receipt = b'X-OUF-Managed-File-Receipt' if b'x-ouf-managed-file-receipt' in engine.headers else b'X-OUF-Source-Api-Receipt'
            assert headers[receipt] and not headers[b'Authorization']
            if b'"targetStop"' in engine.body:
                assert headers[b'Idempotency-Key'] == json.loads(engine.body)['IdempotencyKey'].encode()
        if framing is not None:
            del h[b'Content-Length']
            h.update(framing)
        if broken == 'short':
            h[b'Content-Length'] = str(len(raw) + 1).encode()
        if broken == 'answer':
            return None
        return lua.table_from({b'status': status, b'body_reader': reader or io.BytesIO(raw).read, b'headers': lua.table_from(h)})

    def connect(_, opts):
        assert opts[b'ssl_server_name'] == opts[b'host']
        assert (opts[b'ssl_cert'], opts[b'ssl_key']) == tuple(IDENTITY.values())
        return (None, broken.encode()) if broken in ('timeout', 'refused') else opts[b'ssl_verify']

    lua.globals()[b'os'][b'getenv'] = identity.get
    client = lua.table_from({b'connect': connect, b'request': request,
                             b'set_timeouts': lambda *_: None, b'close': lambda *_: None})
    engine.modules[b'resty.http'] = lua.table_from({b'new': lambda: client})
    with pytest.raises(Denied) as ended:
        lua.execute(script.encode())(None, engine.request_context)
    assert not logs and len(calls) == sent and len(output) == 1
    header = ngx[b'header']
    assert (header[b'Cache-Control'], header[b'Content-Type']) == (b'no-store', b'application/json')
    return ended.value.args[0], output[0], header[b'Retry-After']


def answer(engine, script, body, status=200, expected=None, delay=None):
    """An answer that crosses unchanged or is rejected as incompatible."""
    got = ask(engine, script, body, status, delay)
    if expected is None:
        raw = body if isinstance(body, bytes) else large.proofs.exchange.wire(body)
        assert got == (status, raw, delay and delay.encode())
    else:
        path = engine.request_context[b'matched_route'][b'value'][b'uri']
        if path.endswith((b'/destinations', b'/destination-selection')):
            assert got == (502, UNAVAILABLE, b'5')
        elif expected == 409:
            assert got == (409, b'{"code":"CSV_REF","status":"REJECTED"}', None)
        else:
            assert got == (expected, INVALID, None)


INVALID = b'{"code":"CSV_VERSION_RESPONSE_INVALID","status":"REJECTED"}'
UNAVAILABLE = b'{"code":"SERVICE_UNAVAILABLE","status":"WAITING"}'
LIMITED = b'{"code":"RATE_LIMITED","status":"WAITING"}'
BLOCKED = b'{"code":"CSV_BLOCKED","status":"REJECTED"}'
RENAME = dict(status='REJECTED', code='CSV_RENAME', instruction='Conferma quale colonna ha cambiato nome')
KEY = dict(status='REJECTED', code='CSV_KEY_CHANGE', instruction='Ripristina la chiave e i ruoli precedenti. '
           'Se hai un altro elenco, crealo come elenco distinto')
CHANGED = dict(status='REJECTED', code='CSV_BASE_CHANGED')
WAITING = dict(status='WAITING', code='CSV_SERVICE_WAIT')
compact = large.proofs.exchange.wire
# What the owner says, and what its caller reads: status, bytes, delay.
FAILURES = [
    (503, CHANGED, '9' * 10, (503, UNAVAILABLE, b'2678400')),
    (503, CHANGED, '7', (503, UNAVAILABLE, b'7')), (429, CHANGED, '7', (429, LIMITED, b'7')),
    (500, dict(CHANGED, status='WAITING'), None, (500, UNAVAILABLE, b'5')),
    (503, WAITING, '567', (503, compact(WAITING), b'567')), (408, b'', '137', (503, UNAVAILABLE, b'137')),
    (408, WAITING, '137', (503, compact(WAITING), b'137')),
    (429, dict(status='WAITING', code='RATE_LIMITED'), '30', (429, LIMITED, b'30')),
    *((status, body, wrong, (status, known, b'5')) for status, body, known in (
        (503, WAITING, compact(WAITING)), (504, b'', UNAVAILABLE), (429, b'x', LIMITED))
      for wrong in (None, '0', '-1', '1.5', 'domani', '5, 6')),
    (409, WAITING, '7', (503, compact(WAITING), b'7')), (422, WAITING, None, (503, compact(WAITING), b'5')),
    (409, CHANGED, '7', (409, compact(CHANGED), None)),
    *((status, dict(told, instruction='Testo del servizio.'), None, (status, compact(told), None))
      for status in (409, 422) for told in (RENAME, KEY)),
    *((status, body, None, (status, BLOCKED, None)) for status in (409, 410, 422) for body in (
        b'', b'{', b'[]', dict(CHANGED, extra=1), dict(status='REJECTED', code='private'),
        compact(CHANGED).ljust(100_000))),
    (400, b'', None, (400, b'{"code":"ROW_ARGUMENTS","status":"REJECTED"}', None)),
    (413, b'', None, (413, b'{"code":"UDP_LOT_TOO_LARGE","status":"REJECTED"}', None)),
    (403, dict(status='REJECTED', code='CSV_AUTHORITY'), None,
     (403, b'{"code":"CSV_AUTHORITY","status":"REJECTED"}', None)),
    # Identity, permissions or a service still starting: no verdict, so the work waits.
    *((status, body, None, (503, UNAVAILABLE, b'5')) for status in (401, 403, 404) for body in (b'', b'{}')),
]


@pytest.mark.parametrize('op', ['finish', 'lists', 'destinations', 'destination-selection'])
def test_failures(routes, op):
    from tests import test_csv_discovery_gateway as draft
    listed = op.startswith('destination')
    if listed:
        route = deepcopy(routes['row-model-' + op])
        script = route['plugins']['serverless-post-function']['functions'].pop()
        sent = draft.delegated(route, draft.CSV_READ, {} if op == 'destinations' else dict(selectionRef=SELECTION_REF), source=None, scope=draft.CSV_READ + ' ' + draft.REVIEW)
    else:
        route = routes['row-model-csv-version-' + op]
        script = route['plugins']['serverless-post-function']['functions'][-1]
        sent = send(route, REPLACE[op], role='ingestion' if op == 'lists' else 'onboarding')
    for status, body, delay, expected in FAILURES:
        if status == 413 and listed:
            expected = (413, b'{"code":"ROW_SIZE","status":"REJECTED"}', None)
        assert ask(sent, script, body, status, delay) == expected, (status, body)
    assert ask(sent, script, WAITING, 408, '137', broken='short') == (503, UNAVAILABLE, b'137')
    assert ask(sent, script, compact(CHANGED).ljust(4097), 409) == (409, BLOCKED, None)
    assert ask(sent, script, b'{', broken='short') == (502, UNAVAILABLE, b'5')
    assert ask(sent, script, b'{') == (503, UNAVAILABLE, b'5')
    answer(sent, script, b'{}', expected=502)
    assert ask(sent, script, broken='timeout', sent=0) == (504, UNAVAILABLE, b'5')
    assert ask(sent, script, broken='refused', sent=0) == (502, UNAVAILABLE, b'5')
    assert ask(sent, script, broken='answer') == (504, UNAVAILABLE, b'5')
    files = {b'/lab/gateway.pem': b'certificate', b'/lab/gateway.key': b'key'}
    sent.lua.globals()[b'io'][b'open'] = lambda path, mode: sent.lua.table_from({
        b'read': lambda _, n: files[path][:n], b'close': lambda _: None})
    assert ask(sent, script, broken='timeout', sent=0, identity={}) == (504, UNAVAILABLE, b'5')
    files[b'/lab/gateway.key'] = b''
    assert ask(sent, script, sent=0, identity={}) == (503, UNAVAILABLE, b'5')
    for name in IDENTITY:  # Our own certificate is being installed or renewed.
        assert ask(sent, script, sent=0, identity={k: v for k, v in IDENTITY.items() if k != name}) == (
            503, UNAVAILABLE, b'5')
    # A comparison that has ended keeps its own form, but never on a temporary status.
    ended = dict(comparisonRef=REPLACE['finish']['comparisonRef'], state='STALE', code='CSV_BASE_CHANGED')
    assert ask(sent, script, ended, 409) == (409, BLOCKED if listed else compact(ended), None)
    assert ask(sent, script, ended, 503) == (503, UNAVAILABLE, b'5')
    assert ask(sent, script, dict(ended, comparisonRef=gw.uid()), 409) == (409, BLOCKED, None)


@pytest.mark.parametrize('name', ['OPEN', 'CHECK_I', 'CHECK_U'])
def test_exchange_failures(routes, name):
    """The routes shared with the vocabularies follow the same rule. OPEN keeps the reasons of a practice."""
    from tests.test_codelist_triple import REFUSALS, crossing
    door = routes, large.triple.CASES
    case = versioned_exchange(name)

    def owner(status, body, delay, **options):
        headers = {'Content-Type': 'application/json', **({'Retry-After': delay} if delay else {})}
        raw = body if isinstance(body, bytes) else compact(body)
        got = large.proofs.exchange.invoke(door[0], name, request=case['request'], cases=door[1], owner_raw=raw,
                                           response=dict(status=status, headers=headers, body=None), **options)
        assert len(got[3]) == (0 if options.get('refused') else 1)
        return got[0], got[1], got[2].get(b'Retry-After')

    assert owner(200, case['response']['body'], None)[0] == 200
    for status, body, delay, expected in FAILURES:
        if body == dict(CHANGED, extra=1):
            continue  # Here a readable code is enough.
        assert owner(status, body, delay) == expected, (status, body)
    assert owner(409, dict(code='UDP_STORE_FULL', detail='privato'), None) == (
        409, b'{"code":"UDP_STORE_FULL"}' if name == 'OPEN' else b'{"code":"UDP_STORE_FULL","status":"REJECTED"}', None)
    assert owner(409, dict(code='privato'), None) == (409, BLOCKED, None)
    assert owner(302, b'', None) == (503, UNAVAILABLE, b'5')
    assert owner(200, b'{}', None) == (502, b'{"code":"CODELIST_RESPONSE_INVALID"}', None)
    assert owner(200, b'', None, outage=True) == (504, UNAVAILABLE, b'5')
    assert owner(200, b'', None, refused='timeout') == (504, UNAVAILABLE, b'5')
    if name == 'OPEN':
        for cause, refusal in REFUSALS.items():
            status, body, delay = owner(refusal['status'], refusal['body'], None)
            if refusal['status'] >= 500:
                assert json.loads(body)['status'] == 'WAITING' and status >= 500 and delay == b'5', cause
            elif refusal['body']['code'] == 'CODELIST_ABSTAIN':
                assert (status, body) == (refusal['status'], BLOCKED)  # An abstention answers a proposal, never OPEN.
            elif refusal['body'].get('state') == 'RETURNED':
                assert (status, json.loads(body)) == (422, {'code': refusal['body']['code']})
            else:
                told = crossing(refusal)[1]
                assert (status, json.loads(body)) == (refusal['status'], told), cause


def refusals(route, status, *chunks, upstream=None, headers=(), invalid=False):
    """What leaves APISIX when a guard or a plugin ends the request. Run the hook of client-control, then its two filters."""
    from tests.test_execute_delegation import Engine
    engine = Engine(workload())
    lua = engine.lua
    ngx = lua.globals()[b'ngx']
    ctx = engine.modules[b'cjson.safe'][b'decode'](gw.wire(dict(matched_route=dict(value=route))))
    ctx[b'plugins'] = lua.table(b'first', b'second')
    decode = engine.modules[b'cjson.safe'][b'decode']

    def safe(raw):
        try:
            return decode(raw)
        except ValueError:
            return None

    engine.modules[b'cjson.safe'][b'decode'] = safe
    lua.execute(route['plugins']['client-control']['_meta']['pre_function'].encode())(None, ctx)
    assert list(ctx[b'plugins'].values())[:2] == [b'first', b'second']
    hook = ctx[b'plugins'][3]
    ngx[b'status'], ngx[b'header'] = status, lua.table_from({k.encode(): v.encode() for k, v in headers})
    ngx[b'var'][b'upstream_status'] = upstream
    ctx[b'ouf_response_invalid'] = invalid
    hook[b'header_filter'](None, ctx)
    out = []
    for i, chunk in enumerate([*chunks, None]):
        ngx[b'arg'] = lua.table_from({1: chunk, 2: i == len(chunks)})
        hook[b'body_filter'](None, ctx)
        out.append(ngx[b'arg'][1] or b'')
    return b''.join(out), ngx[b'header'][b'Retry-After'], ngx[b'header'][b'Content-Type']


def test_local_refusals(routes):
    """Every route with a version, whatever refuses before its owner is called."""
    from tools.csv_version import ROUTES
    page = b'<html>400 Bad Request</html>'
    covered = {name for name, route in routes.items()
               if 'ouf-csv-version-refusals' in json.dumps(route['plugins'])}
    assert covered == ROUTES
    for name in ROUTES:
        route = routes[name]
        window = str(route['plugins']['limit-count']['time_window']).encode()
        json_type = b'application/json'
        for status, code in ((400, b'ROW_ARGUMENTS'), (401, b'CSV_AUTHORITY'), (403, b'CSV_AUTHORITY'),
                             (409, b'CSV_BLOCKED'), (413, b'UDP_LOT_TOO_LARGE'), (422, b'CSV_BLOCKED')):
            told = b'{"code":"' + code + b'","status":"REJECTED"}'
            for chunks in ((), (page,), (page[:9], page[9:]), (b'{"error_msg":"x"}',), (b'{"code":1}',)):
                assert refusals(route, status, *chunks) == (told, None, json_type)
        assert refusals(route, 429, b'{"error_msg":"SOURCE_RATE_LIMITED"}') == (LIMITED, window, json_type)
        assert refusals(route, 502, INVALID, invalid=True) == (INVALID, None, json_type)
        assert refusals(route, 502, page) == (UNAVAILABLE, b'5', json_type)
        assert refusals(route, 503, page) == (UNAVAILABLE, b'5', json_type)
        for wrong in ('0', 'domani'):
            assert refusals(route, 503, page, headers=[('Retry-After', wrong)])[1] == b'5'
        assert refusals(route, 503, page, headers=[('Retry-After', '40')])[1] == b'40'
        # A refusal that already has a code crosses whole, like an answer of the owner or a success.
        assert refusals(route, 422, b'{"code":"A",', b'"next":{}}')[0] == b'{"code":"A","next":{}}'
        assert refusals(route, 409, page, upstream=b'409') == (page, None, None)
        assert refusals(route, 200, page) == (page, None, None)


@pytest.mark.parametrize('case', EXAMPLES)
def test_replies(routes, case):
    for op, key in [('start', 'progress'), ('finish', 'result'), ('differences', 'pages'), ('lists', 'listGroup')]:
        route = routes['row-model-csv-version-' + op]
        script = route['plugins']['serverless-post-function']['functions'][-1]
        sent = send(route, case[op], role='ingestion' if op == 'lists' else 'onboarding')
        doc = case[key][0] if key == 'pages' else case[key]
        answer(sent, script, doc)
        invalid = 409 if op == 'differences' else 502
        answer(sent, script, dict(doc, keyHash='private'), expected=invalid)
        if op != 'start':
            answer(sent, script, dict(doc, comparisonRef=gw.uid()), expected=invalid)


def test_version_negatives(routes):
    # negativi.json, examples 1 and 2. Rehash structural mutations to isolate schema checks.
    start = routes['row-model-csv-version-start']
    for change in ('retired', 'reader', 'NUMBER'):
        doc = deepcopy(REPLACE['start'])
        plan = doc['identityPlan']
        key = plan['groups'][0]['key'][0]
        if change == 'retired':
            del plan['retired']
        elif change == 'reader':
            key['reader'] = key.pop('type')
        else:
            key['type'] = 'NUMBER'  # stale identityPlanHash
        if change != 'NUMBER':
            doc['identityPlanHash'] = large.ordinary.digest(plan)
        with pytest.raises(Denied):
            send(start, doc)
    for field in ('value', 'digest', 'reader'):
        group = deepcopy(NEW['groups'][0])
        identity = group['items'][0]['identity']
        if field == 'reader':
            part = identity['parts'][0]
            part[field] = part.pop('type')
        else:
            identity[field] = 'K1' if field == 'value' else NEW['start']['fileHash']
        group['itemsHash'] = large.ordinary.digest(group['items'])
        with pytest.raises(Denied):
            send(routes['row-model-csv-version-group'], group)
    for field, value in (('ordinal', 2), ('value', 'K2')):
        group = deepcopy(REPLACE['groups'][0])
        item = group['items'][0]
        if field == 'ordinal':
            item[field] = value
            group['itemsHash'] = large.ordinary.digest(group['items'])
        else:
            item['identity']['parts'][0][field] = value
        with pytest.raises(Denied):
            send(routes['row-model-csv-version-group'], group)
    doc = deepcopy(NEW['candidate'])
    version = doc['asset']['version']
    version['identityPlan']['groups'][0]['key'][0]['value'] = 'K1'
    version['identityPlanHash'] = large.ordinary.digest(version['identityPlan'])
    with pytest.raises(Denied):
        send(routes['row-model-udp-mapping-compatibility'], doc)
    doc = deepcopy(REPLACE['candidate'])
    doc['version'] = doc['asset'].pop('version')
    with pytest.raises(Denied):
        send(routes['row-model-udp-mapping-compatibility'], doc)


def test_integrity(routes):
    start = routes['row-model-csv-version-start']
    doc = REPLACE['start']
    with pytest.raises(Denied):
        send(start, doc, claims=dict(tenant_id='other'))
    for changes in (dict(sourceId='csv-' + gw.uid()), dict(rows=100001), dict(rows=True),
                    dict(continuity=dict(doc['continuity'], basePracticeRef=gw.uid()))):
        with pytest.raises(Denied):
            send(start, dict(doc, **changes))
    route = routes['row-model-csv-version-group']
    group = REPLACE['groups'][0]
    for changes in (dict(itemsHash=NEW['start']['fileHash']), dict(firstRow=1),
                    dict(items=group['items'][:-1]), dict(items=group['items']*251)):
        with pytest.raises(Denied):
            send(route, dict(group, **changes))
    with pytest.raises(Denied):
        send(route, group, raw=b'{"groupNo":1,' + gw.wire(group)[1:])
    with pytest.raises(Denied, match='413'):
        send(route, group, raw=gw.wire(group).ljust(1048577))
    with pytest.raises(Denied):
        send(route, group, uri=route['uri'] + '?tenant=other')


def rehash(doc):
    p = doc['publication']
    previous = p.pop('checksum')
    p['checksum'] = large.ordinary.digest(p)
    doc = json.loads(json.dumps(doc).replace(previous, p['checksum']))
    del doc['mapping']['bundleHash']
    doc['mapping']['bundleHash'] = doc['evidence']['bundleHash'] = large.ordinary.digest(doc['mapping'])
    return doc


def test_volume(routes):
    wire, digest = large.proofs.exchange.wire, large.ordinary.digest
    maximum = 0
    rows = 100000
    name = 'g' * 96
    doc = deepcopy(NEW['candidate'])
    a = doc['asset']
    v = a['version']
    for group in (doc['mapping']['groups'], doc['evidence']['model']['plan']['groups']):
        group[0]['id'] = name
    v['identityPlan']['groups'][0]['group'] = name
    v['identityPlanHash'] = digest(v['identityPlan'])
    v['confirmedCounts'].update(new=rows, heldRows=0)
    hashes = [digest([i]) for i in range(rows)]
    groups = []
    a.update(rows=rows, groupCount=100, rowGroupsHash=digest([name]*rows), rowHashesHash=digest(hashes))
    start = dict(NEW['start'], **{k: a[k] for k in ('rows', 'rowGroupsHash', 'rowHashesHash')},
                 identityPlan=v['identityPlan'], identityPlanHash=v['identityPlanHash'])
    send(routes['row-model-csv-version-start'], start)
    for n in range(100):
        first = n*1000
        items = []
        for i in range(first, first+1000):
            item = deepcopy(NEW['groups'][0]['items'][0])
            item.update(ordinal=i, group=name, rowHash=hashes[i])
            item['identity']['parts'][0]['value'] = str(i)
            items.append(item)
        groups.append(dict(groupNo=n+1, itemsHash=digest(items)))
        body = dict(groups[-1], comparisonRef=v['comparisonRef'], firstRow=first, lastRow=first+999, items=items)
        raw = wire(body)
        maximum = max(maximum, len(raw))
        send(routes['row-model-csv-version-group'], body, raw=raw)
    a['groupsHash'] = digest(groups)
    send(routes['row-model-csv-version-finish'], dict(NEW['finish'], groupCount=100, groupsHash=a['groupsHash']))
    doc['evidence']['model']['source']['observed']['rowCount'] = rows
    doc['publication']['extractionProfile']['runtime']['execution']['maxRows'] = rows
    doc = rehash(doc)
    for action in large.ordinary.CHECKS:
        route = routes['row-model-' + action]
        assert len(wire(doc)) <= route['plugins']['client-control']['max_body_size'] == 16*large.MIB
        send(route, doc, raw=wire(doc))
    request = install(doc)
    assert len(wire(request)) <= routes['row-model-udp-onboarding-install']['plugins']['client-control']['max_body_size'] == 32*large.MIB
    check_install(routes, request)
    receipt = dict(publicationRef=large.execution.SCOPE['bundleRef'], lotId=large.execution.LOT['lotId'],
                   sequenceNo=2, visibleHash=digest(['visible', digest('outcome')]), count=rows, heldRows=0, state='VISIBLE')
    assert large.execution.search(routes)(200, wire(receipt)) == wire(receipt)
    assert maximum <= large.MIB
    print('bytes start, max group, candidate, install, receipt',
          len(wire(start)), maximum, len(wire(doc)), len(wire(request)), len(wire(receipt)))


def test_comparison_slots(routes):
    from tests.test_execute_delegation import Engine
    lua = Engine(workload()).lua
    guards = {}
    for op in OPS:
        route = routes['row-model-csv-version-' + op]
        code, = [s for s in route['plugins']['serverless-pre-function']['functions'] if 'ouf.csv.comparisons' in s]
        guards[op.encode()] = lua.execute(code.encode())
    for name in ('udp-onboarding-visibility', 'udp-onboarding-withdrawals', 'udp-authorization-decisions',
                 'udp-onboarding-install'):
        assert 'ouf.csv.comparisons' not in json.dumps(routes['row-model-' + name])
    lua.eval(b"""function(g)
        local clock, a, b = 0, {plugins={}}, {plugins={}}
        ngx.now = function() return clock end
        ngx.sleep = function(delay) clock = clock+delay end
        ngx.exit = function(code) return code end
        g.group(nil,a)
        g.start(nil,b)
        assert(g.lists(nil,{plugins={}}) == 503 and ngx.header['Retry-After'] == '5')
        assert(package.loaded['ouf.csv.active'] == nil)
        a.plugins[1].log(nil,a)
        a.plugins[1].log(nil,a)
        g.resume(nil,a)
        assert(package.loaded['ouf.csv.comparisons'] == 2)
        b.plugins[1].log(nil,b)
        a.plugins[1].log(nil,a)
        assert(package.loaded['ouf.csv.comparisons'] == 0)
    end""")(lua.table_from(guards))


def versioned(doc):
    doc = deepcopy(doc)
    a = doc['asset']
    names, hashes = a.pop('rowGroups'), a.pop('rowHashes')
    version = deepcopy(NEW['candidate']['asset']['version'])
    version['confirmedCounts'].update(new=len(hashes), heldRows=0)
    plan = version['identityPlan']
    plan['nodes'] = []
    plan['groups'][0]['key'][0]['field'] = doc['mapping']['groups'][0]['key'][0]
    version['identityPlanHash'] = large.ordinary.digest(plan)
    a.update(version=version, rows=len(names), groupCount=1, groupsHash=NEW['finish']['groupsHash'],
             rowHashesHash=large.ordinary.digest(hashes), rowGroupsHash=large.ordinary.digest(names))
    return doc


def test_technical_key(routes):
    from tests import test_csv_local_key as local
    doc = versioned(local.documents(local.VECTORS['V1']['revision1'])[local.CHECKS[0]])
    for action in local.CHECKS:
        route = routes['row-model-' + action]
        claims = dict(tenant_id=doc['mapping']['scope']['tenant'])
        send(route, doc, claims=claims)
        altered = deepcopy(doc)
        altered['mapping']['include'].reverse()
        with pytest.raises(Denied):
            send(route, rehash(altered), claims=claims)


def versioned_exchange(name):
    case = deepcopy(large.triple.CASES[name])
    if name == 'OPEN':
        body = case['request']['body']
        d = REPLACE['create']['destination']
        body['Arguments'].update(destination=d, extensions=['ouf.codelist.v3'], sourceCurrent=True)
        body['RequestHash'] = large.ordinary.digest(body['Arguments'])[7:]
        case['response']['body'] = dict(state='CURRENT', sourceId=d['sourceId'], practiceRef=d['basePracticeRef'],
                                        publicationRef=d['basePublicationRef'], sequenceNo=1)
        return case
    source = NEW['start']['sourceId']
    doc = versioned(json.loads(json.dumps(case['request']['body']).replace('prisma-csv', source)))
    case['request']['body'] = doc = rehash(doc)
    response = case['response']['body']
    response['bundleHash'] = doc['mapping']['bundleHash']
    if name == 'CHECK_I':
        response['attestationRef'] = 'ingestion:' + large.ordinary.digest(doc)[7:]
    return case


def test_vocabulary(routes):
    cases = large.triple.CASES
    arguments = b'{"code":"ROW_ARGUMENTS","status":"REJECTED"}'
    for name in ('CHECK_I', 'CHECK_U'):
        case = versioned_exchange(name)
        doc = case['request']['body']
        assert large.proofs.ask((routes, cases), name, case)[0] == 200
        route = routes['row-model-' + large.ordinary.CHECKS[int(name == 'CHECK_U')]]
        send(route, doc, claims=dict(tenant_id=doc['mapping']['scope']['tenant']))
        doc['asset']['rowGroups'] = ['leak']
        assert large.proofs.ask((routes, cases), name, case)[:2] == (400, arguments)
    case = versioned_exchange('OPEN')
    assert large.proofs.ask((routes, cases), 'OPEN', case)[0] == 200
    body = case['request']['body']
    del body['Arguments']['destination']
    body['RequestHash'] = large.ordinary.digest(body['Arguments'])[7:]
    assert large.proofs.ask((routes, cases), 'OPEN', case)[:2] == (400, arguments)


def test_lua_requires_explicit_boolean():
    from tools.csv_lua import lua_source
    with pytest.raises(ValueError, match='csv_version'):
        lua_source('execute_source_api.lua', csv_version='false')


def test_switch():
    options = dict(large.OPTIONS, csv_max_rows=100000)
    assert large.bundle(**options) == large.bundle(**options, csv_version=False)
    off = large.resources(**options)
    assert not {'row-model-destinations', 'row-model-destination-selection'} & off.keys()
    assert not any(name.startswith('row-model-csv-version-') for name in off)
    with pytest.raises(ValueError):
        large.bundle(csv_version=True)
    with pytest.raises(ValueError):
        large.bundle(**options, csv_version='true')
    plain = large.resources(**dict(options, codelist_v3=False, csv_reader_proofs=False), csv_version=True)
    schema = plain['row-model-create']['plugins']['request-validation']['body_schema']['properties']['Arguments']
    assert gw.Draft7Validator(schema).is_valid(NEW['create'])
    assert 'readerProofsContract' not in str(schema) and 'extensions' not in str(schema)


def test_close(routes):
    doc = json.loads((Path(__file__).parent / 'fixtures/version-close.json').read_bytes())
    route = routes['row-model-udp-onboarding-visibility']
    token = dict(workload(), tenant_id='test', azp=route['labels']['ouf-onboarding-workload'],
                 scope=route['labels']['ouf-capability'])
    headers = {'Idempotency-Key': doc['eventId']}
    gw.mediate(route, token, doc, headers)
    with pytest.raises(Denied):
        gw.mediate(route, token, dict(doc, number=doc['number']+1), headers)


def test_ci_step(tmp_path):
    result = large.ci_package(tmp_path, '587', signed='true', v2='true', exchange='true', csv_version='true',
                              codelist_v3='true', reader_proofs='true', csv_max_rows='100000', csv_concurrency='1')
    assert result.returncode == 0, result.stderr
    released = json.loads((tmp_path / 'gateway-release-bundle/bundle.json').read_bytes())
    options = large.source_bundle_options(released, conversation=False, schema_change=False)
    assert options['csv_version'] and options['csv_max_rows'] == 100000 and options['csv_concurrency'] == 1
    assert options['codelist_v3'] and options['csv_reader_proofs']


def test_ambiguous_node_and_paged_lists(routes):
    wire, digest = large.proofs.exchange.wire, large.ordinary.digest
    group = deepcopy(REPLACE['groups'][0])
    item = group['items'][0]
    item.update(group='!NODE_IDENTITY_AMBIGUOUS', nodes=[])
    group.update(itemsHash=digest(group['items']))
    send(routes['row-model-csv-version-group'], group)
    route = routes['row-model-csv-version-lists']
    script = route['plugins']['serverless-post-function']['functions'][-1]
    sent = send(route, REPLACE['lists'], role='ingestion')
    page = deepcopy(REPLACE['listGroup'])
    page['items'] = [dict(ordinal=i, rowHash=digest([i]), group='g'*96) for i in range(1000)]
    page.update(lastRow=999, itemsHash=digest(page['items']))
    print('bytes listGroup', len(wire(page)))
    answer(sent, script, page)
    assert ask(sent, script, wire(page).ljust(large.MIB+1)) == (502, UNAVAILABLE, b'5')
    page['items'][0]['group'] = 'another'
    answer(sent, script, page, expected=502)


def test_closed_asset(routes):
    route = routes['row-model-udp-mapping-compatibility']
    for changes in (dict(rows=0), dict(rows=100001), dict(groupCount=7), dict(rowHashes=[]), dict(version=None),
                    dict(rowGroupsHash='sha256:' + 'G'*64)):
        doc = deepcopy(REPLACE['candidate'])
        doc['asset'].update(changes)
        with pytest.raises(Denied):
            send(route, doc)
    for changes in (dict(recognized=True), dict(returned=4), dict(new=2), dict(heldRows=-1)):
        doc = deepcopy(REPLACE['candidate'])
        doc['asset']['version']['confirmedCounts'].update(changes)
        with pytest.raises(Denied):
            send(route, doc)


def test_pinned_matrices():
    from tests.test_row_model_qualification import vectors
    for name in ('row-model-exchange', 'open-data'):
        vectors(name)


def test_d245_destinations(routes):
    from tests import test_csv_discovery_gateway as draft
    new, replace, legacy = [json.loads((FIXTURES / ('b-destination-' + name + '.json')).read_bytes())
                            for name in ('new', 'replace', 'legacy')]
    for choice in (new, replace):
        args = dict(NEW['create'], destination=choice)
        created = draft.delegated(routes['row-model-create'], draft.PRIVATE_CSV_CASES[0][1], args, source=None)
        assert json.loads(created.body)['Arguments']['destination'] == choice
    route = deepcopy(routes['row-model-destinations'])
    response = route['plugins']['serverless-post-function']['functions'].pop()
    sent = draft.delegated(route, draft.CSV_READ, {}, scope=draft.CSV_READ + ' ' + draft.REVIEW, source=None)
    item = dict(destination=replace, visibleSince='2026-12-30T09:00:00Z')
    other = dict(item, destination=dict(replace, sourceId='csv-' + gw.uid(), basePublicationRef='urn:ouf:publication:a'))
    answer(sent, response, [])
    answer(sent, response, [item, other, legacy])
    raw = compact([item, legacy]).ljust(65536)
    answer(sent, response, raw)
    assert ask(sent, response, raw+b' ', framing={b'Transfer-Encoding': b'chunked'})[0] == 413
    assert ask(sent, response, raw+b' ') == (413, b'{"code":"ROW_SIZE","status":"REJECTED"}', None)
    for bad in ([item, item], [dict(item, **legacy)], [dict(legacy, extra=True)], [dict(item, destination=new)],
                [dict(item, visibleSince='2026-02-29T00:00:00Z')], [dict(item, visibleSince='2026-01-01T24:00:00Z')],
                [dict(item, destination=dict(replace, basePublicationRef='x:1:sha256:bad'))],
                [dict(item, destination=dict(replace, basePublicationRef='x'*513))]):
        assert ask(sent, response, bad)[0] != 200


def test_d245_authority(routes):
    route = routes[DIFF]
    proof = delegation(route, PAGE_BYTES)
    assert (proof['bodyHash'], proof['requestHash']) == (RECEIPT['bodyHash'], RECEIPT['requestHash'])
    token = signed(proof)
    for headers in ({}, {OWNER_HEADER: token}, {DELEGATION: token+'='}, {DELEGATION: token+'x'},
                    {DELEGATION: signed(proof, 'wrong.')}, {DELEGATION: signed(proof, key=gw.OWNER_KEY)},
                    {DELEGATION: 'x'*16385}, {DELEGATION: [token, token]}):
        with pytest.raises(Denied):
            send(route, SELECTOR, raw=PAGE_BYTES, headers=headers)
    for mutation in (dict(tenant='other'), dict(audience='other'), dict(issuer='other'), dict(workload='other'),
                     dict(v=0), dict(v=True), dict(iat=1001), dict(iat=970, exp=1000), dict(exp=1031),
                     dict(iat=1000.0), dict(subject=None), dict(extra=True), dict(correlationId='bad'),
                     dict(scope='other'), dict(scope=proof['scope']+' '+proof['scope']),
                     dict(roles='r r'), dict(roles=' '.join(map(str, range(33)))), dict(scope='x'*8193),
                     dict(method='GET'), dict(path='/other'), dict(capability='other'), dict(purpose='other'),
                     dict(bodyHash='0'*64), dict(requestHash='0'*64),
                     *(dict(binding=dict(proof['binding'], **change)) for change in (
                         dict(revision=0), dict(revision=2147483648), dict(revision='1'), dict(extra=False),
                         dict(sourceId='bad'), dict(practiceRef=None), dict(comparisonRef=gw.uid()),
                         dict(comparisonHash='sha256:'+'1'*64)))):
        with pytest.raises(Denied):
            send(route, SELECTOR, raw=PAGE_BYTES, headers={DELEGATION: signed(dict(proof, **mutation))})
    for bad in (b'{"v":1,'+compact(proof)[1:], compact(proof)+b'{}',
                compact({k: v for k, v in proof.items() if k != 'roles'})):
        with pytest.raises(Denied):
            send(route, SELECTOR, raw=PAGE_BYTES, headers={DELEGATION: signed(bad)})
    for raw in (PAGE_BYTES+b' ', compact(dict(SELECTOR, offset=1)), compact(dict(SELECTOR, limit=2)),
                b'{"limit":1,'+PAGE_BYTES[1:], PAGE_BYTES.replace(b'"limit":1', b'"limit":1.0'),
                *(compact(dict(SELECTOR, **change)) for change in (dict(offset=-1), dict(offset=2**53),
                  dict(limit=0), dict(limit=1001), dict(offset=None), dict(comparisonHash='bad'), dict(extra=1)))):
        with pytest.raises(Denied):
            send(route, SELECTOR, raw=raw, headers={DELEGATION: token})
    script = route['plugins']['serverless-post-function']['functions'][-1]
    for status in (200, 403):
        sent = send(route, SELECTOR, raw=PAGE_BYTES, headers={DELEGATION: token, OWNER_HEADER: 'forged'})
        assert DELEGATION.lower().encode() not in sent.headers and OWNER_HEADER.lower().encode() not in sent.headers
        check_receipt(sent.request_context[b'ouf_differences_receipt'].decode(), proof)
        if status == 403:
            answer(sent, script, dict(code='CSV_AUTHORITY', status='REJECTED'), 403)
        else:
            answer(sent, script, PAGE)
            for change in (dict(ordinal=None), dict(previous=None), dict(uncertain=True), dict(action='NEW'),
                           dict(action='KEPT'), dict(action='CEASED')):
                assert ask(sent, script, dict(PAGE, items=[dict(PAGE['items'][0], **change)]))[0] != 200


def test_d245_limits_and_recovery(routes):
    route = routes[DIFF]
    script = route['plugins']['serverless-post-function']['functions'][-1]
    proof = dict(delegation(route, PAGE_BYTES), iat=971, exp=1001)
    sent = send(route, SELECTOR, raw=PAGE_BYTES, headers={DELEGATION: signed(proof)})
    check_receipt(sent.request_context[b'ouf_differences_receipt'].decode(), proof)
    sent.lua.globals()[b'ngx'][b'time'] = lambda: proof['exp']
    assert ask(sent, script, PAGE, sent=0) == (403, b'{"code":"CSV_AUTHORITY","status":"REJECTED"}', None)
    wrong = deepcopy(route)
    wrong['labels']['ouf-owner-key-env'] = wrong['labels']['ouf-delegation-key-env']
    with pytest.raises(Denied, match='503'):
        send(wrong, SELECTOR)
    for name in ('start', 'finish', 'lookup'):
        other = routes['row-model-csv-version-' + name]
        sent = send(other, REPLACE[name], headers={DELEGATION: signed(proof), OWNER_HEADER: 'forged'})
        assert DELEGATION.lower().encode() not in sent.headers and OWNER_HEADER.lower().encode() not in sent.headers
        assert sent.request_context[b'ouf_differences_receipt'] is None

    for offset, limit in ((0, 1000), (2**53-1, 1)):
        selector = dict(SELECTOR, offset=offset, limit=limit)
        raw = compact(selector)
        proof = delegation(route, raw)
        proof['binding']['revision'] = 2147483647
        proof['roles'] = ' '.join(map(str, range(32)))
        proof['scope'] += ' ' + 'x'*(8191-len(proof['scope']))
        sent = send(route, selector, raw=raw, headers={DELEGATION: signed(proof)})
        check_receipt(sent.request_context[b'ouf_differences_receipt'].decode(), proof)

    sent = send(route, SELECTOR)
    for status in (408, 425, 429, 500, 503, 599):
        code, raw, delay = ask(sent, script, CHANGED, status, '71')
        assert code == (503 if status == 408 else status) and delay == b'71' and json.loads(raw)['status'] == 'WAITING'
    assert ask(sent, script, broken='refused', sent=0)[2] == b'5'
    answer(sent, script, PAGE)
    for bad in (dict(PAGE, offset=1), dict(PAGE, nextOffset=0), dict(PAGE, items=[]),
                dict(PAGE, items=PAGE['items']*2, nextOffset=2), dict(PAGE, comparisonHash='sha256:'+'1'*64),
                b'{"offset":0,'+compact(PAGE)[1:]):
        answer(sent, script, bad, expected=409)
    for action in ('NEW', 'RETURNED', 'KEPT', 'CEASED'):
        absent = action in ('KEPT', 'CEASED')
        row = dict(PAGE['items'][0], action=action, ordinal=None if absent else 0, uncertain=absent)
        if action == 'NEW':
            row['previous'] = None
        answer(sent, script, dict(PAGE, items=[row], nextOffset=None))


def test_d245_plan_destination(routes):
    for mode in ('new', 'replace'):
        choice = json.loads((FIXTURES / ('b-destination-' + mode + '.json')).read_bytes())
        assert plan_start(routes, destination=choice)
    for invalid in ('sha256:'+'1'*64, 'x:1:sha256:bad', 'x/y', 'x'*513):
        with pytest.raises(Denied):
            plan_start(routes, destination=dict(DESTINATION, basePublicationRef=invalid))
