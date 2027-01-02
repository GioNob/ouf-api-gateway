"""CSV v2 publication, execution and final read through the generated bundle."""
import base64
import hashlib
import hmac
import json
from copy import deepcopy
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from tests import test_row_model_gateway as gw
from tests.test_execute_delegation import Denied, Engine, KEY, human, proof, workload
from tests.test_object_search_execute import request
from tools.apisix_request_schema import apisix_dialect


@pytest.fixture(scope='module')
def bundle(tmp_path_factory):
    return gw.release_routes(tmp_path_factory, True, v2=True, exchange=True)


def test_apisix_indexes_all_references(bundle):
    # store.lua skips every key named enum when assigning reference bases.
    def references(node, skip_enum):
        if isinstance(node, dict):
            if '$ref' in node:
                yield id(node)
            for key, child in node.items():
                if key != 'enum' or not skip_enum:
                    yield from references(child, skip_enum)
        elif isinstance(node, list):
            for item in node:
                yield from references(item, skip_enum)

    missing = []
    for name, route in bundle.items():
        validation = route.get('plugins', {}).get('request-validation', {})
        for key in ('body_schema', 'header_schema'):
            schema = validation.get(key)
            if set(references(schema, False)) - set(references(schema, True)):
                missing.append(name)
    assert not missing


def test_csv_routes(bundle):
    for action in READS | WRITES:
        assert 'row-model-' + action in bundle


def test_csv_selector(bundle):
    route, = (r for r in bundle.values() if r.get('uri', '').endswith('/urban.object.search'))
    schema = route['plugins']['request-validation']['body_schema']['properties']['Arguments']
    Draft202012Validator(schema).validate(dict(sourceId='prisma-liste', canonicalType='MOD',
                                               publicationRef='bundle:1:sha256:' + 'a' * 64,
                                               practiceRef='390978ca-df5a-5662-8367-e8e45af9b093', limit=1))


def test_nested_enum_references():
    root = {'$defs': {'a/b': {'items': {'$ref': '#/$defs/n'}}, 'n': {'type': 'integer'}},
            'properties': {'enum': {'$ref': '#/$defs/a~1b'}, 'other': {'$ref': '#/$defs/n'}}}
    result = apisix_dialect(root)
    assert result['properties']['enum'] == {'items': {'type': 'integer'}}
    assert result['properties']['other'] == root['properties']['other']
    root['$defs']['n'] = {'$ref': '#/$defs/n'}
    with pytest.raises(ValueError):
        apisix_dialect(root)


ROW = json.loads(Path(__file__).with_name('fixtures').joinpath('lot-control.json').read_bytes())['csvRows'][0]
LOT = ROW['lot']
SCOPE = LOT['scope']
HEAD = dict(scope=SCOPE, partitionKey=LOT['partitionKey'])
BASE = dict(HEAD, sequenceNo=0, lotId=None, ingestionRunId=None, visibleHash=None, outcomeHash=None)
ID = '390978ca-df5a-5662-8367-e8e45af9b093'
SELECTOR = dict(sourceId=SCOPE['sourceId'], canonicalType=SCOPE['typeCode'], publicationRef=SCOPE['bundleRef'],
                practiceRef=ID, limit=1)


def digest(value):
    canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
    return 'sha256:' + hashlib.sha256(canonical).hexdigest()


# Protocol inputs, not mocks of unimplemented Onboarding responses.
INSTALLED = dict(tenant=SCOPE['tenant'], sourceId=SCOPE['sourceId'], bundleRef=SCOPE['bundleRef'],
                 candidateHash=digest('candidate'), attestationRef=ID)
GRANT = dict(publicationId=ID, lot=LOT, base=BASE, commandHash=digest(dict(lot=LOT)))
PREFLIGHT = dict(scope=SCOPE, withdrawalSequence=0, expiresAt='2026-01-15T10:00:00Z',
                 attestationExpiresAt='2026-01-15T10:00:00Z', bundleHash=LOT['bundleHash'],
                 generation='release:X\U0001f600', reserved=True, policyVerified=True, historyVerified=True,
                 newPractice=True, candidateHash=INSTALLED['candidateHash'], evidenceHash=digest('evidence'),
                 onboardingClient='fixture', gatewayCertificateSha256=digest('certificate'))
WRITES = {'lot-preflight': ('onboarding', 'ingestion/lot-preflights', 'ouf.ingestion.lot-preflight.write', PREFLIGHT),
          'lot-grant': ('ingestion', 'onboarding/lot-grants', 'ouf.onboarding.lot-grant.request', GRANT)}
READS = {f'udp-installed-{role}': (role, 'udp/mapping-compatibility/installed/' + role.upper(),
                                  f'ouf.udp.lot.{role}.installed.read', INSTALLED)
         for role in ('authorization', 'onboarding')}
READS.update({f'udp-lot-head-{role}': (role, 'udp/lot-head/' + role.upper(), f'ouf.udp.lot.{role}.head.read', HEAD)
              for role in ('authorization', 'onboarding', 'ingestion')})

READS['udp-lot-quarantine-onboarding'] = (
    'onboarding', 'udp/lot-quarantine/ONBOARDING', 'ouf.udp.lot.onboarding.quarantine.read', HEAD)
READS['ingestion-quarantines'] = (
    'onboarding', 'ingestion/operations/quarantines', 'ouf.ingestion.onboarding.quarantines.read', dict(sourceId=SCOPE['sourceId']))


def deliver(bundle, action, body=None, headers=None, claims=None, **options):
    route = bundle['row-model-' + action]
    role, path, scope, sample = (READS | WRITES)[action]
    assert route['uri'] == '/api/internal/v1/' + path and route['methods'] == ['POST']
    assert route['plugins']['openid-connect']['required_scopes'] == [scope]
    assert route['labels']['ouf-caller'] == role
    token = dict(workload(), tenant_id=SCOPE['tenant'], source_id=SCOPE['sourceId'],
                 azp=route['labels']['ouf-' + role + '-workload'], scope=scope)
    token.update(claims or {})
    if body is None:
        body = dict(sample, onboardingClient=token['azp']) if action == 'lot-preflight' else sample
    if headers is None:
        headers = {'Idempotency-Key': digest(body)} if action in WRITES else {}
    return gw.mediate(route, token, body, headers, **options)


@pytest.mark.parametrize('action', sorted(READS | WRITES))
def test_lot_protocol(bundle, action):
    route = bundle['row-model-' + action]
    limit = 65536 if action in WRITES else 4096
    assert route['plugins']['client-control']['max_body_size'] == limit
    assert route['plugins']['request-validation']['max_req_body_size'] == limit
    sent = deliver(bundle, action)
    doc = json.loads(sent.body)
    assert sent.headers.get(b'idempotency-key') == (digest(doc).encode() if action in WRITES else None)
    raw = json.dumps(doc, indent=2, ensure_ascii=False).encode().ljust(limit)
    assert deliver(bundle, action, raw=raw).body == raw
    for changes in (dict(raw=raw + b' '), dict(mtls=False), dict(uri=route['uri']+'?extra=1'),
                    dict(body=dict(doc, other=0)), dict(raw=b'{"extra":1,"extra":2,'+raw.strip()[1:]),
                    dict(headers={'Idempotency-Key': 'other'}), dict(claims={'source_id': 'other'}),
                    dict(claims={'scope': route['labels']['ouf-capability']+' extra'}),
                    dict(headers={'X-OUF-File-Hash': digest('bad')}),
                    dict(headers={'Accept': ['application/json']*2})):
        with pytest.raises(Denied):
            deliver(bundle, action, **changes)
    if action in WRITES:
        with pytest.raises(Denied):
            deliver(bundle, action, headers={})
    broken = deepcopy(route)
    broken['labels']['ouf-fetch-scope'] = WRITES['lot-grant'][2]
    with pytest.raises(Denied, match='503'):
        deliver({'row-model-' + action: broken}, action)


@pytest.mark.parametrize('action', ['ingestion-quarantines', 'udp-lot-quarantine-onboarding'])
def test_quarantine_read(bundle, action):
    route = bundle['row-model-' + action]
    head = bundle['row-model-udp-lot-head-onboarding']
    assert route['upstream']['timeout']['read'] == 15
    with pytest.raises(Denied, match='503'):
        deliver(bundle, action, tls=False)
    assert route['plugins']['limit-count'] == dict(head['plugins']['limit-count'], key=route['id'])
    assert route['plugins']['response-rewrite'] == head['plugins']['response-rewrite']
    for changes in (dict(claims=dict(scope='ouf.udp.lot.onboarding.head.read')),
                    dict(claims=dict(azp='test-udp'), certificate='udp'), dict(body={})):
        with pytest.raises(Denied):
            deliver(bundle, action, **changes)
    if action == 'udp-lot-quarantine-onboarding':
        for body in (dict(scope=SCOPE), dict(HEAD, scope=dict(SCOPE, tenant='other'))):
            with pytest.raises(Denied):
                deliver(bundle, action, body, claims=dict(source_id=None))
    else:
        for source in ('', 'a' * 201, 'a/b', 'a b'):
            with pytest.raises(Denied):
                deliver(bundle, action, dict(sourceId=source), claims=dict(source_id=None))


def test_lot_integrity_and_reconciliation(bundle):
    p = json.loads(deliver(bundle, 'lot-preflight').body)
    for changes in (dict(reserved=False), dict(onboardingClient='other'), dict(attestationExpiresAt='2026-01-15T09:00:00Z')):
        with pytest.raises(Denied):
            deliver(bundle, 'lot-preflight', dict(p, **changes))
    base = dict(BASE, lotId=gw.uid(), ingestionRunId=gw.uid(), sequenceNo=1, outcomeHash=digest('outcome'))
    base['visibleHash'] = digest(['visible', base['outcomeHash']])
    lot = dict(LOT, sequenceNo=2, baseVisibleHash=base['visibleHash'])
    body = dict(GRANT, base=base, lot=lot, commandHash=digest(dict(lot=lot)))
    first = deliver(bundle, 'lot-grant', body)
    again = deliver(bundle, 'lot-grant', body)
    assert first.body == again.body and first.headers[b'idempotency-key'] == again.headers[b'idempotency-key']
    for changes in (dict(base=dict(base, outcomeHash=digest('bad'))), dict(base=BASE),
                    dict(commandHash=digest(lot)), dict(base=dict(base, scope=dict(SCOPE, typeCode='other'))),
                    dict(receiptId=ID), dict(dueAt=p['expiresAt']), dict(scopeId=ID), dict(snapshotGeneration=1)):
        with pytest.raises(Denied):
            deliver(bundle, 'lot-grant', dict(body, **changes))


def search(bundle, args=SELECTOR, *, raw=None, scope='urban.object.search', actor='HUMAN'):
    route = bundle['execute-urban-object-search']
    assert route['plugins']['proxy-rewrite']['uri'] == '/api/udp/v1/objects/search'
    doc = request(args)
    doc['Identity']['ActorType'] = actor
    doc['RequestHash'] = digest(args)[7:]
    headers = {'X-OUF-Delegation': proof(dict(human(), scope=scope)), 'X-Correlation-ID': doc['CorrelationID'],
               'X-Tool-Attempt-ID': doc['AttemptID'], 'Idempotency-Key': doc['IdempotencyKey'],
               'X-OUF-UDP-Search-Receipt': 'forged'}
    engine = Engine(workload(), headers, doc)
    if raw is not None:
        engine.body = engine.body.replace(json.dumps(args).encode(), raw)
    schema = Draft202012Validator(route['plugins']['request-validation']['body_schema'])
    engine.modules[b'apisix.core'][b'schema'] = engine.lua.table_from(
        {b'check': lambda *_: schema.is_valid(json.loads(engine.body))})
    decode = engine.modules[b'cjson.safe'][b'decode']
    ctx = decode(json.dumps(dict(matched_route=dict(value=route), var={})).encode())
    plugins = route['plugins']
    for code in plugins['serverless-post-function']['functions']:
        engine.lua.execute(code.encode())(None, ctx)
    assert b'authorization' not in engine.headers and b'x-ouf-delegation' not in engine.headers
    token, signature = engine.headers[b'x-ouf-udp-search-receipt'].split(b'.')
    assert base64.urlsafe_b64decode(signature+b'===') == hmac.digest(
        KEY.encode(), b'ouf-udp-search-owner-v1.'+token, 'sha256')
    receipt = json.loads(base64.urlsafe_b64decode(token+b'==='))
    assert receipt['bodyHash'] == hashlib.sha256(engine.body).hexdigest()
    assert receipt['requestHash'] == doc['RequestHash'] and receipt['scope'] == scope
    assert receipt['subject'] == 'human-a' and receipt['tenant'] == 'tenant-a'
    if raw is not None:
        assert engine.body == raw
        assert ctx[b'var'][b'ouf_csv_search'] == b'1'
    else:
        assert json.loads(engine.body) == args
    hook = plugins['serverless-pre-function']
    assert hook['phase'] == 'body_filter'
    filter_body = engine.lua.execute(hook['functions'][0].encode())

    def response(status, data):
        ngx = engine.lua.globals()[b'ngx']
        ngx[b'status'] = status
        result = b''
        for chunk, eof in ((data[:15], False), (data[15:], True)):
            ngx[b'arg'] = engine.lua.table_from([chunk, eof])
            filter_body(None, ctx)
            result += ngx[b'arg'][1] or b''
        return result
    return response


def test_public_denial_only_on_csv_receipt(bundle):
    public = b'{"code":"UDP_READ_NOT_AUTHORIZED"}'
    assert search(bundle)(403, public[:-1] + b',"detail":"private"}') == public
    for data in (b'{"code":"PRIVATE"}', b'{"code":"PRIVATE",' + public[1:], b' '*4096 + public):
        assert search(bundle)(403, data) == b''
    for status in (401, 404, 408, 425, 429, 503):
        assert search(bundle)(status, public) == b''


def test_csv_original_bytes_and_human(bundle):
    raw = json.dumps(SELECTOR, indent=3).replace('prisma', r'prism\u0061').encode()
    send = search(bundle, raw=raw)
    receipt = dict(publicationRef=SCOPE['bundleRef'], lotId=LOT['lotId'], sequenceNo=1,
                   visibleHash=digest(['visible', digest('outcome')]), count=2, heldRows=8, state='VISIBLE')
    data = json.dumps(receipt).encode()
    assert send(200, data) == data
    assert search(bundle)(404, b'{"detail":"private"}') == b''
    assert search(bundle)(200, b' ' * 4097 + data) == b''
    assert search(bundle)(200, b'{"count":1,' + data[1:]) == b''
    missing = {name: value for name, value in receipt.items() if name != 'heldRows'}
    assert search(bundle)(200, json.dumps(missing).encode()) == b''
    for change in (dict(items=[]), dict(count=0), dict(heldRows=-1), dict(heldRows=1.5), dict(heldRows='8'), dict(heldRows=None), dict(publicationRef='other'), dict(state='NO_OBJECTS')):
        assert search(bundle)(200, json.dumps(dict(receipt, **change)).encode()) == b''
    assert search(bundle, dict(type='MOD', pageSize=2))(200, b'{"items":[]}') == b'{"items":[]}'
    for options in (dict(actor='SERVICE'), dict(scope='other'), dict(args=dict(SELECTOR, type='MOD')),
                    dict(args=dict(SELECTOR, limit=2)), dict(args=dict(SELECTOR, practiceRef='other')),
                    dict(raw=raw.replace(b'"limit": 1', b'"limit": 1.0')),
                    dict(raw=raw.replace(b'"limit": 1', b'"limit": 1, "limit": 1'))):
        with pytest.raises(Denied):
            search(bundle, **options)
