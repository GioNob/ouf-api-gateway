"""CSV_EXTERNAL_DISCOVERY_V2 on the released APISIX functions and the mandate worker."""
import json
import os
import unicodedata
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest

from tests import test_csv_discovery_gateway as batch
from tests import test_live_catalog as relay
from tests.test_live_catalog_gateway import gateway
from tests import test_gateway_1254 as v1
from tests.test_gateway_1254 import ARGS, DISCOVERY, Request, canonical, digest, dispatch, gw, signed_document
from tools.analysis_batch_protocol import verify_binding

V = json.loads((Path(__file__).parent / 'fixtures/external-v2.json').read_bytes())
HEADER = 'X-OUF-Semantic-Discovery-Receipt'
DOMAIN = 'ouf-semantic-discovery-owner-v1'
OPTIONS = dict(include_analysis_batch_start=True, include_row_model=True, include_row_model_v2=True,
               verified_meaning_terms=True)
TEMPORARY = (408, 425, 429, *range(500, 600))


def test_frozen():
    doc = V['metadata'].copy()
    assert doc.pop('evidenceHash') == 'sha256:' + digest(doc)
    assert doc['unitProfileRef'] == V['read']['unitProfileRef']
    assert doc['unitProfileRef']['schemaHash'] == 'sha256:' + digest(V['schema'])
    assert V['read']['batchId'] == digest(V['batchBasis'])
    assert V['semantic']['idempotencyKey'] == 'batch:' + digest(V['keyBasis'])
    assert V['discovery'] == dict(V['semantic'], meaningEvidence=V['verify'])


def test_disabled_and_prerequisites(tmp_path):
    with pytest.raises(ValueError):
        gw.generate(tmp_path, *ARGS, include_row_model_v2=True, csv_external_discovery_v2=True)
    for enabled, checksums in (
        (False, ('c48fce372a6c52cdbbcfa2f6596a3346e062c6ccd342b79c766b622b8bda9e26',
                 '9ddb2f43f42c00e85143999852496db438cfbdee75b132ac7f75b67477d899f2',
                 '24543fc08c7900ccd3c4848ff66db071c81d138c6ebf59adeaae75e3d353e7ce')),
        (True, ('14dac3a26bb4feb233e01681852e6eeed14d746acf88d9e4bcfd7b45cd32a865',
                '588e81cafefff955f0d553e422e589e07ac2b54a2fe162933b9ac0120ba7a79e',
                '975c6ebcd9fbb550243b6f5f030ba4d082b73574b1ff496676cbef22216b5f32')),
    ):
        options = dict(OPTIONS, verified_meaning_terms=enabled)
        gw.generate(tmp_path, *ARGS, **options)
        files = [tmp_path / f for f in ('bundle.json', 'manifest.json', 'SHA256SUMS')]
        before = [f.read_bytes() for f in files]
        if not enabled or unicodedata.unidata_version == '15.0.0':
            assert tuple(map(digest, before)) == checksums
        assert b'MeaningEvidenceV2' not in before[0]
        assert b'MeaningAuthorityV1' not in before[0] and b'meaning-metadata/current' not in before[0]
        gw.generate(tmp_path, *ARGS, **options, csv_external_discovery_v2=False)
        assert before == [f.read_bytes() for f in files]


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    folder = tmp_path_factory.mktemp('g1290')
    gw.generate(folder, *ARGS, **OPTIONS, csv_external_discovery_v2=True)
    return gw.resolve_routes(folder, ARGS, v2=True, exchange=False, overrides={
        'gateway.rowModel.meaningVerifyPort': '18080', 'gateway.rowModel.meaningTokenFile': '/run/test-token'})


def call(routes, args=None, answer=None, status=None, upstream=200, **kw):
    route = routes[DISCOVERY]
    req = Request(route, *dispatch(route, args or V['discovery']), **kw)
    req.answer = answer or V['metadata']
    req.status = upstream
    req.run(status)
    if status:
        assert HEADER.lower().encode() not in req.engine.headers
        assert not req.engine.request_context[b'ouf_meaning_admission']
    return req


def check_sent(raw, receipt, origin):
    doc = json.loads(raw)
    assert doc['Arguments'] == V['semantic']
    assert doc['IdempotencyKey'] == doc['Arguments']['idempotencyKey']
    assert doc['RequestHash'] == digest(doc['Arguments'])
    assert receipt['bodyHash'] == digest(raw)
    assert {k: receipt[k] for k in origin} == origin
    assert {k: doc['Arguments'][k] for k in V['projection']} == V['projection']
    assert not set(V['verify']).intersection(receipt.keys() - origin.keys())


def test_signed_bytes_and_fresh_admission(routes):
    for now in (1000, 1031):
        req = call(routes, now=now)
        verify, = req.calls
        assert verify[b'path'].endswith(b'/row-model/meaning-metadata/verify')
        assert verify[b'body'] == canonical(V['verify'])
        ticket = signed_document(verify[b'headers'][b'X-OUF-Source-Api-Receipt'], 'ouf-source-api-owner-v1.', 'cd'*32)
        assert ticket['bodyHash'] == digest(verify[b'body']) and ticket['tenant'] == 't1'
        receipt = signed_document(req.engine.headers[HEADER.lower().encode()], DOMAIN+'.', gw.OWNER_KEY)
        assert receipt['iat'] == now and now < receipt['exp'] <= min(ticket['exp'], now+30)
        check_sent(req.engine.body, receipt, V['receipt'])
        assert digest(req.engine.body.replace(b'colore', b'altro', 1)) != receipt['bodyHash']
    assert not call(routes, now=1061, status=403).calls


def test_mcp_transport_key_is_separate_from_semantic_key(routes):
    # executeTableReview supplies an independent invocation UUID.
    route = routes[DISCOVERY]
    doc, headers = dispatch(route, V['discovery'])
    doc['IdempotencyKey'] = headers['Idempotency-Key'] = gw.uid()
    req = Request(route, doc, headers)
    req.answer = V['metadata']
    sent = json.loads(req.run().body)
    assert sent['IdempotencyKey'] == doc['IdempotencyKey']
    assert sent['Arguments'] == V['semantic']


def test_tampering_and_downgrade(routes):
    args = V['discovery']
    for key in ('sampleValues','description','fileName','header','comment','rowClass','forceExternal','termsOrigin'):
        assert not call(routes, dict(args, **{key: 'x'}), status=400).calls
    for bad in (dict(args, intent='altro'), dict(args, meaningEvidence=V['metadata']),
                dict(args, meaningEvidence=dict(V['verify'], extra=True)),
                dict(args, idempotencyKey='analysis-batch-v1:'+'a'*64),
                dict(args, meaningEvidence=v1.fixture('d-discovery-request')['meaningEvidence']),
                v1.fixture('d-discovery-request'), V['semantic']):
        assert not call(routes, bad, status=400).calls
    for change in (dict(meaningTerms=['altro'], intent='altro'), dict(classTerms=['altro']),
                   *(dict(meaningEvidence=dict(V['verify'], **{key: value})) for key, value in (
                       ('ordinal', 0), ('revision', 3), ('practiceRef', gw.uid()), ('operationId', gw.uid()),
                       ('classificationGeneration', 4), ('evidenceHash', 'sha256:'+'1'*64)))):
        assert len(call(routes, dict(args, **change), status=403).calls) == 1
    doc, headers = dispatch(routes[DISCOVERY], args)
    raw = canonical(doc).replace(b'"ordinal":1', b'"ordinal":1,"ordinal":1')
    req = Request(routes[DISCOVERY], doc, headers, raw=raw)
    req.run(400)
    assert not req.calls


@pytest.mark.parametrize('route_id,key', [('row-model-read', 'read'), (DISCOVERY, 'discovery')])
def test_lexicon_waits(routes, route_id, key):
    route = routes[route_id]
    for status in TEMPORARY:
        req = Request(route, *dispatch(route, V[key]))
        req.status, req.answer = status, b'private'
        req.run(429 if status == 429 else 503)
        assert len(req.calls) == 1 and HEADER.lower().encode() not in req.engine.headers
        assert req.ngx[b'header'][b'Retry-After'] == b'137'
        assert json.loads(req.output[0]) == dict(V['waiting'], retryAfterSeconds=137,
                                                code='RATE_LIMITED' if status == 429 else V['waiting']['code'])


def test_recheck_after_pause(routes):
    wait = call(routes, upstream=503, status=503)
    assert json.loads(wait.output[0]) == dict(V['waiting'], retryAfterSeconds=137)
    assert len(wait.calls) == 1
    denied = call(routes, upstream=403, status=403)
    assert len(denied.calls) == 1
    assert json.loads(denied.output[0])['code'] == 'MEANING_ORIGIN_DENIED'
    assert json.loads(call(routes, upstream=409, status=409).output[0]) == V['stale']
    for response in (V['pending'], V['human'], V['local'], v1.fixture('d-meaning-metadata'),
                     canonical(V['metadata']).replace(b'"revision":2', b'"revision":2,"revision":2'),
                     dict(V['metadata'], assetId=gw.uid())):
        call(routes, answer=response, status=403)
    for edit in (dict(tenant='t2'), dict(field='COLUMN_MEANING_LABEL'), dict(policyVersion='old'),
                 dict(lexiconVersion='2026-02-31'), dict(sampleValues=['x'])):
        doc = dict(V['metadata'], **edit)
        del doc['evidenceHash']
        doc['evidenceHash'] = 'sha256:' + digest(doc)
        args = dict(V['discovery'], meaningEvidence=dict(V['verify'], evidenceHash=doc['evidenceHash']))
        call(routes, args, doc, 403)


def test_refusal_status_and_origin_configuration(routes):
    raw, retry, _ = v1.csv.refusals(routes[DISCOVERY], 503, b'{}', headers=[('Retry-After','90000')])
    assert json.loads(raw) == dict(V['waiting'], retryAfterSeconds=90000) and retry == b'90000'
    route = routes[DISCOVERY]
    req = Request(route, *dispatch(route, V['discovery']))
    req.engine.lua.execute(b'io.open = function() return nil end')
    req.run(403)
    assert not req.calls
    for cause, status in ((b'timeout', 503), (b'certificate verify failed', 403)):
        req = Request(route, *dispatch(route, V['discovery']))
        client = req.engine.modules[b'resty.http'][b'new']()
        client[b'connect'] = lambda *_: (None, cause)
        req.run(status)
        assert not req.calls


def test_closed_read_states(routes):
    route = routes['row-model-read']
    for key in ('metadata','pending','human','local'):
        req = Request(route, *dispatch(route, V['read']))
        req.answer = V[key]
        req.run(200)
        assert json.loads(req.output[0]) == V[key]
    for bad in (dict(V['human'], retryAfterSeconds=1), dict(V['local'], meaningTerms=['x']),
                dict(V['pending'], reasonCode='COLUMN_RESTRICTED'), v1.fixture('d-meaning-metadata')):
        req = Request(route, *dispatch(route, V['read']))
        req.answer = bad
        req.run(403)


def test_batch_each_attempt_rechecks(routes, tmp_path, monkeypatch):
    monkeypatch.setattr(batch, 'SCOPES', ' '.join(sorted(batch.SCOPES.split()+[batch.CSV_READ])))
    peers = batch.Peers()
    peers.start({True: routes})
    args = deepcopy(V['discovery'])
    doc = dict(V['metadata'], tenant=batch.TENANT, assetId=peers.plan['assetId'], unitProfileRef=batch.UNIT)
    del doc['evidenceHash']
    doc['evidenceHash'] = args['meaningEvidence']['evidenceHash'] = 'sha256:' + digest(doc)
    checks, sends = [], []
    status = 200

    def verify(path, raw, headers, *_, **kw):
        kw['before_send']()
        checks.append(raw)
        assert json.loads(raw) == args['meaningEvidence']
        return status, canonical(doc), {'Retry-After': '60'}

    def send(path, raw, headers, *_, **kw):
        kw['before_send']()
        receipt = verify_binding(headers[HEADER], b'y'*64, DOMAIN, 'denied')
        check_sent(raw, receipt, dict(V['receipt'], evidenceHash=doc['evidenceHash']))
        sends.append(raw)
        return 200, canonical(dict(requestId=peers.remote)), {}

    token = tmp_path/'service'
    token.write_bytes(b'service-token')
    peers.settings.meaning = SimpleNamespace(client=SimpleNamespace(post=verify), key=b'a'*64, token_file=str(token))
    peers.api.semantic = SimpleNamespace(send=send)
    peers.dispatch(batch.REMOTE, args, 400)
    peers.settings.csv_external_discovery_v2 = True
    peers.dispatch(batch.REMOTE, v1.fixture('d-discovery-request'), 400)
    peers.dispatch(batch.REMOTE, dict(args, description='x'), 400)
    assert not checks
    peers.dispatch(batch.REMOTE, args)
    peers.dispatch(batch.REMOTE, dict(args, intent='altro', meaningTerms=['altro']), 403)
    paused = len(checks) + len(TEMPORARY)
    for status in TEMPORARY:
        assert peers.dispatch(batch.REMOTE, args, 429 if status == 429 else 503) == V['waiting']
        assert peers.last_headers['retry-after'] == '60'
    assert len(checks) == paused and len(sends) == 1
    peers.now += 3 * 3600 * 1000
    peers.restart()
    peers.api.semantic = SimpleNamespace(send=send)
    status = 403
    peers.dispatch(batch.REMOTE, args, 403)
    assert len(checks) == paused + 1 and len(sends) == 1
    status = 409
    assert peers.dispatch(batch.REMOTE, args, 409) == V['stale']
    status = 200
    peers.dispatch(batch.REMOTE, args)
    assert len(checks) == paused + 3 and len(sends) == 2

    def late_send(*a, **kw):
        peers.now += 5000
        return send(*a, **kw)

    peers.api.semantic = SimpleNamespace(send=late_send)
    peers.dispatch(batch.REMOTE, args, 403)
    peers.view.update(state='REVOKED', version=2)
    peers.dispatch(batch.REMOTE, args, 403)
    assert len(checks) == paused + 4 and len(sends) == 2


def test_expiry_in_verification(routes):
    route = routes[DISCOVERY]
    req = Request(route, *dispatch(route, V['discovery']))
    req.answer = V['metadata']
    client = req.engine.modules[b'resty.http'][b'new']()
    post = client[b'request']

    def delayed(*args):
        reply = post(*args)
        req.ngx[b'time'] = lambda: 1030
        return reply

    client[b'request'] = delayed
    req.run(403)
    assert len(req.calls) == 1 and HEADER.lower().encode() not in req.engine.headers
    assert len(call(routes, now=1031).calls) == 1


def test_local_request_never_gets_external_origin(routes):
    local = {k: v for k, v in V['semantic'].items() if k not in ('meaningTerms', 'classTerms')}
    req = call(routes, local)
    assert not req.calls
    receipt = signed_document(req.engine.headers[HEADER.lower().encode()], DOMAIN+'.', gw.OWNER_KEY)
    assert not set(receipt).intersection(V['receipt'])


def test_provider_bytes(gateway):
    """Replay the actual form captured from Semantic LiveCatalogProvider on this vector."""
    capture = json.loads((Path(__file__).parent / 'fixtures/external-v2-sparql.json').read_bytes())
    form, = capture['forms']
    g = gateway.globals()
    g.body = form
    g.headers['content-length'] = str(len(form))
    g.headers['x-ouf-semantic-discovery-receipt'] = 'private'
    assert g.admit() == 200 and set(g.sent.headers) == {'Host', 'Content-Length', 'Content-Type'}
    assert g.sent.body == form
    live = relay.Live()
    try:
        live.setUp()
        live.entry.update(graph=capture['graph'], namespaces=capture['namespaces'], metadataPrefixes=[])
        live.open()
        for bad in ('sampleValues', 'fileName', 'meaningEvidence', 'description'):
            assert live.app.handle('POST', g.sent.path, (form+'&'+bad+'=private').encode()).status == 403
        assert not live.wire.sent and not live.wire.resolved
        assert live.app.handle('POST', g.sent.path, g.sent.body.encode()).status == 200
        head, body = b''.join(live.wire.sent).split(b'\r\n\r\n')
        assert b'x-ouf-' not in head.lower() and b'authorization:' not in head.lower()
        query, = parse_qs(form)['query']
        assert body == relay.form(query)
        assert "'color*'" in query and 'private' not in query
        assert all(k not in query for k in (*V['verify'], *V['receipt'], 'practiceRef', 'sourceId', 'tenant'))
    finally:
        live.doCleanups()


def test_postgres_generation(routes):
    """Compare two synthetic ALLOWED owner documents to the append-only V140 records."""
    dsn = os.getenv('OUF_TEST_DISCOVERY_DSN')
    if not dsn:
        pytest.skip('requires isolated Onboarding V140 and OUF_TEST_DISCOVERY_DOCUMENTS')
    import psycopg
    previous, current = json.loads(Path(os.environ['OUF_TEST_DISCOVERY_DOCUMENTS']).read_bytes())
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.read_only = True
        rows = db.execute("""
            select revision, generation, operation_id::text, evidence_hash, policy_version, lexicon_version
              from ouf_onboarding.csv_discovery_eligibility
             where practice_id=%s and ordinal=%s
             order by generation desc limit 2
        """, (current['practiceRef'], current['ordinal'])).fetchall()
    assert len(rows) == 2
    for doc, row in zip((current, previous), rows):
        assert tuple(doc[k] for k in ('revision','classificationGeneration','operationId','evidenceHash',
                                      'policyVersion','lexiconVersion')) == row
        assert doc['tenant'] == 't1' and doc['practiceRef'] == current['practiceRef']
        assert doc['ordinal'] == current['ordinal']
        proof = {k: doc[k] for k in V['verify'] if k != 'contract'}
        args = dict(V['semantic'], meaningEvidence=dict(proof, contract='MeaningEvidenceV2'),
                    intent=' '.join(doc['meaningTerms']), meaningTerms=doc['meaningTerms'], classTerms=doc['classTerms'])
        wait = call(routes, args, upstream=501, status=503)
        assert json.loads(wait.output[0]) == dict(V['waiting'], retryAfterSeconds=137)
        call(routes, args, current, None if doc is current else 403)
