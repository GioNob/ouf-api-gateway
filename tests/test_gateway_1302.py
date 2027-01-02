"""Offline CSV proof, THS adoption and supplementary delivery on generated APISIX hooks."""
import json
import os
from pathlib import Path

import pytest

from tests import test_csv_discovery_gateway as csv, test_codelist_exchange as exchange
from tests.test_codelist_meaning_review import seal
from tests.test_csv_release_routes import routes
from tests.test_csv_version import ask, refusals
from tests.test_execute_delegation import Denied, Engine, human
from tests.test_gateway_1290 import ARGS, OPTIONS, Request, canonical, digest, gw, signed_document
from tests.test_gateway_1109 import receipt, stop

FIXTURES = Path(__file__).parent / 'fixtures'
P = json.loads((FIXTURES / 'owner-proof-tenant.json').read_bytes())
M = json.loads((FIXTURES / 'd-delivery-v2.json').read_bytes())
O = json.loads((FIXTURES / 'offers-v2.json').read_bytes())
PROOF = 'row-model-discovery-proof'
ADOPT = 'semantic-human-proposal-adopt'
COMMAND = dict(Arguments=O['adoption'], TableContext=O['adoptionContext'])
SCOPE = 'ouf.semantic.discovery'
HEADER = b'x-ouf-semantic-proposal-receipt'


def test_vectors():
    for k in ('delivery', 'recorded', 'noMatch', 'unknown', 'reconcile'):
        assert O[k] == M[k]
    assert M['reconcile']['requestHash'] == M['unknown']['requestHash'] == 'sha256:'+digest(['PROPOSE', M['delivery']])
    assert M['delivery']['discoveryUpdate']['configurationHash'] == 'sha256:'+digest(M['config'])
    for query, answer in [('query', 'verified'), ('completeQuery', 'complete')]:
        assert P[answer]['requestHash'] == 'sha256:'+digest(P[query])
    assert P['verified']['context'] == COMMAND['TableContext']
    assert P['verified']['analysisId'] == COMMAND['Arguments']['analysisId']
    assert P['verified']['assessment'] == O['assessmentResponse']
    assert P['query']['bindingHash'] == M['delivery']['discoveryUpdate']['offer']['bindingHash']
    if checkout := os.getenv('OUF_SEMANTIC_CHECKOUT'):
        assert P == json.loads((Path(checkout) / 'src/test/resources/discovery/owner-proof-tenant.json').read_bytes())


@pytest.mark.parametrize('query,answer', [('query', 'verified'), ('completeQuery', 'complete')])
def test_service_read(routes, query, answer):
    route = routes[PROOF]
    assert route['uri'] == '/api/internal/v2/semantic/csv-discovery/proof'
    assert route['upstream']['nodes'] == routes['row-model-catalog']['upstream']['nodes']
    assert route['upstream']['retries'] == 0 and route['upstream']['scheme'] == 'https'
    plugins = route['plugins']
    assert plugins['limit-count']['key'] == PROOF
    assert plugins['openid-connect']['required_scopes'] == ['ouf.semantic.row-model.read']
    req = Request(route, P[query], headers={'Cookie': 'private', 'X-OUF-Delegation': 'private'})
    req.answer = canonical(P[answer]).ljust(65536)
    req.run(200)
    assert json.loads(req.output[0]) == P[answer] and req.ngx[b'header'][b'Cache-Control'] == b'no-store'
    call, = req.calls
    assert call[b'path'] == route['uri'].encode() and call[b'body'] == canonical(P[query])
    assert set(call[b'headers']) == {b'Accept', b'Content-Type', b'Authorization'}
    assert call[b'headers'][b'Authorization'] == req.engine.headers[b'authorization']


def test_proof_admission(routes):
    route = routes[PROOF]
    for claims in [dict(ouf_actor_type='HUMAN'), dict(scope='other'), dict(source_id='s'), dict(tenant_id='other'),
                   dict(azp=gw.MCP), dict(exp=999)]:
        req = Request(route, P['query'], claims=claims, certificate='mcp' if 'azp' in claims else 'onboarding')
        req.run(403)
        assert not req.calls
    req = Request(route, P['query'], certificate='semantic')
    req.run(403)
    assert not req.calls
    for value in [dict(P['query'], state='NO_MATCH'), dict(P['completeQuery'], requestId=gw.uid()),
                  dict(P['query'], classificationGeneration=3.0), dict(P['query'], header='private'),
                  b'{"state":"NO_MATCH",'+canonical(P['query'])[1:]]:
        req = Request(route, P['query'], raw=value if isinstance(value, bytes) else canonical(value))
        req.run(400)
        assert not req.calls


def test_proof_boundaries_and_resume(routes):
    route = routes[PROOF]
    req = Request(route, P['query'], raw=canonical(P['query']).ljust(65537))
    req.run(413)
    assert not req.calls
    req = Request(route, P['query'])
    req.status = 501
    req.run(501)
    later = 1000 + 30 * 3600
    for status in (200, 403):
        req = Request(route, P['query'], now=later, claims={'exp': later + 120})
        req.status, req.answer = status, P['verified']
        req.run(status)
        assert len(req.calls) == 1
    req = Request(route, P['query'])
    doc = P['verified']
    fit = doc['assessment']
    evidence = list(fit['evidence'])
    evidence[1] = dict(evidence[1], details=dict(evidence[1]['details'], nonNullCount=4, invalidCount=0))
    req.answer = dict(doc, assessment=dict(fit, evidence=evidence))
    req.run(200)


def test_proof_closed_and_bound(routes):
    doc = P['verified']
    legacy = json.loads((FIXTURES / 'owner-proof-proposal.json').read_bytes())
    for answer in [legacy['verified'], dict(doc, requestHash=P['complete']['requestHash']), dict(doc, label=None),
                   dict(doc, assessment=dict(doc['assessment'], assessRef=gw.uid())),
                   dict(doc, context=dict(doc['context'], extra=True)),
                   dict(doc, assessment=dict(doc['assessment'], verdict='INCOMPATIBLE')),
                   dict(doc, assessment=dict(doc['assessment'], evidence=[dict(doc['assessment']['evidence'][0], extra=1)])),
                   canonical(doc).ljust(65537), b'{"label":"private",'+canonical(doc)[1:]]:
        req = Request(routes[PROOF], P['query'])
        req.answer = answer
        req.run(403)
    req = Request(routes[PROOF], P['completeQuery'])
    req.answer = dict(P['complete'], complete=False)
    req.run(403)


@pytest.mark.parametrize('query,code', [('query', 'ASSESS_RECEIPT_EXPIRED'),
                                       ('query', 'DISCOVERY_RELEASE_CHANGED'),
                                       ('completeQuery', 'DISCOVERY_RELEASE_CHANGED')])
def test_proof_conflict(routes, query, code):
    req = Request(routes[PROOF], P[query])
    req.status, req.answer = 409, dict(status='REJECTED', code=code, retryable=False)
    req.run(409)
    assert json.loads(req.output[0]) == req.answer
    assert len(req.calls) == 1 and req.ngx[b'header'][b'Retry-After'] is None


def test_proof_invalid_conflict(routes):
    for bad in (b'', b'private', {'code': 'private'}, b'{"code":"DISCOVERY_RELEASE_CHANGED","code":"private"}',
                dict(status='WAITING', code='ASSESS_RECEIPT_EXPIRED', retryable=True),
                canonical({'code': 'DISCOVERY_RELEASE_CHANGED'}).ljust(65537)):
        req = Request(routes[PROOF], P['query'])
        req.status, req.answer = 409, bad
        req.run(403)
        assert json.loads(req.output[0]) == dict(status='REJECTED', code='DISCOVERY_OFFER_INVALID', retryable=False)


def test_proof_waits(routes):
    for status in (408, 425, 429, 500, 503, 504, 599, 403):
        req = Request(routes[PROOF], P['query'])
        req.status, req.answer = status, b'private'
        req.run(200 if status == 408 else status)
        assert req.ngx[b'status'] == status and len(req.calls) == 1 and b'private' not in req.output[0]
        waiting = status != 403
        assert json.loads(req.output[0])['retryable'] == waiting
        assert req.ngx[b'header'][b'Retry-After'] == (b'137' if waiting else None)
    assert refusals(routes[PROOF], 503, b'private')[1]
    req = Request(routes[PROOF], P['query'])
    req.engine.modules[b'resty.http'][b'new']()[b'connect'] = lambda *_: (None, b'timeout')
    req.run(503)
    assert not req.calls


def adoption(routes, command=COMMAND, key=O['adoption']['commandKey'], **claims):
    route = routes[ADOPT]
    identity = dict(human(), azp=route['labels']['ouf-ths-client-id'], scope=SCOPE, externalRoleRefs=['role-b','role-a'])
    identity.update(claims)
    engine = Engine(identity, {'Idempotency-Key': key, 'Cookie': 'private', 'Content-Type': 'application/json',
        'X-OUF-Semantic-Proposal-Receipt': 'fake', 'X-OUF-Delegation': 'fake'}, command, uri=route['uri'])
    ngx = engine.lua.globals()[b'ngx']
    ngx[b'var'][b'request_uri'] = route['uri'].encode()
    ngx[b'req'][b'get_method'] = lambda: b'POST'
    engine.lua.globals()[b'os'][b'getenv'] = {b'OWNER_KEY': gw.OWNER_KEY.encode()}.get
    gw.execute(engine, route, ('serverless-pre-function', 'serverless-post-function'))
    return engine


def test_ths_adoption(routes):
    route = routes[ADOPT]
    assert route['uri'] == '/api/semantic/v1/proposal-commands/adopt'
    assert route['plugins']['openid-connect']['required_scopes'] == [SCOPE]
    engine = adoption(routes, exp=1017)
    assert not {b'cookie', b'authorization', b'x-ouf-delegation'} & engine.headers.keys()
    signed = signed_document(engine.headers[HEADER], 'ouf-semantic-proposal-owner-v1.', gw.OWNER_KEY)
    body = json.loads(engine.body)
    fixture = json.loads((FIXTURES / 'ths-adopt-v2.json').read_bytes())
    assert fixture['command'] == COMMAND and canonical(fixture['envelope']) == engine.body
    assert signed['bodyHash'] == fixture['bodyHash']
    for k in COMMAND:
        assert body[k] == COMMAND[k]
    cap = SCOPE+'.adopt'
    assert body['GatewayBindingRef'] == 'capability://'+cap and body['OperationClass'] == 'COMMAND'
    assert body['Owner'] == 'semantic' and body['CapabilityID'] == signed['capability'] == cap
    assert signed['path'] == route['uri'] and signed['bodyHash'] == digest(engine.body)
    assert signed['actor'] == body['Identity']['ActorType'] == 'HUMAN'
    assert signed['subject'] == body['Identity']['PrincipalID'] == human()['sub']
    assert signed['tenant'] == body['Identity']['TenantID'] == human()['tenant_id']
    assert signed['scope'] == SCOPE and signed['roles'] == 'role-a role-b'
    assert signed['workload'] == routes['row-model-adopt']['labels']['ouf-mcp-workload']
    assert signed['exp'] == 1017 and signed['iat'] == 1000
    assert signed['idempotencyKey'] == body['IdempotencyKey'] == O['adoption']['commandKey']
    assert engine.headers[b'idempotency-key'] == signed['idempotencyKey'].encode()


def test_ths_refusals(routes):
    for bad in [dict(azp=gw.MCP), dict(ouf_actor_type='SERVICE'), dict(ouf_actor_type='AI_AGENT'),
                dict(externalRoleRefs=[]), dict(externalRoleRefs=None), dict(exp=999), dict(scope=SCOPE+'.adopt'),
                dict(aud='other'), dict(iss='other'), dict(client_id='other')]:
        with pytest.raises(Denied, match='403'):
            adoption(routes, **bad)
    with pytest.raises(Denied, match='409'):
        adoption(routes, key=gw.uid())
    for bad in [dict(COMMAND, Identity={}), dict(COMMAND, Arguments=dict(O['adoption'], candidateId=gw.uid())),
                dict(COMMAND, TableContext={}), O['adoption']]:
        with pytest.raises(Denied, match='400'):
            adoption(routes, bad)


def deliver(routes, args, response, expected=200):
    engine = csv.delegated(routes['row-model-propose'], csv.REVIEW, args, source=None)
    receipt(engine.headers[b'x-ouf-source-api-receipt'], engine.body, args['commandKey'])
    code, body, _ = ask(engine, engine.owner_hook, response)
    assert code == expected
    if code == 200:
        assert json.loads(body) == response


def reconcile(routes, args, response, expected=200):
    engine = csv.delegated(routes['row-model-reconcile'], csv.CSV_READ, args, source=None)
    code, body, _ = ask(engine, engine.owner_hook, response)
    assert code == expected
    if code == 200:
        assert json.loads(body) == response


def test_delivery(routes):
    deliver(routes, M['delivery'], M['recorded'])
    for state in ('NO_MATCH', 'QUEUED', 'SEARCHING', 'RETRY_WAIT', 'PARTIAL', 'BLOCKED', 'CANCELLED'):
        update = dict(M['noMatch'], state=state, reasonCode='SEARCH_COMPLETE' if state == 'NO_MATCH' else state)
        answer = dict(M['recorded'], sequence=5)
        del answer['offerId']
        deliver(routes, dict(M['delivery'], discoveryUpdate=update), answer)
    for reply in [M['unknown'], dict(M['recorded'], sequence=1), dict(M['recorded'], offerId=None),
                  dict(M['recorded'], operationId=gw.uid()), dict(M['recorded'], extra=True)]:
        deliver(routes, M['delivery'], reply, 502)
    for reply in (M['unknown'], M['recorded']):
        reconcile(routes, M['reconcile'], reply)
        reconcile(routes, M['reconcile'], dict(reply, commandKey=gw.uid()), 502)
    reconcile(routes, M['reconcile'], dict(M['unknown'], requestHash='sha256:'+'1'*64), 502)


def exchange_delivery(routes, args, response):
    q, s = stop()
    q['body'].update(Arguments=args, IdempotencyKey=args['commandKey'])
    q['headers']['Idempotency-Key'] = args['commandKey']
    return exchange.invoke(routes, 'PROPOSE', request=seal(q), response=dict(s, body=response))


def test_exchange_delivery(routes):
    status, body, _, calls, _ = exchange_delivery(routes, M['delivery'], M['recorded'])
    assert status == 200 and json.loads(body) == M['recorded']
    assert calls[0][b'headers'][b'Idempotency-Key'] == M['delivery']['commandKey'].encode()
    assert exchange_delivery(routes, M['delivery'], dict(M['recorded'], revision=1))[0] >= 400


@pytest.mark.parametrize('status,code', [(403, 'MEANING_ORIGIN_DENIED'), (409, 'DISCOVERY_CARD_STALE'),
                                        (409, 'DISCOVERY_RELEASE_CHANGED'),
                                        (409, 'ASSESS_RECEIPT_EXPIRED'), (422, 'DISCOVERY_OFFER_INVALID')])
def test_delivery_owner_refusals(routes, status, code):
    args = M['delivery']
    if code == 'DISCOVERY_RELEASE_CHANGED':
        args = dict(args, discoveryUpdate=M['noMatch'])
    problem = dict(status='REJECTED', code=code, retryable=False)
    if status != 403:
        problem['operationId'] = args['discoveryUpdate']['operationId']
    engine = csv.delegated(routes['row-model-propose'], csv.REVIEW, args, source=None)
    result, body, _ = ask(engine, engine.owner_hook, problem, status)
    assert result == status and json.loads(body) == problem
    q, s = stop()
    q['body'].update(Arguments=args, IdempotencyKey=args['commandKey'])
    q['headers']['Idempotency-Key'] = args['commandKey']
    result, body, *_ = exchange.invoke(routes, 'PROPOSE', request=seal(q), response=dict(s, body=problem, status=status))
    assert result == status and json.loads(body) == problem


def test_delivery_refusals(routes):
    args = M['delivery']
    u = args['discoveryUpdate']
    crossed = P['verified']['assessment']['terms'][0]['published']
    for bad in [dict(args, discoveryUpdate=dict(u, offer=dict(u['offer'], published=crossed))),
                dict(args, basis={}), dict(args, targetStop='INCOMPATIBLE'),
                *(dict(args, discoveryUpdate=change) for change in (
                    dict(u, state='NO_MATCH'), dict(u, ordinal=512), dict(u, sequence=0),
                    dict(u, offer=dict(u['offer'], label='forged')), dict(M['noMatch'], reasonCode='PARTIAL')))]:
        with pytest.raises(Denied):
            csv.delegated(routes['row-model-propose'], csv.REVIEW, bad, source=None)
        assert exchange_delivery(routes, bad, M['recorded'])[0] == 400
    for kw in [dict(source='foreign'), dict(source=None, padding=65537), dict(source=None, scope='wrong')]:
        with pytest.raises(Denied):
            csv.delegated(routes['row-model-propose'], csv.REVIEW, args, **kw)


def test_delivery_exact_counters(routes):
    limit = 2**53 - 1
    update = dict(M['delivery']['discoveryUpdate'], sequence=limit)
    args = dict(M['delivery'], discoveryUpdate=update)
    answer = dict(M['recorded'], sequence=limit, discoveryVersion=limit)
    deliver(routes, args, answer)
    assert exchange_delivery(routes, args, answer)[0] == 200
    deliver(routes, args, dict(answer, discoveryVersion=limit+1), 502)
    overflow = dict(args, discoveryUpdate=dict(update, sequence=limit+1))
    with pytest.raises(ValueError, match='JSON_UNSAFE_NUMBER'):
        csv.v2.H(overflow)
    # Also exercise a caller that bypasses the Row Model canonicalizer.
    with pytest.raises(Denied):
        csv.delegated(routes['row-model-propose'], csv.REVIEW, overflow, source=None,
                      request_hash=digest(json.dumps(overflow, sort_keys=True, separators=(',', ':')).encode()))


def test_switch_with_reader_and_exchange_profiles(tmp_path):
    opts = dict(OPTIONS, include_row_model_exchange=True, codelist_v3=True, csv_meaning_review=True,
                csv_reader_proofs=True)
    for enabled in (False, True):
        gw.generate(tmp_path, *ARGS, **opts, csv_external_discovery_v2=enabled)
        bundle = (tmp_path/'bundle.json').read_bytes()
        for marker in (PROOF, ADOPT, 'CsvDiscoveryProofV1', 'discoveryUpdate', 'ouf.csv.discovery-update.v1'):
            assert (marker.encode() in bundle) == enabled
        current = gw.resolve_routes(tmp_path, ARGS, v2=True, exchange=True, overrides={
            'gateway.rowModel.meaningVerifyPort': '18080', 'gateway.rowModel.meaningTokenFile': '/run/test-token'})
        if enabled:
            deliver(current, M['delivery'], M['recorded'])
            reconcile(current, M['reconcile'], M['unknown'])
            assert exchange_delivery(current, M['delivery'], M['recorded'])[0] == 200
        else:
            with pytest.raises(Denied):
                csv.delegated(current['row-model-propose'], csv.REVIEW, M['delivery'], source=None)
            assert exchange_delivery(current, M['delivery'], M['recorded'])[0] == 400
            reconcile(current, M['reconcile'], M['unknown'], 502)


def test_postgres_offer_journal(routes):
    """Use one synthetic delivery from Onboarding V142. Never read or modify live offers."""
    dsn = os.getenv('OUF_TEST_DISCOVERY_DSN')
    if not dsn:
        pytest.skip('requires isolated Onboarding V142 and OUF_TEST_DISCOVERY_COMMAND')
    import psycopg
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.read_only = True
        row, = db.execute("""
            select request, request_hash, receipt from ouf_onboarding.csv_discovery_offer
             where command_key=%s and request ? 'discoveryUpdate'
        """, (os.environ['OUF_TEST_DISCOVERY_COMMAND'],)).fetchall()
    args, fingerprint, reply = row
    assert fingerprint == 'sha256:'+digest(['PROPOSE', args])
    update = args['discoveryUpdate']
    if update['state'] in ('CANDIDATE_AVAILABLE', 'NO_MATCH'):
        problem = dict(status='REJECTED', code='DISCOVERY_RELEASE_CHANGED', retryable=False,
                       operationId=update['operationId'])
        engine = csv.delegated(routes['row-model-propose'], csv.REVIEW, args, source=None)
        status, body, _ = ask(engine, engine.owner_hook, problem, 409)
        assert status == 409 and json.loads(body) == problem
    deliver(routes, args, reply)
    lookup = {k:args[k] for k in ('commandKey','practiceRef','batchId','analysisId')}
    reconcile(routes, dict(lookup, operation='PROPOSE', requestHash=fingerprint), reply)
