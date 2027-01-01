"""Semantic service rechecks current authority through the released Lua."""
import io
import json
import os
import unicodedata
from pathlib import Path

import pytest

from tests.test_csv_version import refusals
from tests.test_gateway_1290 import ARGS, V, Request, canonical, digest, gw, routes, signed_document
from tools.oidc_availability import oidc_options
from tools.owner_timeouts import OWNER_READ_SECONDS
from tools.release_options import RESERVED, arguments, load

NAME = 'row-model-meaning-current'
PATH = '/api/internal/v2/onboarding/row-model/meaning-metadata/current'
SCOPE = 'ouf.onboarding.row-model.evidence.read'
FIELDS = ('operationId', 'classificationGeneration', 'evidenceHash')


def selector(doc):
    return dict(contract='MeaningAuthorityV1', **{k: doc[k] for k in FIELDS})


QUERY = dict(selector(V['metadata']), tenantId='t1')
CURRENT = dict(selector(V['metadata']), state='CURRENT')


def test_published_inventory(tmp_path):
    flags = load()
    assert '--csv-external-discovery-v2' in flags
    settings = vars(arguments().parse_args(['--output', '.', '--workflow-path', '-', '--run-id', '1', *flags]))
    options = {k: v for k, v in settings.items() if k not in RESERVED}
    options['csv_external_discovery_v2'] = False
    gw.generate(tmp_path, *ARGS, **options)
    files = [tmp_path / f for f in ('bundle.json', 'manifest.json', 'SHA256SUMS')]
    before = [f.read_bytes() for f in files]
    if unicodedata.unidata_version == '15.0.0':
        assert list(map(digest, before)) == [
            'a5e72569cae5e590a65d9200c3984f5c93c7cb6c010bea4786af3d22a0268f70',
            'c12db5fb34e224af5892cc9997ed4a851c3258e404c5ff7a4fad247596187ab7',
            '86acfe1124a592fbb72b57a1a417d1b52edfc7712da479b71962b43b51204b23']
    assert PATH.encode() not in before[0] and b'MeaningAuthorityV1' not in before[0]
    options['csv_external_discovery_v2'] = True
    gw.generate(tmp_path, *ARGS, **options)

    def inventory(data):
        return {r['id']: r['body'] for r in json.loads(data)['resources']}

    old, new = inventory(before[0]), inventory(files[0].read_bytes())
    assert digest(new[NAME]) == '35654d0e32aac17eea8cf885465f0dc4c153015675ea383a4f0121770c04ed4c'
    assert new.keys() - old.keys() == {NAME, 'row-model-discovery-proof', 'semantic-human-proposal-adopt'}
    assert {k for k in old if old[k] != new[k]} == {
        'row-model-read', 'mcp-semantic-discovery-request', 'row-model-discovery-assess',
        'row-model-propose', 'row-model-reconcile', 'codelist-propose', 'trusted-human-onboarding-review'}
    options['csv_external_discovery_v2'] = False
    gw.generate(tmp_path, *ARGS, **options)
    assert before == [f.read_bytes() for f in files]


def test_route(routes):
    route = routes[NAME]
    assert route['methods'] == ['POST'] and route['uri'] == PATH and route['host'] == 'private-host'
    assert route['labels']['ouf-exposure'] == 'internal' and route['labels']['ouf-caller'] == 'semantic'
    upstream = route['upstream']
    assert upstream['scheme'] == 'https' and upstream['retries'] == 0
    assert upstream['nodes'][0]['host'] == routes['row-model-read']['upstream']['nodes'][0]['host']
    assert route['labels']['ouf-verify-port'] == '18080'
    assert upstream['timeout']['read'] == OWNER_READ_SECONDS[NAME] == 15
    plugins = route['plugins']
    assert plugins['openid-connect']['required_scopes'] == [SCOPE]
    assert plugins['openid-connect']['_meta'] == oidc_options()['_meta']
    assert plugins['client-control']['max_body_size'] == 1024
    limit = plugins['limit-count']
    assert limit['key'] == NAME and limit['count'] > 0 and limit['time_window'] > 0
    assert limit['rejected_code'] == 429 and limit['_meta']['priority'] > -2000


def request(routes, doc=QUERY, *, claims=None, certificate='semantic', now=1000, **kw):
    route = routes[NAME]
    actor = dict(azp=route['labels']['ouf-semantic-workload'], exp=now+120)
    actor.update(claims or {})
    req = Request(route, doc, claims=actor, certificate=certificate, now=now, **kw)
    req.answer = CURRENT
    return req


@pytest.mark.parametrize('state', ['CURRENT', 'REVOKED', 'STALE'])
def test_signed_service_only(routes, state):
    req = request(routes, raw=canonical(QUERY).ljust(1024), claims={'exp': 1012},
                  headers={'X-OUF-Source-Api-Receipt': 'fake', 'X-OUF-Delegation': 'fake', 'Cookie': 'private',
                           'X-Correlation-ID': 'private', 'Accept': 'private', 'X-Extra': 'private'})
    answer = dict(CURRENT, state=state)
    req.answer = canonical(answer).ljust(1024)
    req.run(200)
    assert json.loads(req.output[0]) == answer and req.ngx[b'header'][b'Cache-Control'] == b'no-store'
    sent, = req.calls
    assert sent[b'method'] == b'POST' and sent[b'path'] == PATH.encode() and sent[b'body'] == canonical(QUERY)
    headers = sent[b'headers']
    assert set(headers) == {b'Authorization', b'Accept', b'Content-Type', b'X-OUF-Source-Api-Receipt'}
    assert headers[b'Authorization'] == b'Bearer service-token'
    assert headers[b'Accept'] == headers[b'Content-Type'] == b'application/json'
    proof = signed_document(headers[b'X-OUF-Source-Api-Receipt'], 'ouf-source-api-owner-v1.', 'cd'*32)
    assert proof['bodyHash'] == digest(sent[b'body']) and proof['path'] == PATH and proof['method'] == 'POST'
    assert proof['workload'] == routes[NAME]['labels']['ouf-semantic-workload']
    assert proof['capability'] == 'ouf.onboarding.meaning-metadata.current'
    assert proof['issuer'] == gw.ISSUER and proof['audience'] == gw.AUDIENCE
    assert proof['roles'] == '' and 'acr' not in proof
    assert proof['subject'] == 'service' and proof['tenant'] == 't1' and proof['scope'] == SCOPE
    assert proof['iat'] == 1000 and proof['exp'] == 1012 and proof['idempotencyKey'] == QUERY['operationId']


def test_admission_errors(routes):
    for status in (401, 403, 429, 503):
        raw, hint, _ = refusals(routes[NAME], status, b'private')
        assert b'private' not in raw
        assert json.loads(raw)['retryable'] == (status in (429, 503))
        assert bool(hint) == (status in (429, 503))


def test_denied_before_owner(routes):
    for who in ('onboarding', 'mcp', 'ingestion', 'udp'):
        req = request(routes, claims={'azp': routes[NAME]['labels']['ouf-'+who+'-workload']}, certificate=who)
        req.run(403)
        assert not req.calls
    for claims in (dict(ouf_actor_type='HUMAN'), dict(client_id='other'), dict(scope=SCOPE+' extra'),
                   dict(iss='other'), dict(aud='other'), dict(exp=999), dict(tenant_id='other'), dict(source_id='s')):
        req = request(routes, claims=claims)
        req.run(403)
        assert not req.calls
    req = request(routes, certificate='mcp')
    req.run(403)
    assert not req.calls
    req = request(routes)
    req.ngx[b'var'][b'request_uri'] = PATH.encode()+b'?secret=x'
    req.run(400)
    assert not req.calls


def invalid(doc):
    yield b'{'
    yield b'[]'
    yield b'{}{}'
    for key in doc:
        yield {k: v for k, v in doc.items() if k != key}
        yield dict(doc, **{key: None})
    for field in ('practiceRef', 'revision', 'ordinal', 'meaningTerms', 'user', 'header', 'fileName'):
        yield dict(doc, **{field: 'private'})
    yield dict(doc, contract='MeaningEvidenceV2')
    yield dict(doc, operationId='bad')
    yield dict(doc, operationId='00000000-0000-0000-0000-000000000000')
    yield dict(doc, evidenceHash='sha256:'+'x'*64)
    for n in (False, 0, '3', 3.0, 2147483648):
        yield dict(doc, classificationGeneration=n)
    yield b'{"operation\\u0049d":"private",'+canonical(doc)[1:]


def test_closed_request(routes):
    for value in invalid(QUERY):
        req = request(routes, raw=value if isinstance(value, bytes) else canonical(value))
        req.run(400)
        assert not req.calls
    req = request(routes, raw=canonical(QUERY).ljust(1025))
    req.run(413)
    assert not req.calls


def test_closed_response(routes):
    for value in (*invalid(CURRENT), dict(CURRENT, state='WAIT'), dict(CURRENT, tenantId='t1'),
                  dict(CURRENT, operationId=gw.uid()), dict(CURRENT, classificationGeneration=4),
                  dict(CURRENT, evidenceHash='sha256:'+'a'*64), canonical(CURRENT).ljust(1025)):
        req = request(routes)
        req.answer = value
        req.run(403)
        assert b'private' not in req.output[0] and not json.loads(req.output[0])['retryable']


@pytest.mark.parametrize('status', [408, 425, 429, *range(500, 600)])
def test_wait_and_fresh_recheck(routes, status):
    req = request(routes)
    req.status, req.answer = status, b'private'
    # Never use ngx.exit(408): nginx would close the socket.
    req.run(200 if status == 408 else status)
    assert req.ngx[b'status'] == status and req.ngx[b'header'][b'Retry-After'] == b'137'
    assert len(req.calls) == 1 and json.loads(req.output[0])['retryable'] and b'private' not in req.output[0]


def test_after_pause(routes):
    initial = request(routes)
    initial.run(200)
    wait = request(routes)
    wait.status = 503
    wait.run(503)
    later = request(routes, now=11800)
    later.answer = dict(CURRENT, state='REVOKED')
    later.run(200)
    assert len(later.calls) == 1 and json.loads(later.output[0]) == later.answer


def test_refusals_and_timeout(routes):
    for status in (201, 204, 301, 401, 403, 409, 422):
        req = request(routes)
        req.status = status
        req.run(403)
        assert not json.loads(req.output[0])['retryable']
    req = request(routes)
    req.engine.modules[b'resty.http'][b'new']()[b'connect'] = lambda *_: (None, b'timeout')
    req.run(503)
    assert not req.calls and json.loads(req.output[0])['retryable']


@pytest.mark.parametrize('hint,expected', [(b'00045', b'00045'), (b'0', b'0'), (b'90000', b'90000'),
                                           (b'invalid', b'5'), (b'30\r\nX: private', b'5'),
                                           (b'Fri, 01 Jan 2027 00:00:00 GMT', b'Fri, 01 Jan 2027 00:00:00 GMT')])
def test_retry_after(routes, hint, expected):
    req = request(routes)
    req.status = 503
    req.ngx[b'parse_http_time'] = lambda v: 1798761600 if v.startswith(b'Fri, ') else None
    client = req.engine.modules[b'resty.http'][b'new']()
    post = client[b'request']

    def reply(*args):
        response = post(*args)
        response[b'headers'][b'Retry-After'] = hint
        return response

    client[b'request'] = reply
    req.run(503)
    assert req.ngx[b'header'][b'Retry-After'] == expected


def test_stream_and_deadline(routes):
    for cause, status in (('oversize', 403), ('framing', 403), ('encoded', 403), ('media', 403),
                          ('expired', 403), ('timeout', 503), ('chunked', 200)):
        req = request(routes)
        client = req.engine.modules[b'resty.http'][b'new']()
        post = client[b'request']

        def send(*args):
            response = post(*args)
            headers = response[b'headers']
            headers[b'Content-Length'] = None
            headers[b'Transfer-Encoding'] = b'chunked'
            if cause == 'framing':
                headers[b'Transfer-Encoding'] = b'gzip'
            if cause == 'media':
                headers[b'Content-Type'] = b'text/plain'
            if cause == 'encoded':
                headers[b'Content-Encoding'] = b'gzip'
            stream = io.BytesIO(canonical(CURRENT).ljust(1025 if cause == 'oversize' else 1024))

            def read(n):
                if cause == 'expired':
                    req.ngx[b'time'] = lambda: 1031
                if cause == 'timeout':
                    return None, b'timeout'
                return stream.read(min(n, 37))

            response[b'body_reader'] = read
            return response

        client[b'request'] = send
        req.run(status)
        assert len(req.calls) == 1
        if status == 200:
            assert json.loads(req.output[0]) == CURRENT


def test_token_rotation_and_private_connection(routes):
    req = request(routes)
    req.engine.lua.execute(b'io.open = function() return nil end')
    req.run(403)
    assert not req.calls
    req = request(routes)
    req.engine.lua.execute(b"io.open=function() return {read=function() return 'next-token' end,close=function() end} end")
    client = req.engine.modules[b'resty.http'][b'new']()
    connect = client[b'connect']

    def check(client, options):
        assert options[b'port'] == 18080
        assert options[b'host'] == routes[NAME]['upstream']['nodes'][0]['host'].encode()
        return connect(client, options)

    client[b'connect'] = check
    req.run(200)
    assert req.calls[0][b'headers'][b'Authorization'] == b'Bearer next-token'


class TestMeaningAuthority:
    def test_postgres_generation(self, routes):
        """Read the real stored selector, simulate the owner and reject a crossed generation."""
        dsn = os.getenv('OUF_TEST_DISCOVERY_DSN')
        if not dsn:
            pytest.skip('requires isolated Onboarding V140 and OUF_TEST_DISCOVERY_DOCUMENTS')
        import psycopg
        previous, current = json.loads(Path(os.environ['OUF_TEST_DISCOVERY_DOCUMENTS']).read_bytes())
        with psycopg.connect(dsn, connect_timeout=5) as db:
            db.read_only = True
            rows = db.execute("""
                select operation_id::text, generation, evidence_hash from ouf_onboarding.csv_discovery_eligibility
                 where practice_id=%s and ordinal=%s order by generation desc limit 2
            """, (current['practiceRef'], current['ordinal'])).fetchall()
        assert rows == [tuple(doc[k] for k in FIELDS) for doc in (current, previous)]
        for doc, state in ((current, 'CURRENT'), (previous, 'STALE')):
            req = request(routes, dict(selector(doc), tenantId=doc['tenant']))
            req.answer = dict(selector(doc), state=state)
            req.run(200)
            assert json.loads(req.output[0]) == req.answer
        req = request(routes, dict(selector(previous), tenantId=previous['tenant']))
        req.answer = dict(selector(current), state='CURRENT')
        req.run(403)
