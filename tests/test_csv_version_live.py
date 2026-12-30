"""The failures of a version, inside the production APISIX image. The Lua suite cannot show what nginx really sends."""
import json
import ssl
import threading
import time
from copy import deepcopy

import jwt
import pytest

from tests import test_large_files as large
from tests.test_codelist_exchange import INVALID as INVALID_CODELIST
from tests.test_codelist_exchange_live import SERVICE, Bench, der, pytestmark, wire
from tests.test_codelist_triple import CASES
from tests.test_csv_version import DELEGATION, OWNER_HEADER, PAGE, PAGE_BYTES, check_receipt, delegation, signed
from tests.test_csv_version import FAILURES, INVALID, LIMITED, REPLACE, UNAVAILABLE, versioned_exchange

FINISH, GROUP, DIFFERENCES = ('row-model-csv-version-' + op for op in ('finish', 'group', 'differences'))
ARGUMENTS = b'{"code":"ROW_ARGUMENTS","status":"REJECTED"}'
DENIED = b'{"code":"CSV_AUTHORITY","status":"REJECTED"}'


@pytest.fixture(scope='module')
def bench(tmp_path_factory):
    routes = large.resolved(tmp_path_factory, csv_version=True, csv_max_rows=100000, csv_concurrency=1)
    bench = Bench(tmp_path_factory.mktemp('versions'), routes, (FINISH, GROUP, DIFFERENCES, 'row-model-create'))
    bench.routes[DIFFERENCES]['plugins']['limit-count'].update(count=1, time_window=47)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*bench.ca.issue(SERVICE))
    # The owner reads the certificate of the Gateway and refuses its absence with CSV_AUTHORITY.
    context.load_verify_locations(bench.ca.path)
    context.verify_mode = ssl.CERT_OPTIONAL
    bench.service.context = context
    yield bench
    bench.close()


def ask(bench, name, raw, *, role='onboarding', bearer=True, extra=None, **claims):
    route, now = bench.routes[name], int(time.time())
    token = dict(iss=bench.issuer_url, aud=bench.audience, iat=now, exp=now + 120, sub='service-' + role,
                 azp=route['labels'][f'ouf-{role}-workload'], scope=' '.join(route['plugins']['openid-connect']['required_scopes']),
                 ouf_actor_type='SERVICE', tenant_id='test', **claims)
    headers = {'Host': 'exchange.invalid', 'Content-Type': 'application/json'}
    headers.update(extra or {})
    if bearer:
        headers['Authorization'] = 'Bearer ' + jwt.encode(token, bench.signer, 'RS256', {'kid': 'fixture'})
    status, body = bench.send('POST', route['uri'], raw, headers, role)
    assert bench.headers.get_content_type() == 'application/json'
    return status, body, bench.headers['Retry-After']


def test_failures_through_apisix(bench):
    def owner(status, body, delay):
        raw = body if isinstance(body, bytes) else wire(body)
        bench.service.answer = (status, {'Content-Type': 'application/json',
                                         **({'Retry-After': delay} if delay else {})}, raw)

    def text(expected):
        return expected[0], expected[1], expected[2] and expected[2].decode()

    finish, group = wire(REPLACE['finish']), REPLACE['groups'][0]
    with bench.apisix() as logs:
        owner(200, REPLACE['result'], None)
        assert ask(bench, FINISH, finish) == (200, wire(REPLACE['result']), None)
        assert bench.service.calls[-1]['peer'] == der(bench.gateway[0])
        owner(200, dict(REPLACE['result'], extra=True), None)
        assert ask(bench, FINISH, finish) == (502, INVALID, None)
        for status, body, delay, expected in FAILURES:
            owner(status, body, delay)
            assert ask(bench, FINISH, finish) == text(expected), (status, body)

        # Refused here, by a guard or by a plugin: the owner receives nothing.
        before = len(bench.service.calls)
        assert ask(bench, FINISH, b'{') == (400, ARGUMENTS, None)
        assert ask(bench, FINISH, wire(dict(REPLACE['finish'], extra=1))) == (400, ARGUMENTS, None)
        assert ask(bench, GROUP, wire(dict(group, itemsHash='sha256:' + '0'*64))) == (400, ARGUMENTS, None)
        assert ask(bench, GROUP, wire(group).ljust(large.MIB + 1)) == (
            413, b'{"code":"UDP_LOT_TOO_LARGE","status":"REJECTED"}', None)
        assert ask(bench, FINISH, finish, role='ingestion') == (403, DENIED, None)
        assert ask(bench, FINISH, finish, bearer=False) == (401, DENIED, None)
        assert ask(bench, 'row-model-create', b'{}', role='mcp')[:2] == (400, ARGUMENTS)
        assert len(bench.service.calls) == before

        owner(200, PAGE, None)
        proof = delegation(bench.routes[DIFFERENCES], PAGE_BYTES, int(time.time()))
        extra = {DELEGATION: signed(proof), OWNER_HEADER: 'forged'}
        assert ask(bench, DIFFERENCES, PAGE_BYTES, extra=extra) == (200, wire(PAGE), None)
        call = bench.service.calls[-1]
        headers = {k.lower(): v for k, v in call['headers'].items()}
        assert call['body'] == PAGE_BYTES and call['path'] == proof['path']
        assert DELEGATION.lower() not in headers and headers['authorization'].startswith('Bearer ')
        assert headers['x-ouf-source-binding'] == 'OWNER'
        check_receipt(headers[OWNER_HEADER.lower()], proof)
        assert ask(bench, DIFFERENCES, PAGE_BYTES, extra=extra) == (429, LIMITED, '47')

        # The routes of the vocabularies.
        for name in ('OPEN', 'CHECK_U'):
            case = versioned_exchange(name)
            body = case['request']['body']

            def exchange(status, answer, headers=None):
                response = dict(status=status, body=answer, headers={'Content-Type': 'application/json', **(headers or {})})
                got = bench.exchange(name, body=body, cases=CASES, response=response)
                return got[0], got[1], bench.headers['Retry-After'], len(got[2])

            assert exchange(200, case['response']['body'])[0] == 200
            assert exchange(200, {}) == (502, INVALID_CODELIST, None, 1)
            assert exchange(503, dict(status='REJECTED', code='CSV_BASE_CHANGED')) == (503, UNAVAILABLE, '5', 1)
            assert exchange(409, dict(status='WAITING', code='CSV_SERVICE_WAIT'), {'Retry-After': '9'}) == (
                503, b'{"code":"CSV_SERVICE_WAIT","status":"WAITING"}', '9', 1)
            wrong = deepcopy(body)
            (wrong['Arguments'] if name == 'OPEN' else wrong['asset'])['extra'] = True
            body = wrong
            assert exchange(200, case['response']['body']) == (400, ARGUMENTS, None, 0)

        # One place for a comparison and one for a candidate: the second one is told when to come back.
        case = versioned_exchange('CHECK_U')
        for send in (lambda: ask(bench, FINISH, finish),
                     lambda: (*bench.exchange('CHECK_U', body=case['request']['body'], cases=CASES)[:2],
                              bench.headers['Retry-After'])):
            owner(200, REPLACE['result'], None)
            bench.service.free.clear()
            first = threading.Thread(target=send)
            first.start()
            time.sleep(1)
            assert send() == (503, UNAVAILABLE, '5')
            bench.service.free.set()
            first.join()
            assert send()[0] != 503
        assert 'failed to call' not in logs() and 'runtime error' not in logs() and 'failed to run' not in logs()


def test_d245_apisix_authority(bench, monkeypatch):
    route = bench.routes[DIFFERENCES]
    monkeypatch.setitem(route['plugins']['limit-count'], 'count', 50)
    with bench.apisix():
        proof = delegation(route, PAGE_BYTES, int(time.time()))
        before = len(bench.service.calls)
        for extra in ({}, {DELEGATION: signed(dict(proof, audience='other'))},
                      {DELEGATION: signed(dict(proof, tenant='other'))}, {DELEGATION: signed(proof)+'a'}):
            assert ask(bench, DIFFERENCES, PAGE_BYTES, extra=extra) == (403, DENIED, None)
        assert ask(bench, DIFFERENCES, PAGE_BYTES+b' ', extra={DELEGATION: signed(proof)}) == (403, DENIED, None)
        assert len(bench.service.calls) == before
