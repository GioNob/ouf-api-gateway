"""D-166 inside the production APISIX image: UDP asks for a new attestation, the answer of Onboarding comes back.

One container, its own ports. The recipient demands mTLS and stands for Onboarding.
"""
import hashlib
import json
import os
import time

import pytest
from jsonschema import Draft202012Validator

from tests.test_codelist_exchange_live import der
from tests.test_csv_source_binding import CONFIRM, csv, recheck
from tests.test_lot_bulk import routes  # noqa: F401 (fixture)
from tests.test_lot_bulk_live import HOST, Bench
from tools.release_family_row_model import recheck_response

ROUTE = 'row-model-lot-candidate'
PATH = '/api/internal/v1/onboarding/lot-candidates/resolve'
pytestmark = pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX image')


@pytest.fixture(scope='module')
def bench(tmp_path_factory, routes):  # noqa: F811
    bench = Bench(tmp_path_factory.mktemp('recheck'), routes, extra=(ROUTE,))
    route = bench.routes[ROUTE]
    route['plugins']['limit-count']['count'] = 1000
    bench.udp = bench.ca.issue('udp.invalid')
    route['labels']['ouf-udp-cert'] = hashlib.sha256(der(bench.udp[0])).hexdigest()
    yield bench
    bench.close()


def ask(bench, body, *, role='udp', **claims):
    """The reply to the caller and the call that reached Onboarding, if any."""
    raw, route, before = json.dumps(body).encode(), bench.routes[ROUTE], len(bench.service.calls)
    claims = dict(dict(scope='ouf.onboarding.lot-candidate.read', tenant_id=csv.SCOPE['tenant'], sub='service-' + role,
                       azp=route['labels'][f'ouf-{role}-workload']), **claims)
    with bench.connection(bench.udp if role == 'udp' else bench.ingestion) as secure:
        secure.sendall((f'POST {PATH} HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\n'
                        f'Content-Length: {len(raw)}\r\nAuthorization: Bearer {bench.token(claims)}\r\n\r\n').encode() + raw)
        status, payload, headers = bench.answer(secure)
    calls = bench.service.calls[before:]
    assert all(call['digest'].digest() == hashlib.sha256(raw).digest() and call['path'] == PATH for call in calls)
    return status, payload, headers, len(calls)


def test_new_attestation_in_both_directions(bench):
    service, request = bench.service, recheck()
    with bench.apisix() as logs:
        for effect in ('INSTALL', 'PROMOTE:' + request['bundleHash']):
            body, now = dict(request, effect=effect), int(time.time() * 1000)
            # Every answer of Onboarding reaches UDP byte for byte: the positive ones, the closed ones, the waits.
            for consent in (None, '2027-12-01T10:00:00.123Z'):
                approved = dict(request=body, state='APPROVED', proofRef='12345678-1234-4123-a123-123456789abc',
                                validUntil=now + 30000, consentExpiresAt=consent)
                assert Draft202012Validator(recheck_response(body, now)).is_valid(approved)
                service.answer = 200, {'Content-Type': 'application/json'}, json.dumps(approved).encode()
                status, payload, headers, calls = ask(bench, body)
                assert (status, payload, calls) == (200, service.answer[2], 1)
                assert headers['Content-Type'] == 'application/json' and headers['Cache-Control'] == 'no-store'
            for state in ('VETO', 'REVOKED', 'SUPERSEDED', 'CONTENT_CHANGED', 'CONSENT_EXPIRED', 'CONFLICT'):
                service.answer = 200, {'Content-Type': 'application/json'}, json.dumps(dict(state=state, request=body)).encode()
                assert ask(bench, body)[:2] == (200, service.answer[2]), state
            service.answer = 503, {'Retry-After': '7'}, b''
            status, _, headers, calls = ask(bench, body)
            assert (status, headers['Retry-After'], calls) == (503, '7', 1)
        # The first attestation keeps its request, for both callers.
        service.answer = 200, {'Content-Type': 'application/json'}, b'{}'
        for role in ('ingestion', 'udp'):
            assert ask(bench, CONFIRM['lot-candidate'][1], role=role)[0::3] == (200, 1), role
        # Refused before Onboarding: another caller, another tenant or source, a request that is not the contract.
        for body, options, expected in (
                (request, dict(role='ingestion'), 403), (request, dict(tenant_id='other'), 403),
                (request, dict(source_id=csv.SCOPE['sourceId']), 403), (request, dict(scope='other'), 403),
                (dict(request, contract='ouf.lot-recheck.v2'), {}, 400), (dict(request, effect='PROMOTE'), {}, 400),
                (dict(request, evidenceHash=request['bundleHash']), {}, 400), (dict(request, configRevision=1.5), {}, 400),
                ({k: v for k, v in request.items() if k != 'attestationRef'}, {}, 400)):
            status, _, _, calls = ask(bench, body, **options)
            assert (status, calls) == (expected, 0), (options, status)
        assert 'runtime error' not in logs() and 'failed to call' not in logs()
