"""Gateway boundary for the UDP point read in ouf.delta-position.v1 rev. 4 §14."""
import json
import re
from hashlib import sha256
from pathlib import Path

import pytest
import yaml

from tests.release_bundle_fixture import ci_profile, load_release_routes, source_api_profile
from tools.gateway_release_bundle import generate
from tools.release_family_handoff_outcomes import PATH_PREFIX, RATE_CLASS, ROUTE_ID, SCOPE


OUTCOMES = {
    'R1': 'APPLIED', 'R2': 'DUPLICATE', 'R3': 'DUPLICATE_REPUBLISHED', 'R4': 'CONFLICT',
    'R5': 'SUPERSEDED', 'R6': 'APPLIED', 'R7': 'RETIRED', 'R8': 'REACTIVATED', 'R9': 'SEEN',
    'R10': 'RETIRED', 'R11': 'REACTIVATED', 'R12': 'REACTIVATED', 'R13': 'REVISION_ADVANCED',
    'R14': 'RETIRED',
}
NOT_FOUND = {'code': 'UDP_HANDOFF_NOT_FOUND'}
RATE_PROFILE = {f'gateway.rateLimits.{RATE_CLASS}.{field}': value for field, value in (
    ('count', 32), ('timeWindowSeconds', 60), ('key', 'remote_addr'),
)}


def handoff_id(rule, variant=0):
    return 'api:' + sha256(f'{rule}/{variant}'.encode()).hexdigest()


def owner_body(rule):
    conflict = rule == 'R4'
    return {'handoff_id': handoff_id(rule), 'outcome': OUTCOMES[rule],
            'state': 'QUARANTINED' if conflict else 'COMPLETED',
            'failure_code': 'UDP_EVENT_CONFLICT' if conflict else None,
            'urban_object_id': None if rule in ('R4', 'R14') else '00000000-0000-4000-8000-000000000001'}


@pytest.fixture(scope='module')
def bundles(tmp_path_factory):
    root = tmp_path_factory.mktemp('handoff-outcomes')
    args = ('1' * 40, '.github/workflows/ci.yml', '75')
    predecessor = root / 'predecessor'
    candidate = root / 'candidate'
    generate(predecessor, *args, include_source_api=True)
    generate(candidate, *args, include_source_api=True, include_handoff_outcome_read=True)
    installation = {'installationId': 'fixture', 'revision': '1', 'issuerUrl': 'https://issuer.invalid',
                    'gatewayAudience': 'fixture-gateway', 'mcpServiceIdentity': 'fixture-mcp'}
    profile = {**ci_profile(installation, 18080), **source_api_profile(18080)}
    previous = load_release_routes(predecessor, *args, profile)
    routes = load_release_routes(candidate, *args, {**profile, **RATE_PROFILE})
    return previous, routes, json.loads((candidate / 'bundle.json').read_bytes())


@pytest.fixture(scope='module')
def route(bundles):
    result, = (route for route in bundles[1] if route['id'] == ROUTE_ID)
    return result


def test_enabled_outcome_read_materializes_with_development_rate_limits(tmp_path):
    config = Path(__file__).resolve().parents[1] / 'config'
    catalog = yaml.safe_load((config / 'runtime-catalog-v1.yaml').read_text())['entries']
    limits = yaml.safe_load((config / 'development/r2b-rate-limits.yaml').read_text())['gateway']['rateLimits']
    args = ('1' * 40, '.github/workflows/ci.yml', '75')
    generate(tmp_path, *args, include_handoff_outcome_read=True)
    bundle = json.loads((tmp_path / 'bundle.json').read_bytes())
    prefix = f'gateway.rateLimits.{RATE_CLASS}.'
    declarations = {item['name']: item['type'] for item in bundle['placeholders'] if item['name'].startswith(prefix)}
    assert declarations == {
        prefix + 'count': 'integer', prefix + 'timeWindowSeconds': 'integer', prefix + 'key': 'string',
    }
    for name, kind in declarations.items():
        assert catalog[name]['type'] == kind and catalog[name]['default'] is None

    installation = {'installationId': 'fixture', 'revision': '1', 'issuerUrl': 'https://issuer.invalid',
                    'gatewayAudience': 'fixture-gateway', 'mcpServiceIdentity': 'fixture-mcp'}
    profile = ci_profile(installation, 18080)
    profile.update({f'gateway.rateLimits.{rate_class}.{field}': value
                    for rate_class, settings in limits.items() for field, value in settings.items()})
    outcome, = (row for row in load_release_routes(tmp_path, *args, profile) if row['id'] == ROUTE_ID)
    quota = outcome['plugins']['limit-count']
    assert {'count': quota['count'], 'timeWindowSeconds': quota['time_window'], 'key': quota['key']} == limits[RATE_CLASS]


@pytest.mark.parametrize('rule', OUTCOMES)
def test_rule_has_a_transparent_point_read(route, rule):
    selector, = route['vars']
    assert selector[:2] == ['uri', '~~']
    assert re.fullmatch(selector[2], PATH_PREFIX + handoff_id(rule))
    assert route['methods'] == ['GET'] and route['uri'] == PATH_PREFIX + '*'
    # Response bytes and the selected handoff go directly through to the caller and owner.
    assert not {'proxy-rewrite', 'response-rewrite', 'proxy-cache'} & route['plugins'].keys()
    assert route['plugins']['serverless-pre-function']['phase'] == 'rewrite'
    assert route['plugins']['serverless-post-function']['phase'] == 'access'
    assert route['upstream']['retries'] == 0


@pytest.mark.parametrize('suffix', ['', 'outcomes', 'outcomes;ignored', 'item/history', 'item/'])
def test_only_a_single_handoff_can_match(route, suffix):
    assert not re.fullmatch(route['vars'][0][2], PATH_PREFIX + suffix)


def test_legacy_handoff_is_addressable(route):
    assert re.fullmatch(route['vars'][0][2], PATH_PREFIX + 'legacy-handoff')


def test_additive_release_with_isolated_governed_quota(bundles, route):
    predecessor, candidate, bundle = bundles
    assert [row for row in candidate if row['id'] != ROUTE_ID] == predecessor
    before = {row['id']: row for row in predecessor}
    state = {**before, ROUTE_ID: route}
    assert state == {row['id']: row for row in candidate}
    assert state.pop(ROUTE_ID) == route and state == before

    write = before['r4a-udp-runtime-handoff-write']
    assert route['upstream'] == write['upstream']
    assert route['plugins']['openid-connect'] == write['plugins']['openid-connect']
    assert route['plugins']['openid-connect']['required_scopes'] == [SCOPE]
    assert route['labels']['ouf-exposure'] == 'internal'
    assert route['labels']['ouf-ingestion-workload'] == 'test-ingestion'
    assert 'ouf-udp-workload' not in route['labels']
    assert route['plugins']['limit-count'] == {
        '_meta': {'priority': -2001}, 'allow_degradation': False,
        'count': 32, 'time_window': 60, 'key': 'remote_addr',
        'rejected_code': 429, 'show_limit_quota_header': True,
    }
    template, = (row['body'] for row in bundle['resources'] if row['id'] == ROUTE_ID)
    assert template['labels']['ouf-ingestion-workload'] == {'$installation': 'iam.workloadClients.ingestion'}
    assert template['upstream']['nodes'] == [{
        'host': {'$installation': 'services.bindings.ouf-udp-object-resolution'},
        'port': {'$installation': 'services.ports.ouf-udp-object-resolution'}, 'weight': 1,
    }]


def check_handoff_outcome_http(request, token, installation, replies, calls):
    """Exercise APISIX and OIDC with synthetic UDP responses for each contract case."""
    workload = installation['ingestionServiceIdentity']
    ingest = token('SERVICE', azp=workload, scope=SCOPE)
    spoofed = {'X-OUF-Gateway-Verified': 'true', 'X-OUF-Tenant-ID': 'forged',
               'X-OUF-Service-Principal': workload}
    target = PATH_PREFIX + handoff_id('R1')
    before = len(calls)
    for bearer in (None, token('HUMAN', azp=workload, scope=SCOPE),
                   token('SERVICE', azp=installation['udpServiceIdentity'], scope=SCOPE),
                   token('SERVICE', azp='unlisted-workload', scope=SCOPE),
                   token('SERVICE', azp=workload, scope='other.scope'),
                   token('SERVICE', azp=workload, scope=SCOPE, aud='wrong-resource')):
        assert request('GET', target, bearer=bearer, extra_headers=spoofed)[0] in (401, 403)
    assert request('POST', target, {}, ingest)[0] == 404
    assert request('GET', PATH_PREFIX + 'outcomes', bearer=ingest)[0] == 404
    assert request('GET', target + '/history', bearer=ingest)[0] == 404
    assert len(calls) == before

    def check(rule, payload, expected_status=200):
        path = PATH_PREFIX + payload.get('handoff_id', handoff_id(rule))
        replies[path] = expected_status, payload
        before = len(calls)
        # Ingestion may percent-encode the colon in the path segment.
        status, raw, headers = request('GET', path.replace(':', '%3A'), bearer=ingest,
                                       extra_headers=spoofed, with_headers=True)
        assert (status, raw) == (expected_status, json.dumps(payload).encode()), rule
        assert calls[before:] == [(path, 'tenant-a', workload, sha256(('Bearer ' + ingest).encode()).digest())], rule
        return headers

    for rule in OUTCOMES:
        headers = check(rule, owner_body(rule))
        if rule == 'R1':
            assert int(headers['X-RateLimit-Remaining']) == 31

    check('R1', {**owner_body('R1'), 'handoff_id': 'legacy-handoff'})
    conflict = owner_body('R4')
    conclusion = {'occurrenceRef': 'occurrence-1', 'itemSha256': 'a' * 64,
                  'decisionRef': 'decision-1', 'disposition': 'DISCARDED'}
    decided = {**conflict, 'conclusions': [conclusion]}
    check('R4', decided)
    check('R4', decided)
    check('R4', {**decided, 'pendingOccurrenceRefs': ['occurrence-2']})
    check('R12', {**owner_body('R12'), 'handoff_id': handoff_id('R12', 1), 'outcome': 'SUPERSEDED'})
    check('R13', {**owner_body('R13'), 'handoff_id': handoff_id('R13', 1), 'outcome': 'DUPLICATE'})
    check('R13', owner_body('R13'))
    check('R1', {'code': 'UDP_UNAVAILABLE'}, 503)

    foreign = token('SERVICE', azp=workload, scope=SCOPE, tenant_id='foreign')
    missing = PATH_PREFIX + handoff_id('R99')
    assert request('GET', target, bearer=foreign, extra_headers=spoofed) == (
        404, json.dumps(NOT_FOUND).encode())
    assert calls[-1] == (target, 'foreign', workload, sha256(('Bearer ' + foreign).encode()).digest())
    assert request('GET', missing, bearer=ingest) == (404, json.dumps(NOT_FOUND).encode())
