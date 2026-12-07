"""Source API fetch release, export collision check and predecessor return."""
import copy
import fnmatch
import json
import os
from pathlib import Path

import pytest
from lupa import LuaRuntime

from tests.release_bundle_fixture import T2_ROUTE_IDS, canonical_json, ci_profile, load_release_routes, sha256, source_api_profile
from tools.gateway_release_bundle import generate
from tools.release_family_source_api import upstream_tls_configuration


ROOT = Path(__file__).resolve().parents[1]
EXPORT = Path(os.environ.get('OUF_SOURCE_API_ROUTE_EXPORT', ROOT / '.codex-input/live-routes-all-98.json'))
ROUTE = 'source-api-fetch'
PATH = '/internal/sources/v1/fetch'
WORKFLOW = '.github/workflows/ci.yml'
INSTALLATION = {'installationId': 'lab-installation', 'revision': '1', 'issuerUrl': 'https://issuer.invalid',
                'gatewayAudience': 'test-gateway', 'mcpServiceIdentity': 'test-mcp'}
PROFILE = {**ci_profile(INSTALLATION, 18080), **source_api_profile(18080)}
PROFILE.update({'gateway.sourceApi.internalHost': 'internal.example.invalid',
                'services.bindings.ouf-source-api-adapter': 'source-adapter.example.invalid'})


@pytest.fixture
def release(tmp_path):
    commit = '1' * 40
    generate(tmp_path, commit, WORKFLOW, '61', include_source_api=True)
    bundle = json.loads((tmp_path / 'bundle.json').read_bytes())
    routes = load_release_routes(tmp_path, commit, WORKFLOW, '61', PROFILE)
    return bundle, {r['id']: r for r in routes}


def test_source_fetch_route_uses_only_profile_bindings(release):
    bundle, routes = release
    route = routes[ROUTE]
    assert (route['uri'], route['methods'], route['host'], route['status']) == (
        PATH, ['POST'], PROFILE['gateway.sourceApi.internalHost'], 1)
    upstream = route['upstream']
    assert upstream['scheme'] == 'https' and upstream['retries'] == 0
    assert upstream['pass_host'] == 'rewrite' and upstream['upstream_host'] == 'source-adapter.example.invalid'
    assert upstream['nodes'] == [{'host': upstream['upstream_host'], 'port': 18080, 'weight': 1}]
    assert upstream['timeout']['read'] == 25
    plugins = route['plugins']
    assert plugins['openid-connect']['required_scopes'] == ['ouf.source.api.fetch']
    assert plugins['openid-connect']['claim_validator']['issuer']['valid_issuers'] == [PROFILE['gateway.issuerUrl']]
    assert plugins['client-control']['max_body_size'] == 16384
    assert plugins['limit-count']['count'] == 12 and plugins['limit-count']['time_window'] == 60
    assert route['labels']['ouf-onboarding-workload'] == 'test-managed-file-consumer'
    assert route['labels']['ouf-ingestion-workload'] == 'test-ingestion'
    assert route['labels']['ouf-source-fetch-key-env'] == 'SOURCE_FETCH_KEY'

    declarations = {row['name']: row['type'] for row in bundle['placeholders']}
    assert declarations['gateway.sourceApi.receiptKeyEnv'] == 'secret'
    for name in ('services.ports.ouf-source-api-adapter', 'gateway.sourceApi.readTimeoutSeconds',
                 'gateway.rateLimits.sourceApiFetch.count', 'gateway.rateLimits.sourceApiFetch.timeWindowSeconds'):
        assert declarations[name] == 'integer'
    template, = (row['body'] for row in bundle['resources'] if row['id'] == ROUTE)
    raw = canonical_json(template)
    for name in ('gateway.sourceApi.internalHost', 'gateway.sourceApi.fetchScope', 'gateway.sourceApi.receiptKeyEnv',
                 'services.bindings.ouf-source-api-adapter', 'iam.workloadClients.ingestion',
                 'iam.workloadClients.onboarding'):
        assert raw.count(canonical_json({'$installation': name})) >= 1
        assert str(PROFILE[name]).encode() not in raw
    for value in (b'https://', b'127.0.0.1', b'credentialRef', b'allowedNetworks', b'gateway://sources/'):
        assert value not in raw


def test_fetch_refuses_admission_without_nginx_adapter_verification(release):
    _, routes = release
    config = upstream_tls_configuration('/fixture/adapter-ca.pem')
    assert config['http_server_location_configuration_snippet'].splitlines() == [
        'proxy_ssl_trusted_certificate /fixture/adapter-ca.pem;', 'proxy_ssl_verify on;',
        'proxy_ssl_verify_depth 2;', 'proxy_ssl_name $upstream_host;', 'proxy_ssl_server_name on;',
        'set $ouf_source_api_tls_verified 1;',
    ]
    lua = LuaRuntime()
    lua.execute('ngx = {var = {}}')
    admit = lua.execute(routes[ROUTE]['plugins']['serverless-post-function']['functions'][0])
    status, error = admit(None, None)
    assert (status, error['code']) == (503, 'SOURCE_UNAVAILABLE')


def check_create(live, fetch):
    assert ROUTE not in live, 'fetch ID already assigned in APISIX'
    conflicts = []
    for route_id, route in live.items():
        if route.get('status', 1) != 1 or (route.get('methods') and 'POST' not in route['methods']):
            continue
        paths = route.get('uris') or [route.get('uri')]
        hosts = route.get('hosts') or [route.get('host')]
        if any(path and fnmatch.fnmatchcase(PATH, path) for path in paths) and any(
                not host or fnmatch.fnmatchcase(fetch['host'], host) for host in hosts):
            conflicts.append(route_id)
    assert conflicts == [], f'export selects the fetch path through {conflicts}'


def test_predecessor_routes_survive_addition_and_return(release, tmp_path):
    bundle, routes = release
    previous = [item for item in bundle['resources'] if item['id'] != ROUTE]
    # Pinned independently from origin/main (7b30a46, before train V).
    frozen = [item for item in previous if item['id'] not in T2_ROUTE_IDS]
    assert sha256(canonical_json(frozen)) == '2c893353dbc121d5d3bb7035c516973f31dea3472230cc42ab6d679f17af0328'
    assert bundle['retiredSha256'] == 'b437cc6112220ebf34a4f7c912935ac3193fed85fe0ff6063b8419a0aca198eb'
    default = tmp_path / 'default'
    commit = '1' * 40
    generate(default, commit, WORKFLOW, '61')
    base = json.loads((default / 'bundle.json').read_bytes())
    assert base['resources'] == previous and base['retired'] == bundle['retired']
    base_routes = load_release_routes(default, commit, WORKFLOW, '61', ci_profile(INSTALLATION, 18080))
    before = {route['id']: route for route in base_routes}
    fetch = routes[ROUTE]
    check_create(before, fetch)
    state = copy.deepcopy(before)
    state[ROUTE] = copy.deepcopy(fetch)
    assert canonical_json(state) == canonical_json(routes)
    assert state.pop(ROUTE) == fetch
    assert canonical_json(state) == canonical_json(before)


@pytest.mark.parametrize('selector', [{'uri': PATH}, {'uris': ['/alien', '/internal/sources/*']},
                                      {'uri': PATH, 'host': '*.example.invalid'}])
def test_conflicting_export_is_refused(release, selector):
    _, routes = release
    with pytest.raises(AssertionError, match='selects the fetch path'):
        check_create({'foreign': {'methods': ['POST'], **selector}}, routes[ROUTE])


@pytest.mark.skipif(not EXPORT.is_file(), reason='requires the sanitized APISIX route export')
def test_r050_export_only_creates_fetch_and_restore_replays_before_image(release):
    _, routes = release
    rows = json.loads(EXPORT.read_bytes())
    before = {row['id']: row for row in rows}
    assert len(rows) >= 98 and len(before) == len(rows)
    fetch = routes[ROUTE]
    check_create(before, fetch)
    state = copy.deepcopy(before)
    state[ROUTE] = copy.deepcopy(fetch)
    assert state.keys() - before.keys() == {ROUTE}
    assert all(state[key] == row for key, row in before.items())
    assert state.pop(ROUTE) == fetch
    assert canonical_json(state) == canonical_json(before)
