import json
import re
from ipaddress import IPv4Address
from urllib.parse import urlsplit

import pytest

from tests.release_bundle_fixture import RATE_CLASSES, RELEASE_ROUTE_IDS, THS_QUOTAS, THS_RATE_CLASSES, ci_profile, load_release_routes
from tools import gateway_release_bundle
from tools.gateway_release_bundle import generate
from tools.mcp_dispatch_contract import THS_LINK_ROUTE_KEYS
from tools import mcp_dispatch_contract
from tests.release_bundle_fixture import MODULE_API_QUOTAS, READ_BACKENDS, READ_KEYS


def test_published_terms_release(tmp_path):
    """GW-60J-05. The CI reader resolves only the routes published as resources."""
    workflow = '.github/workflows/ci.yml'
    commit = '1' * 40
    generate(tmp_path, commit, workflow, '33')
    profile = ci_profile({'installationId': 'fixture', 'revision': 3, 'gatewayAudience': 'reviewer',
                          'issuerUrl': 'https://issuer.invalid', 'mcpServiceIdentity': 'test-mcp',
                          'ingestionServiceIdentity': 'test-ingestion', 'udpServiceIdentity': 'test-udp'}, 18080)
    routes = load_release_routes(tmp_path, commit, workflow, '33', profile)
    required_routes = [route['id'] for route in routes if route['id'] not in THS_LINK_ROUTE_KEYS]
    assert required_routes == RELEASE_ROUTE_IDS
    route, = (r for r in routes if r['id'] == 'semantic-human-terms')
    assert route['id'] == 'semantic-human-terms'
    assert route['labels']['ouf-surface'] == 'TRUSTED_HUMAN_SEMANTIC'
    oidc = route['plugins']['openid-connect']
    assert (oidc['client_id'], oidc['client_secret'], oidc['discovery']) == (
        profile['gateway.requiredAudience'], profile['gateway.oidcClientSecretRef'], profile['caddy.oidcDiscoveryUrl'])
    assert oidc['required_scopes'] == ['ouf.semantic.review']
    assert route['upstream']['nodes'] == [{'host': '127.0.0.1', 'port': 18080, 'weight': 1}]
    assert route['upstream']['timeout'] == {'connect': 10, 'send': 10, 'read': 10}
    assert route['plugins']['client-control']['max_body_size'] == 65536
    path = '/api/trusted-human/v1/semantic-published-terms'
    assert route['uri'] == route['plugins']['proxy-rewrite']['uri'] == path
    assert route['methods'] == ['GET']
    assert route['vars'] == [['uri', '~~', '^' + path + '$']]
    for method, target, expected in [
        ('GET', path, True), ('GET', path + '?revisionIds=r1,r2', True),
        ('GET', path + '/', False), ('GET', path + '/extra', False), ('POST', path, False),
    ]:
        uri = urlsplit(target).path
        assert bool(re.search(route['vars'][0][2], uri)) == (uri == path)
        assert (method in route['methods'] and uri == route['uri']) == expected

    bundle = json.loads((tmp_path / 'bundle.json').read_bytes())
    assert {p['name']: p['type'] for p in bundle['placeholders']} == {
        'gateway.rateLimits.semanticMcp.count': 'integer', 'gateway.rateLimits.semanticMcp.timeWindowSeconds': 'integer',
        **dict.fromkeys(READ_KEYS, 'secret'), **{'services.bindings.' + name: 'string' for name in READ_BACKENDS},
        **{'services.ports.' + name: 'integer' for name in READ_BACKENDS},
        'gateway.rateLimits.readOperationsMcp.count': 'integer', 'gateway.rateLimits.readOperationsMcp.timeWindowSeconds': 'integer',
        'gateway.publicMcpChallenge': 'string', 'gateway.publicMcpMetadataJson': 'string',
        'services.bindings.ouf-mcp-server': 'string', 'services.ports.ouf-mcp-server': 'integer',
        **{f'gateway.rateLimits.{group}.{field}': 'integer' for group in ('publicMcp', 'publicMcpMetadata')
           for field in ('count', 'timeWindowSeconds')},
        'iam.workloadClients.mcpServer': 'string', 'gateway.issuerUrl': 'url',
        'iam.workloadClients.ingestion': 'string', 'iam.workloadClients.udp': 'string',
        **{f'gateway.rateLimits.{group}.{field}': 'integer' for group in THS_RATE_CLASSES
           for field in ('count', 'timeWindowSeconds')},
        **{f'gateway.rateLimits.{group}.{field}': kind for group in RATE_CLASSES
           for field, kind in [('count', 'integer'), ('timeWindowSeconds', 'integer'), ('key', 'string')]},
        'iam.workloadClients.onboarding': 'string', 'iam.workloadClients.sourceOnboarding': 'string',
        **{f'gateway.rateLimits.{group}.{field}': 'integer' for group in MODULE_API_QUOTAS
           for field in ('count', 'timeWindowSeconds')},
        'iam.workloadClients.semantic': 'string',
        **{f'gateway.rateLimits.{group}.{field}': 'integer' for group in ('onboardingMcp', 'authorizationPolicyRead')
           for field in ('count', 'timeWindowSeconds')},
        **{f'gateway.rateLimits.{group}.{field}': 'integer' for group in THS_QUOTAS for field in ('count', 'timeWindowSeconds')},
        'gateway.sourceRevisionOwnerKeyEnv': 'secret', 'gateway.managedUploadMediaTypes': 'string',
        'gateway.semanticReadOwnerKeyEnv': 'secret',
        'gateway.semanticDiscoveryOwnerKeyEnv': 'secret', 'gateway.semanticProposalOwnerKeyEnv': 'secret', 'gateway.delegationKeyEnv': 'secret',
        'installationId': 'string', 'revision': 'string', 'gateway.requiredAudience': 'string',
        'gateway.publicApiHost': 'string',
        'caddy.oidcDiscoveryUrl': 'url', 'gateway.oidcClientSecretRef': 'secret',
        'services.bindings.ouf-semantic-registry': 'string', 'services.ports.ouf-semantic-registry': 'integer',
        'services.bindings.ouf-onboarding': 'string', 'services.ports.ouf-onboarding': 'integer',
        'services.bindings.ouf-ingestion-runtime': 'string', 'services.ports.ouf-ingestion-runtime': 'integer',
        'services.bindings.ouf-udp-object-resolution': 'string', 'services.ports.ouf-udp-object-resolution': 'integer',
    }


def test_missing_picker_issue_stops_release(tmp_path, monkeypatch):
    """GW-51I-MANIFEST. A predecessor manifest must never publish an incomplete release."""
    manifest = tmp_path / 'picker.json'
    rows = json.loads(mcp_dispatch_contract.PICKER_MANIFEST.read_bytes())
    manifest.write_text(json.dumps([r for r in rows if r['capabilityId'] != mcp_dispatch_contract.PICKER_ISSUE]))
    monkeypatch.setattr(mcp_dispatch_contract, 'PICKER_MANIFEST', manifest)
    output = tmp_path / 'release'
    with pytest.raises(ValueError, match=r'mcp-managed-file-handoff-issue: missing or ambiguous MCP declaration'):
        generate(output, '1' * 40, '.github/workflows/ci.yml', '51')
    assert not output.exists()


def test_build_only_inputs_cannot_escape_through_retirements(tmp_path, monkeypatch):
    source = tmp_path / 'retired.json'
    source.write_text(json.dumps([RETIREMENT | {'vars': [['uri', '==', '/BUNDLE_INPUT_SENTINEL']]}]), encoding='utf-8')
    monkeypatch.setattr(gateway_release_bundle, 'RETIRED_ROUTES_PATH', source)
    monkeypatch.setattr(gateway_release_bundle, 'release_resources', lambda: [
        {'kind': 'routes', 'id': 'replacement', 'body': {'uri': '/current'}}])
    output = tmp_path / 'release'
    with pytest.raises(ValueError, match='unconverted installation input'):
        generate(output, '1' * 40, '.github/workflows/ci.yml', '20')
    assert not output.exists()


RETIREMENT = {'kind': 'routes', 'id': 'legacy', 'supersededBy': 'replacement',
              'vars': [['uri', '~~', '^/legacy$']], 'reason': 'Duplicate route'}
MATCH = {'uri': '/old', 'uris': None, 'methods': ['POST'], 'host': None, 'hosts': None,
         'vars': None, 'remote_addrs': None, 'priority': None, 'filter_func': None, 'status': 0, 'labels': {}}
OBSOLETE = {'kind': 'routes', 'id': 'old', 'supersededBy': None, 'reason': 'Unused route', 'match': MATCH}


@pytest.mark.parametrize('case', ['retired-id', 'obsolete-id', 'filename', 'reason'])
def test_retirement_ipv4_stops_generation(tmp_path, monkeypatch, case):
    address = str(IPv4Address(bytes([192, 0, 2, 7])))
    entry = {
        'retired-id': RETIREMENT | {'id': address},
        'obsolete-id': OBSOLETE | {'id': f'old_{address}'},
        'filename': OBSOLETE | {'match': MATCH | {'uri': f'/docs/report.{address}.json'}},
        'reason': OBSOLETE | {'reason': f'Removed endpoint {address}.'},
    }[case]
    assert_retirement_denied(tmp_path, monkeypatch, [entry], 'installation URL, domain or IP')


def test_retirement_denies_ipv4_even_in_known_replacement_id(tmp_path):
    address = str(IPv4Address(bytes([192, 0, 2, 7])))
    config = tmp_path / 'retired.json'
    config.write_text(json.dumps([RETIREMENT | {'supersededBy': address}]), encoding='utf-8')
    with pytest.raises(ValueError, match='supersededBy.*installation URL, domain or IP'):
        gateway_release_bundle.load_retired_routes(config, [{'kind': 'routes', 'id': address}])


@pytest.mark.parametrize('hex_class', ['[0-9A-Fa-f]', '[0-9a-fA-F]'])
def test_public_uuid_selector_is_preserved_verbatim(tmp_path, hex_class):
    uuid = '-'.join(f'{hex_class}{{{size}}}' for size in (8, 4, 4, 4, 12))
    variables = [['uri', '~~', f'^/api/trusted-human/v1/ingestion/runs/{uuid}$']]
    entries = [RETIREMENT | {'id': 'execute-ouf.operations.summary', 'vars': variables},
               OBSOLETE | {'match': MATCH | {'vars': variables}}]
    config = tmp_path / 'retired.json'
    config.write_text(json.dumps(entries), encoding='utf-8')
    resources = [{'kind': 'routes', 'id': 'replacement', 'body': {'uri': '/current'}}]
    replacement, obsolete = gateway_release_bundle.load_retired_routes(config, resources)
    assert replacement['vars'] == obsolete['match']['vars'] == variables


@pytest.mark.parametrize('obsolete', [False, True])
@pytest.mark.parametrize('condition', [
    ['host', '~~', r'^private\.invalid$'],
    ['http_host', '~~', '^private[.]invalid$'],
    ['remote_addr', '~~', '^' + re.escape(str(IPv4Address(bytes([192, 0, 2, 7])))) + '$'],
    ['uri', '~~', r'^/private\.invalid$'],
    ['uri', '~~', '^/legacy/[0-9a-fA-G]{8}$'],
    ['arg_query', '~~', r'^private\x2einvalid$'],
    ['uri', '==', '/ok', 'extra'],
    ['unknown', '==', 'value'],
])
def test_non_public_conditions_stop_generation(tmp_path, monkeypatch, obsolete, condition):
    variables = [*RETIREMENT['vars'], condition]
    entry = (OBSOLETE | {'match': MATCH | {'vars': variables}} if obsolete
             else RETIREMENT | {'vars': variables})
    assert_retirement_denied(tmp_path, monkeypatch, [entry], 'public retirement')


def test_public_dotted_paths_and_capabilities_are_preserved(tmp_path):
    variables = [['uri', '==', '/docs/index.html'], ['arg_capability', '==', 'ouf.system.status']]
    match = MATCH | {'uri': '/docs/index.html', 'uris': ['/execute/ouf.system.status'],
                     'labels': {'ouf-capability': 'ouf.system.status', 'capability': 'ouf.system.status'},
                     'vars': variables}
    entries = [RETIREMENT | {'vars': variables}, OBSOLETE | {'match': match}]
    config = tmp_path / 'retired.json'
    config.write_text(json.dumps(entries), encoding='utf-8')
    resources = [{'kind': 'routes', 'id': 'replacement', 'body': {'uri': '/current'}}]
    replacement, obsolete = gateway_release_bundle.load_retired_routes(config, resources)
    assert replacement['vars'] == variables
    assert obsolete == entries[1]


@pytest.mark.parametrize('entries, error', [
    pytest.param({}, 'expected a list', id='list'),
    pytest.param([{}], 'must declare supersededBy', id='fields'),
    pytest.param([RETIREMENT | {'vars': []}], 'vars must be a non-empty list', id='empty-vars'),
    pytest.param([RETIREMENT | {'vars': 'uri'}], 'vars must be a non-empty list', id='non-list-vars'),
    pytest.param([RETIREMENT | {'vars': [['uri', 1]]}], 'vars must be a non-empty list', id='non-string-condition'),
    pytest.param([RETIREMENT | {'vars': [['host', '==', 'private.invalid']]}],
                 'installation URL, domain or IP', id='replacement-domain'),
    pytest.param([RETIREMENT, RETIREMENT | {'id': 'earlier'}], 'sorted by ID', id='order'),
    pytest.param([RETIREMENT, RETIREMENT], 'duplicate retired route ID', id='duplicate'),
    pytest.param([RETIREMENT | {'kind': 'services'}], 'kind must be routes', id='kind'),
    pytest.param([RETIREMENT | {'id': 'bad/id'}], 'invalid retired route ID', id='invalid-id'),
    pytest.param([RETIREMENT | {'id': 123}], 'invalid retired route ID', id='non-string-id'),
    pytest.param([RETIREMENT | {'id': 'replacement'}], 'already in resources', id='existing-route-id'),
    pytest.param([RETIREMENT | {'id': 'service'}], 'already in resources', id='existing-service-id'),
    pytest.param([RETIREMENT | {'supersededBy': 'absent'}], 'supersededBy must identify', id='missing-replacement'),
    pytest.param([RETIREMENT | {'supersededBy': 'service'}], 'supersededBy must identify', id='non-route-replacement'),
    pytest.param([RETIREMENT | {'supersededBy': []}], 'supersededBy must identify', id='non-string-replacement'),
    pytest.param([RETIREMENT | {'reason': ' '}], 'reason must be a non-empty string', id='empty-reason'),
    pytest.param([RETIREMENT | {'match': MATCH}], 'expected exactly', id='mixed-replacement'),
    pytest.param([OBSOLETE | {'vars': []}], 'expected exactly', id='mixed-obsolete'),
    pytest.param([OBSOLETE | {'extra': None}], 'expected exactly', id='extra-field'),
    pytest.param([OBSOLETE | {'match': MATCH | {'extra': None}}], 'match must contain exactly', id='extra-match'),
    pytest.param([OBSOLETE | {'match': {k: v for k, v in MATCH.items() if k != 'host'}}],
                 'match must contain exactly', id='missing-null'),
    pytest.param([OBSOLETE | {'id': 'replacement'}], 'already in resources', id='obsolete-in-resources'),
    pytest.param([OBSOLETE | {'id': RETIREMENT['id']}, RETIREMENT], 'duplicate retired route ID', id='mixed-id'),
    pytest.param([OBSOLETE | {'reason': ''}], 'reason must be a non-empty string', id='obsolete-reason'),
    pytest.param([OBSOLETE | {'match': MATCH | {'uri': '/current'}}], 'overlaps bundle route', id='same-selector'),
    pytest.param([OBSOLETE | {'match': MATCH | {'uris': ['/current'], 'uri': None, 'methods': None}}],
                 'overlaps bundle route', id='plural-uri-all-methods'),
    pytest.param([OBSOLETE | {'match': MATCH | {'uri': '/curr*'}}], 'overlaps bundle route', id='wildcard'),
    pytest.param([OBSOLETE | {'match': MATCH | {'remote_addrs': ['192.0.2.1/32']}}],
                 'installation URL, domain or IP', id='ipv4'),
    pytest.param([OBSOLETE | {'match': MATCH | {'vars': [['remote_addr', '==', '2001:db8::1']]}}],
                 'installation IPv6', id='ipv6-vars'),
    pytest.param([OBSOLETE | {'match': MATCH | {'labels': {'origin': 'https://fixture'}}}],
                 'installation URL, domain or IP', id='label-url'),
    pytest.param([OBSOLETE | {'match': MATCH | {'labels': {'ouf-capability': 'private.invalid'}}}],
                 'installation URL, domain or IP', id='unknown-capability'),
    pytest.param([RETIREMENT | {'vars': [['arg_origin', '==', 'ouf.system.status']]}],
                 'installation URL, domain or IP', id='capability-used-as-origin'),
    pytest.param([OBSOLETE | {'match': MATCH | {'hosts': ['fixture.invalid']}}],
                 'installation URL, domain or IP', id='domain'),
    pytest.param([OBSOLETE | {'match': MATCH | {'host': '*.fixture.invalid'}}],
                 'installation URL, domain or IP', id='wildcard-domain'),
    pytest.param([OBSOLETE | {'match': MATCH | {'labels': {'revision': {'$installation': 'revision'}}}}],
                 'match must contain literal values', id='nested-placeholder'),
    pytest.param([OBSOLETE | {'reason': 'Retire fixture.invalid'}], 'installation URL, domain or IP', id='public-reason'),
])
def test_invalid_retirements_stop_bundle_generation(tmp_path, monkeypatch, entries, error):
    """GW-51D3-RETIRED-VALIDATION / GW-60J-04."""
    assert_retirement_denied(tmp_path, monkeypatch, entries, error)


def assert_retirement_denied(tmp_path, monkeypatch, entries, error):
    config = tmp_path / 'retired-routes.json'
    config.write_text(json.dumps(entries), encoding='utf-8')
    monkeypatch.setattr(gateway_release_bundle, 'RETIRED_ROUTES_PATH', config)
    monkeypatch.setattr(gateway_release_bundle, 'release_resources', lambda: [
        {'kind': 'routes', 'id': 'replacement', 'body': {'uri': '/current', 'methods': ['POST']}},
        {'kind': 'services', 'id': 'service', 'body': {}},
    ])

    output = tmp_path / 'release'
    with pytest.raises(ValueError, match=error) as raised:
        generate(output, '1' * 40, '.github/workflows/ci.yml', '33')
    assert config.name in str(raised.value)
    assert not output.exists()


def test_obsolete_match_preserves_literal_json(tmp_path):
    """GW-60J-06. Empty and absent fields and typed, ordered vars retain their wire values."""
    match = MATCH | {'vars': [['arg_page', '==', 1], ['arg_query', '==', '']],
                     'hosts': [], 'filter_func': ''}
    entry = OBSOLETE | {'match': match}
    config = tmp_path / 'retired.json'
    config.write_text(json.dumps([entry]), encoding='utf-8')
    resources = [{'kind': 'routes', 'id': 'read', 'body': {'uri': match['uri'], 'methods': ['GET']}}]
    actual = gateway_release_bundle.load_retired_routes(config, resources)
    assert json.dumps(actual, sort_keys=True) == json.dumps([entry], sort_keys=True)
