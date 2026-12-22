"""Cold start from the public v3 bundle and synthetic C2/C3 projections only."""
import json
import ssl
import subprocess
from contextlib import ExitStack, closing
from functools import partial
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import IPv4Address, ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from tests.release_bundle_fixture import (
    MODULE_API_QUOTAS, RATE_CLASSES, READ_KEYS, THS_QUOTAS, THS_RATE_CLASSES,
    load_release_routes,
)
from tests.source_api_vertical_fixture import make_pki
from tools import gateway_release_bundle
from tools import gateway_operational_collector as collector
from tools.compile_config import compile_config
from tools.gateway_release_bundle import ROOT, generate
from tools.operational_incidents import SQLiteOperationalIncidentStore
from tools.release_family_public_mcp import oauth_profile_values
from tools.semantic_provider_relay import PinnedHTTPSConnection

BUILD = ('2' * 40, '.github/workflows/ci.yml', '20')
# Independent consumers for every service, including the two MCP listeners.
CONSUMERS = {
    'ouf-mcp-server': 'mcp-generic-execution',
    'mcp-operational-aggregate': 'execute-ouf.operations.summary',
    'ouf-gateway-control-plane': 'execute-ouf.gateway.operations.incidents',
    'ouf-ingestion-runtime': 'mcp-ingestion-status',
    'ouf-onboarding': 'mcp-authorization-policy-bundle-read',
    'ouf-semantic-registry': 'mcp-semantic-search',
    'ouf-udp-object-resolution': 'r4a-udp-runtime-lake-write',
    'ingestion-acquisition-reader': 'execute-ouf-ingestion-acquisition-read',
    'udp-acquisition-reader': 'execute-urban-acquisition-read',
}
MCP = ('ouf-mcp-server', 'mcp-operational-aggregate')
PATHS = {
    'gateway': '/internal/capabilities/v1/execute',
    'recovery': '/internal/capabilities/v1/recovery',
    'authorizationBundle': '/internal/capabilities/v1/authorization/policy-bundle/active',
}
INBOUND = {
    'gateway': ('mcp-generic-execution', 'POST'),
    'authorizationBundle': ('mcp-authorization-policy-bundle-read', 'GET'),
    'recovery': ('mcp-generic-recovery', 'POST'),
}
TEST_ROLES = (*MCP, 'gateway', 'authorizationBundle')
KEYS = (*READ_KEYS, 'gateway.delegationKeyEnv', 'gateway.sourceRevisionOwnerKeyEnv',
        'gateway.semanticProposalOwnerKeyEnv', 'gateway.semanticDiscoveryOwnerKeyEnv',
        'gateway.semanticReadOwnerKeyEnv', 'gateway.oidcClientSecretRef')
QUOTAS = (*RATE_CLASSES, *MODULE_API_QUOTAS, *THS_QUOTAS, *THS_RATE_CLASSES, 'semanticMcp',
          'readOperationsMcp', 'publicMcp', 'publicMcpMetadata', 'onboardingMcp', 'authorizationPolicyRead')


@pytest.fixture(scope='module')
def artifact(tmp_path_factory):
    directory = tmp_path_factory.mktemp('bundle')
    generate(directory, *BUILD)
    return directory


def package(directory):
    return {p.name: p.read_bytes() for p in directory.iterdir()}


def test_rebuild_from_checkout(artifact, tmp_path):
    """PET-gateway-081. Independent directories, no predecessor or export."""
    generate(tmp_path, *BUILD)
    files = package(artifact)
    assert files == package(tmp_path)
    assert set(files) == {'bundle.json', 'manifest.json', 'SHA256SUMS'}
    for marker in (b'bundle-input-', b'BUNDLE_INPUT_', b'installation://', b'.invalid', b'FIXTURE_'):
        assert all(marker not in data for data in files.values())
    bundle = json.loads(files['bundle.json'])
    retired = json.loads((ROOT / 'ouf-config/release/retired-routes.json').read_bytes())
    check_retirements(bundle, retired)


def check_retirements(bundle, retired):
    route_ids = {r['id'] for r in bundle['resources'] if r['kind'] == 'routes'}
    for row, published in zip(retired, bundle['retired'], strict=True):
        if row['supersededBy'] is None:
            assert published == row
        else:
            assert row['supersededBy'] in route_ids
            assert published == {k: v for k, v in row.items() if k != 'reason'}


def test_rebuild_with_obsolete_route(tmp_path, monkeypatch):
    retired = json.loads(gateway_release_bundle.RETIRED_ROUTES_PATH.read_bytes())
    obsolete = dict(kind='routes', id='obsolete-test', supersededBy=None, reason='Unused route',
                    match=dict(uri='/retired-test', uris=None, methods=['GET'], host=None, hosts=None,
                               vars=None, remote_addrs=None, priority=None, filter_func=None, status=0, labels={}))
    retired = sorted([*retired, obsolete], key=lambda row: row['id'])
    source = tmp_path / 'retired.json'
    source.write_text(json.dumps(retired), encoding='utf-8')
    monkeypatch.setattr(gateway_release_bundle, 'RETIRED_ROUTES_PATH', source)
    generate(tmp_path / 'release', *BUILD)
    check_retirements(json.loads((tmp_path / 'release/bundle.json').read_bytes()), retired)


def projection(remote, kind, *, revision=1):
    """Synthetic slices of C2, deliberately independent of the development profile."""
    site = f'fixture-{revision}'
    zone = f'{site}.invalid'
    base = 12000 + 100 * revision
    gateway_host = 'edge'
    mcp_host = 'peer' if remote else gateway_host
    network = ip_network((IPv4Address(bytes([192, 0, 2, 8 * revision])), 29))
    hosts = {host: f'{host}.{zone}' for host in (gateway_host, mcp_host)}
    addresses = {host: network[i] for i, host in enumerate(hosts, start=1)}
    endpoints, certificates, flows = {}, {}, []
    ca = f'ca-{site}'
    # The v3 HTTP upstreams stay on the Gateway host. In both topologies,
    # separate local proxy listeners forward to the declared HTTPS origins.
    for index, role in enumerate((*PATHS, *MCP)):
        target = mcp_host if role in MCP else gateway_host
        source = gateway_host if role in MCP else mcp_host
        dns, port = hosts[target], base + index
        endpoints[role] = dict(hostId=target, listenAddress=str(addresses[target]),
                               listenPort=port, internalOrigin=f'https://{dns}:{port}',
                               tlsName=dns, caRef=ca, path=PATHS.get(role, '/'))
        certificates[role] = dict(hostId=target, sans=[dns])
        flows.append(dict(fromHostId=source, endpointId=role, protocol='https'))
    realm = f'realm-{site}'
    clients = {key: {'clientId': f'{site}-{key}'} for key in
               ('mcpServer', 'semantic', 'ingestion', 'udp', 'onboarding', 'sourceOnboarding')}
    iam = dict(kind=kind, providerId=f'provider-{site}', realm=realm, clients=clients,
               issuer=f'https://{kind}.{zone}:{base + 8}/realms/{realm}')
    clients['gateway'] = dict(clientId=f'gateway-{site}', audience=f'gateway-{site}')
    bindings = {key: f'FIXTURE_{revision}_KEY_{i}' for i, key in enumerate(KEYS)}
    bindings['gateway.oidcClientSecretRef'] = f'$ENV://FIXTURE_{revision}_OIDC'
    values = {
        'installationId': site, 'revision': str(revision), 'gateway.publicApiHost': f'api.{zone}',
        'gateway.issuerUrl': iam['issuer'], 'gateway.requiredAudience': clients['gateway']['audience'],
        'caddy.oidcDiscoveryUrl': iam['issuer'] + '/.well-known/openid-configuration',
        'gateway.managedUploadMediaTypes': 'text/csv',
        **oauth_profile_values({'publicApiBaseUrl': f'https://api.{zone}', 'issuerUrl': iam['issuer']},
                               {'requiredScope': 'mcp.connect'}),
        **{f'iam.workloadClients.{k}': v['clientId'] for k, v in clients.items() if k != 'gateway'},
        **bindings,
    }
    for i, group in enumerate(QUOTAS):
        prefix = f'gateway.rateLimits.{group}.'
        values[prefix + 'count'] = 10 + i + revision
        values[prefix + 'timeWindowSeconds'] = 30 + revision
        if group in RATE_CLASSES:
            values[prefix + 'key'] = 'remote_addr'
    for i, service in enumerate(CONSUMERS):
        proxy = service in MCP
        values['services.bindings.' + service] = ('proxy-' if proxy else '') + service + '-' + site
        values['services.ports.' + service] = base + 10 + i
    return SimpleNamespace(values=values, bindings=bindings, iam=iam, hosts=hosts, endpoints=endpoints,
                           certificates=certificates, ca=ca, flows=flows, mcp_host=mcp_host,
                           network=network, addresses=addresses)


def check_listeners(site):
    listeners = set()
    for role, ep in site.endpoints.items():
        host, port = ep['hostId'], ep['listenPort']
        source = 'edge' if role in MCP else site.mcp_host
        target = site.mcp_host if role in MCP else 'edge'
        dns, cert = site.hosts[target], site.certificates[role]
        address = IPv4Address(ep['listenAddress'])
        listener = (host, address, port)
        if (type(port) is not int or not 1 <= port <= 65535 or listener in listeners
                or host != target or address != site.addresses[target] or address not in site.network
                or address.is_loopback or '.' not in dns or ep['path'] != PATHS.get(role, '/')
                or ep['internalOrigin'] != f'https://{dns}:{port}' or ep['tlsName'] != dns
                or cert['hostId'] != host or dns not in cert['sans'] or ep['caRef'] != site.ca
                or dict(fromHostId=source, endpointId=role, protocol='https') not in site.flows):
            raise ValueError('GATEWAY_LISTENER endpoints')
        listeners.add(listener)
    upstreams = {(site.values['services.bindings.' + s], site.values['services.ports.' + s]) for s in CONSUMERS}
    if len(upstreams) != len(CONSUMERS):
        raise ValueError('GATEWAY_LISTENER services')


def destinations(site, routes, *, roles=(*PATHS, *MCP)):
    """Require materialized internal routes, even when the source compiles."""
    check_listeners(site)
    urls = {}
    for role in roles:
        ep = site.endpoints[role]
        if role in INBOUND:
            route_id, method = INBOUND[role]
            route = routes.get(route_id, {})
            if (route.get('uri') != ep['path'] or route.get('methods') != [method]
                    or route.get('labels', {}).get('ouf-exposure') != 'internal'
                    or route.get('status', 1) != 1):
                raise ValueError(f'GATEWAY_ROUTE {role}')
        urls[role] = ep['internalOrigin'] + ep['path']
    return urls


def materialize(directory, site):
    routes = load_release_routes(directory, *BUILD, site.values, bindings=site.bindings)
    assert '$installation' not in json.dumps(routes)
    return {route['id']: route for route in routes}


def test_runtime_bindings_blocked_for_installers(artifact):
    routes = materialize(artifact, projection(True, 'existing-iam'))
    status = routes['mcp-generic-execution']
    lua = routes['execute-ouf.gateway.operations.incidents']['plugins']['serverless-post-function']
    assert 'os.getenv(DELEGATION_KEY_ENV)' in json.dumps(lua)
    assert 'os.getenv(RECEIPT_KEY_ENV)' in json.dumps(lua)
    assert status['plugins']['openid-connect']['client_secret'].startswith('$ENV://')
    register = (ROOT / 'docs/CONFIGURATION_REGISTER.md').read_text(encoding='utf-8')
    assert 'BLOCKED · 15 e 22 · C1' in register


def test_recovery_requires_materialized_route(artifact):
    site = projection(True, 'existing-iam')
    routes = materialize(artifact, site)
    assert all(r.get('uri') != PATHS['recovery'] for r in routes.values())
    with pytest.raises(ValueError, match='GATEWAY_ROUTE recovery'):
        destinations(site, routes)
    register = (ROOT / 'docs/CONFIGURATION_REGISTER.md').read_text(encoding='utf-8')
    assert 'BLOCKED · 15 e 22 · MCP_GATEWAY_RECOVERY_ENDPOINT' in register


@pytest.mark.parametrize('role,route_id', [('gateway', 'mcp-generic-execution'),
                                          ('authorizationBundle', 'mcp-authorization-policy-bundle-read')])
def test_missing_gateway_listener_route_denied(artifact, role, route_id):
    site = projection(True, 'existing-iam')
    routes = materialize(artifact, site)
    route = routes.pop(route_id)
    for override in (None, {'status': 0}, {'labels': {'ouf-exposure': 'public'}},
                     {'uri': PATHS['recovery']}, {'methods': ['DELETE']}):
        if override is not None:
            routes[route_id] = route | override
        with pytest.raises(ValueError, match=f'GATEWAY_ROUTE {role}'):
            destinations(site, routes, roles=(role,))


@pytest.mark.parametrize('kind', ['keycloak-ouf', 'existing-iam'])
def test_private_projections_and_status_owner(artifact, kind):
    """PET-gateway-067. Same public bytes, different consumers, IAM and quotas."""
    original = package(artifact)
    compiled = {r['id']: r for r in compile_config(ROOT / 'ouf-config')['routes']}
    for remote, revision in ((False, 1), (True, 1), (True, 2)):
        site = projection(remote, kind, revision=revision)
        iam_before = json.dumps(site.iam, sort_keys=True)
        routes = materialize(artifact, site)
        urls = destinations(site, routes, roles=TEST_ROLES)
        if not remote:
            local_routes, local_urls = routes, urls
        elif revision == 1:
            # Moving only MCP changes the proxy destinations, not the APISIX listeners.
            assert routes == local_routes
            assert {k for k in urls if urls[k] != local_urls[k]} == set(MCP)
        assert len({urlsplit(url).netloc for url in urls.values()}) == len(TEST_ROLES)
        assert urlsplit(urls['gateway']).path == routes['mcp-generic-execution']['uri']
        assert urlsplit(urls['authorizationBundle']).path == routes['mcp-authorization-policy-bundle-read']['uri']
        assert not any('analysis-mandates' in name for name in site.values)
        for route in routes.values():
            if 'upstream' in route:
                node, = route['upstream']['nodes']
                assert type(node['port']) is int
                assert any((node['host'], node['port']) == (site.values['services.bindings.' + key],
                                                           site.values['services.ports.' + key])
                           for key in CONSUMERS)
        for service, consumer in CONSUMERS.items():
            upstream = routes[consumer]['upstream']
            node, = upstream['nodes']
            assert (node['host'], node['port']) == (site.values['services.bindings.' + service],
                                                    site.values['services.ports.' + service])
            if service in MCP:
                assert upstream['scheme'] == 'http'
                assert urlsplit(urls[service]).hostname == site.hosts[site.mcp_host]
        status = routes['mcp-generic-execution']
        path = status['plugins']['proxy-rewrite']['uri']
        assert path == '/api/internal/v1/mcp/operations/status'
        for channel in ('api-system-status', 'mcp-system-status'):
            binding = compiled[channel]
            assert binding['service_id'] == 'ouf-mcp-server'
            assert binding['x-ouf-capability']['owner'] == 'mcp'
            assert binding['x-ouf-capability']['capabilityId'] == 'ouf.system.status'
            assert binding['plugins']['proxy-rewrite']['uri'] == path
        fields = status['plugins']['request-validation']['body_schema']['properties']
        assert fields['CapabilityID']['enum'] == ['ouf.system.status']
        assert fields['Owner']['enum'] == ['mcp']
        oidc = status['plugins']['openid-connect']
        assert oidc['claim_validator']['issuer']['valid_issuers'] == [site.iam['issuer']]
        assert oidc['client_id'] == site.iam['clients']['gateway']['audience']
        assert oidc['client_secret'] == site.bindings['gateway.oidcClientSecretRef']
        assert oidc['discovery'] == site.values['caddy.oidcDiscoveryUrl']
        assert status['labels']['ouf-mcp-workload'] == site.iam['clients']['mcpServer']['clientId']
        count = status['plugins']['limit-count']
        assert count['count'] == site.values['gateway.rateLimits.readOperationsMcp.count']
        assert count['time_window'] == site.values['gateway.rateLimits.readOperationsMcp.timeWindowSeconds']
        assert json.dumps(site.iam, sort_keys=True) == iam_before
        assert site.values['installationId'].encode() not in original['bundle.json']
    assert package(artifact) == original


@pytest.mark.parametrize('field,bad', [
    ('gateway.issuerUrl', None), ('gateway.issuerUrl', 'https://user@issuer.invalid'),
    ('caddy.oidcDiscoveryUrl', 'http://issuer.invalid/discovery'),
    ('services.ports.ouf-mcp-server', True), ('services.ports.ouf-mcp-server', '9000'),
    ('services.ports.ouf-mcp-server', 65536), ('gateway.rateLimits.publicMcp.count', 0),
    ('iam.workloadClients.mcpServer', ''), ('gateway.oidcClientSecretRef', 'CLEAR_SENTINEL'),
    ('gateway.delegationKeyEnv', 'CLEAR_SENTINEL'), ('gateway.oidcClientSecretRef', '$ENV://OTHER'),
])
def test_bad_projection_stops_before_materialization(artifact, field, bad):
    site = projection(True, 'existing-iam')
    if bad is None:
        del site.values[field]
    else:
        site.values[field] = bad
    with pytest.raises(ValueError, match='^GATEWAY_') as error:
        materialize(artifact, site)
    assert 'SENTINEL' not in str(error.value)


def test_tampered_checksum(artifact, tmp_path):
    for name, data in package(artifact).items():
        if name == 'SHA256SUMS':
            data = (b'1' if data.startswith(b'0') else b'0') + data[1:]
        (tmp_path / name).write_bytes(data)
    with pytest.raises(AssertionError):
        materialize(tmp_path, projection(False, 'keycloak-ouf'))


@pytest.mark.parametrize('defect', ['alias', 'http', 'san', 'ca', 'flow', 'address', 'collision', 'backend'])
def test_remote_listener_rejected(defect):
    site = projection(True, 'existing-iam')
    target = site.endpoints['ouf-mcp-server']
    if defect == 'alias':
        site.hosts[site.mcp_host] = 'local-alias'
        for role in MCP:
            ep = site.endpoints[role]
            ep['internalOrigin'] = f"https://local-alias:{ep['listenPort']}"
            ep['tlsName'] = 'local-alias'
            site.certificates[role]['sans'] = ['local-alias']
    elif defect == 'http':
        target['internalOrigin'] = target['internalOrigin'].replace('https:', 'http:')
    elif defect == 'san':
        site.certificates['gateway']['sans'] = ['unrelated.invalid']
    elif defect == 'ca':
        site.endpoints['authorizationBundle']['caRef'] = 'unknown'
    elif defect == 'flow':
        site.flows.clear()
    elif defect == 'address':
        target['listenAddress'] = site.endpoints['gateway']['listenAddress']
    elif defect == 'collision':
        site.endpoints['recovery'].update(site.endpoints['gateway'], path=PATHS['recovery'])
    else:
        for prefix in ('services.bindings.', 'services.ports.'):
            site.values[prefix + MCP[1]] = site.values[prefix + MCP[0]]
    with pytest.raises(ValueError, match='GATEWAY_LISTENER'):
        check_listeners(site)


class Listener(BaseHTTPRequestHandler):
    """One allowed authority, method and path per simulated listener."""

    def log_message(self, *args):
        pass

    def handle_request(self):
        received = self.headers['Host'], self.command, self.path
        status = 403
        if received == self.server.expected:
            self.server.seen.append(received)
            status = self.server.forward() if self.server.forward else 204
        self.send_response(status)
        self.end_headers()

    do_GET = do_POST = handle_request


def start_listener(stack, server, expected, *, tls=None, forward=None):
    server.expected = expected
    server.seen = []
    server.forward = forward
    if tls:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    worker = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
    worker.start()
    stack.callback(worker.join, timeout=3)
    stack.callback(server.shutdown)


def test_proxy_to_remote_mcp_over_tls(artifact, tmp_path):
    loopback = str(IPv4Address(bytes([127, 0, 0, 1])))
    with ExitStack() as stack:
        # Reserve independent ephemeral ports *before* projecting and resolving the bundle.
        def reserve():
            return stack.enter_context(HTTPServer((loopback, 0), Listener))

        services = {service: reserve() for service in CONSUMERS}
        listeners = {role: reserve() for role in TEST_ROLES}
        site = projection(True, 'existing-iam')
        for service, server in services.items():
            site.values['services.ports.' + service] = server.server_port
        for role, server in listeners.items():
            ep = site.endpoints[role]
            ep.update(listenPort=server.server_port, internalOrigin=f"https://{ep['tlsName']}:{server.server_port}")
        routes = materialize(artifact, site)
        admin = {key: routes[key] for key in CONSUMERS.values()}
        assert all(r['labels']['ouf-exposure'] == 'internal' for r in admin.values())
        urls = destinations(site, admin, roles=TEST_ROLES)
        targets = {role: urlsplit(url) for role, url in urls.items()}

        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        contexts = {}
        for name in site.hosts.values():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            with TemporaryDirectory(dir=tmp_path) as directory:
                ca, cert, key = make_pki(Path(directory), name)
                context.load_cert_chain(cert, key)
                trust.load_verify_locations(cafile=str(ca))
            contexts[name] = context

        requests = {
            MCP[0]: ('POST', '/api/internal/v1/mcp/operations/status'),
            MCP[1]: ('POST', '/api/internal/v1/mcp/operations/summary'),
            'gateway': ('POST', PATHS['gateway']),
            'authorizationBundle': ('GET', PATHS['authorizationBundle']),
        }
        for role, server in listeners.items():
            target = targets[role]
            assert target.port == server.server_port
            start_listener(stack, server, (target.netloc, *requests[role]), tls=contexts[target.hostname])

        def send_tls(target, method, path, context=trust):
            # Pin only the synthetic DNS answer. Host, SNI and port come from the URL.
            with closing(PinnedHTTPSConnection(target.hostname, target.port, loopback, 3, context)) as client:
                client.request(method, path)
                return client.getresponse().status

        for service, server in services.items():
            route = admin[CONSUMERS[service]]
            method, = route['methods']
            path = route['plugins']['proxy-rewrite']['uri']
            authority = f"{site.values['services.bindings.' + service]}:{server.server_port}"
            forward = None
            if service in MCP:
                forward = partial(send_tls, targets[service], method, path)
            start_listener(stack, server, (authority, method, path), forward=forward)

        for index, (service, consumer) in enumerate(CONSUMERS.items()):
            route = admin[consumer]
            assert route['upstream']['scheme'] == 'http'
            node, = route['upstream']['nodes']
            assert node['port'] == services[service].server_port
            method, = route['methods']
            path = route['plugins']['proxy-rewrite']['uri']
            other = tuple(services.values())[(index + 1) % len(services)]
            for port, expected in [(node['port'], 204), (other.server_port, 403)]:
                with closing(HTTPConnection(loopback, port, timeout=3)) as client:
                    client.request(method, path, headers={'Host': f"{node['host']}:{port}"})
                    assert client.getresponse().status == expected

        for role, target in targets.items():
            method, path = requests[role]
            if role in INBOUND:
                assert send_tls(target, method, target.path) == 204
            # Swap ports on the same host: TLS still succeeds, the other role must refuse.
            pair = MCP if role in MCP else ('gateway', 'authorizationBundle')
            other = targets[pair[1 - pair.index(role)]]
            assert send_tls(other, method, path) == 403
            wrong_host = site.hosts['edge' if role in MCP else site.mcp_host]
            with pytest.raises(ssl.SSLCertVerificationError):
                send_tls(target._replace(netloc=f'{wrong_host}:{target.port}'), method, path)
            with pytest.raises(ssl.SSLCertVerificationError):
                send_tls(target, method, path, ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        for server in (*services.values(), *listeners.values()):
            assert server.seen == [server.expected]


def test_empty_collectors_restart_and_recover(tmp_path, monkeypatch):
    """PET-gateway-066. Real WAL and collector, synthetic etcd and proxy observations."""
    directory = tmp_path / 'collector'
    directory.mkdir(mode=0o700)
    path = directory / 'incidents.sqlite'
    container = 'fixture-control'
    args = collector.parser().parse_args(['etcd', '--store', str(path), '--container', container])

    def healthy(command, **kwargs):
        assert command == ['docker', 'exec', container, 'etcdctl', 'endpoint', 'health']
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(collector.subprocess, 'run', healthy)
    assert not path.exists()
    assert args.run(args) == 0

    def observe(reader, status, now):
        reader.observe(f'"POST {PATHS["gateway"]} HTTP/1.1" {status} 0 0.010 "-" "-" backend 0.005 {status} "-" "-"',
                       now=now)

    with closing(SQLiteOperationalIncidentStore(path)) as store:
        assert store.list_incidents() == []
        assert store.collector_freshness(60) == {'APISIX': False, 'ETCD': True}
        reader = collector.ApisixIncidentCollector(store, 2, 30)
        observe(reader, 503, 10)
        observe(reader, 503, 11)
        incident, = store.list_incidents()
        assert incident.lifecycle_state == 'OPEN'
        assert all(store.collector_freshness(60).values())
    with closing(SQLiteOperationalIncidentStore(path)) as store:
        reader = collector.ApisixIncidentCollector(store, 2, 30)
        assert reader.open_keys == {incident.dedup_key}
        observe(reader, 503, 20)
        observe(reader, 503, 21)
        repeated, = store.list_incidents()
        assert repeated.incident_id == incident.incident_id and repeated.occurrence_count == 2
        observe(reader, 200, 22)
    with closing(SQLiteOperationalIncidentStore(path)) as store:
        resolved, = store.list_incidents()
        assert resolved.incident_id == incident.incident_id and resolved.lifecycle_state == 'RESOLVED'
        assert not store.active_incident_keys()
