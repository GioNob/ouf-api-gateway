import copy
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import socketserver
import subprocess
import sys
from threading import Thread
import time

import pytest
import yaml

from tools.materialize_semantic_provider import materialize
from tools.materialize_semantic_provider_runtime import RuntimePlanDenied, compile_plan
from tools.materialize_semantic_provider_tls import materialize_tls


def binding():
    return {
        'installation': 'install-test', 'issuer': 'https://auth.example/realms/test',
        'audience': 'gateway-test', 'workload': 'semantic-test', 'scope': 'gateway.southbound.invoke',
        'tenants': ['tenant-test'], 'searchPath': '/provider/search', 'fetchPath': '/provider/fetch',
        'searchRouteId': 'provider-search', 'fetchRouteId': 'provider-fetch',
        'receiptKeyEnvironment': 'OUF_SEMANTIC_PROVIDER_OWNER_KEY', 'oidcSecretRef': '$ENV://OIDC_SECRET',
        'upstream': {'type': 'roundrobin', 'scheme': 'https', 'nodes': {'adapter.example:9443': 1},
                     'pass_host': 'rewrite', 'upstream_host': 'adapter.example',
                     'timeout': {'connect': 3, 'send': 3, 'read': 25}},
        'tlsProfile': {'role': 'DEDICATED_SOUTHBOUND', 'mode': 'NGINX_PROXY_SSL_VERIFY',
                       'trustedCertificateFile': '/runtime/trust.pem', 'verifyDepth': 3},
        'rateLimit': {'count': 20, 'time_window': 60, 'key_type': 'var', 'key': 'remote_addr',
                      'policy': 'local', 'rejected_code': 429},
        'maxRequestBytes': 65536,
    }


def external_binding():
    cfg = binding()
    del cfg['rateLimit']
    return dict(cfg, rateLimitFile='/quota-data/provider.json', rateLimitStateDirectory='/quota-state')


def redis_binding():
    cfg = external_binding()
    del cfg['rateLimitStateDirectory']
    return dict(cfg, rateLimitRedis={'policy': 'redis', 'redis_host': 'redis.example', 'redis_port': 6379})


def runtime_plan(cfg, *, provider_options=None, **installation):
    if not hasattr(socketserver, 'ForkingMixIn'):
        pytest.skip('adapter binding is packaged with the POSIX transport server')
    admission = {key: cfg[key] for key in ('installation', 'issuer', 'audience', 'workload', 'scope', 'tenants')}
    adapter = {
        'listenAddress': '0.0.0.0', 'listenPort': 9443, 'maxWorkers': 4, 'requestTimeoutSeconds': 20,
        'searchPath': cfg['searchPath'], 'fetchPath': cfg['fetchPath'], 'admission': admission,
        'provider': {'endpoint': 'https://provider.example/sparql',
                     'namespace_prefixes': ['https://vocab.example/class/'], 'allowed_cidrs': [],
                     'max_request_bytes': 65536, 'max_response_bytes': 1048576,
                     'max_intent_chars': 2000, 'timeout_seconds': 10, 'ca_file': '/runtime/trust.pem'},
        'receiptKeyFile': '/runtime/receipt.key', 'tlsCertificateFile': '/runtime/server.crt',
        'tlsPrivateKeyFile': '/runtime/server.key',
    }
    adapter['provider'].update(provider_options or {})
    return compile_plan({'routes': cfg, 'adapter': adapter,
                         'tlsIdentities': {'adapterHostname': 'adapter.example',
                                           'southboundHostname': 'southbound.example'},
                         'dns': {'resolvers': ['192.0.2.53'], 'networkIPVersion': 4, 'resolverPort': 53},
                         **installation})


def tls_bootstrap(cfg):
    transport = {'listenAddress': '0.0.0.0', 'listenPort': 10443,
                 'serverHostname': 'southbound.example', 'sslResourceId': 'provider-fixture'}
    # The bootstrap validates the PEM envelope. Installation verifies the key pair.
    return materialize_tls(cfg, transport,
                           certificate_pem='-----BEGIN CERTIFICATE-----\n' + 'A' * 100 + '\n-----END CERTIFICATE-----',
                           private_key_pem='-----BEGIN PRIVATE KEY-----\n' + 'A' * 64 + '\n-----END PRIVATE KEY-----\n')


def test_predecessor_outputs_are_identical_without_external_quota():
    # Capture origin/main ead98dd before the D-107 materializer change.
    outputs = [materialize({'routes': []}, binding()), tls_bootstrap(binding())]
    digest = hashlib.sha256(json.dumps(outputs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    assert digest == 'af2fb9659b9a103bf6e99014ecfe42c31fad55425fef986f4c7f418c5249a183'


def test_predecessor_runtime_plan_is_identical_without_external_quota():
    output = runtime_plan(binding())
    digest = hashlib.sha256(json.dumps(output, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    assert digest == '1d3c1fcf8eb6ad4b0e9454eb63344455977c96cf3cff4af6f81677bea6dbda62'


def test_external_quota_is_sealed_after_admission_on_both_routes():
    bootstrap = tls_bootstrap(external_binding())
    candidate = materialize({'routes': []}, external_binding())['routes']
    assert bootstrap['resources']['routes'] == candidate
    assert 'limit-count' not in bootstrap['runtimeConfiguration']['plugins']
    predecessor = materialize({'routes': []}, binding())['routes']
    without_quota = copy.deepcopy(candidate)
    for name, route, legacy in zip(('search', 'fetch'), without_quota, predecessor, strict=True):
        quota = route['plugins']['serverless-post-function']['functions'].pop()
        assert 'return 429,' in quota and 'PROVIDER_RATE_LIMITED' not in quota
        assert route['upstream']['retries'] == 0
        assert quota.startswith('local RATE_FILE="/quota-data/provider.json"\n'
                                f'local STATE_PATH="/quota-state/{name}"\n')
        assert 'limit-count' not in route['plugins']
        route['plugins']['limit-count'] = legacy['plugins']['limit-count']
    assert without_quota == predecessor


def test_provider_retry_after_limit_is_independent_of_local_quota():
    plan = runtime_plan(external_binding(), provider_options={'max_retry_after_seconds': 120})
    assert plan['adapterConfiguration']['provider']['max_retry_after_seconds'] == 120
    assert plan['southboundRoutes'] == runtime_plan(external_binding())['southboundRoutes']


def test_external_quota_runtime_plan_requires_installation_gates():
    plan = runtime_plan(external_binding())
    assert plan['southboundRoutes']['routes'] == tls_bootstrap(external_binding())['resources']['routes']
    assert plan['southboundReplicas'] == 1
    assert plan['installationGates'][-3:] == ['READ_ONLY_PROVIDER_QUOTA_DATA', 'SINGLE_SOUTHBOUND_REPLICA',
                                              'PERSISTENT_PROVIDER_QUOTA_STATE']


@pytest.mark.parametrize('make_binding', [binding, external_binding])
def test_planner_refuses_multiple_replicas_with_local_quota(make_binding):
    with pytest.raises(RuntimePlanDenied, match='SHARED_PROVIDER_QUOTA_REQUIRED_FOR_MULTIPLE_REPLICAS'):
        runtime_plan(make_binding(), southboundReplicas=2)


@pytest.mark.parametrize('replicas', [0, -1, True, '2', 1.5, None])
def test_planner_refuses_invalid_replica_count(replicas):
    with pytest.raises(RuntimePlanDenied, match='SOUTHBOUND_REPLICA_COUNT_INVALID'):
        runtime_plan(external_binding(), southboundReplicas=replicas)


def test_planner_uses_shared_redis_counter_on_both_routes():
    cfg = redis_binding()
    plan = runtime_plan(cfg, southboundReplicas=2)
    bootstrap = tls_bootstrap(cfg)
    routes = plan['southboundRoutes']['routes']
    assert plan['southboundReplicas'] == 2
    assert plan['installationGates'][-2:] == ['READ_ONLY_PROVIDER_QUOTA_DATA', 'SHARED_PROVIDER_QUOTA_REDIS']
    assert routes == bootstrap['resources']['routes']
    assert 'limit-count' in bootstrap['runtimeConfiguration']['plugins']
    for route, name in zip(routes, ('search', 'fetch'), strict=True):
        plugins = route['plugins']
        assert plugins['limit-count'] == {
            **cfg['rateLimitRedis'], 'count': '$ouf_provider_quota_count', 'time_window': '$ouf_provider_quota_window',
            'key_type': 'constant', 'key': f'ouf-provider:install-test:{name}', 'rejected_code': 429,
            'allow_degradation': False, 'sync_interval': -1, '_meta': {'priority': -2001},
        }
        assert plugins['serverless-post-function']['functions'][-1].startswith(
            'local RATE_FILE="/quota-data/provider.json"\nlocal STATE_PATH=nil\n')


@pytest.mark.parametrize('redis', [
    None, {'policy': 'redis'},
    {'policy': 'local', 'redis_host': 'redis.example', 'redis_port': 6379},
    {'policy': 'redis', 'redis_host': 'redis.example', 'redis_port': 0},
    {'policy': 'redis', 'redis_host': 'redis..example', 'redis_port': 6379},
])
def test_planner_refuses_invalid_shared_quota_declaration(redis):
    with pytest.raises(ValueError, match='explicit shared Redis quota endpoint required'):
        runtime_plan(dict(redis_binding(), rateLimitRedis=redis), southboundReplicas=2)


@pytest.mark.parametrize('route', [
    {'id': 'provider-search', 'uri': '/other', 'methods': ['GET']},
    {'uri': '/provider/search', 'methods': ['POST']},
    {'uris': ['/other', '/provider/search'], 'hosts': ['other.example', '*.example'], 'methods': ['POST']},
    {'uris': ['/provider/fetch'], 'host': 'other.example', 'methods': ['HEAD', 'GET']},
    {'uris': ['/provider/fetch'], 'hosts': ['other.example']},
    {'uri': '/provider/search', 'methods': []},
    {'uris': ['/provider/*'], 'methods': ['POST']},
])
def test_existing_route_overlapping_provider_binding_is_refused(route):
    with pytest.raises(ValueError, match='provider binding already exists'):
        materialize({'routes': [{'id': 'other', **route}]}, external_binding())


def test_existing_numeric_route_id_conflicts_with_same_text_id():
    existing = {'routes': [{'id': 42, 'uri': '/other'}]}
    with pytest.raises(ValueError, match='provider binding already exists'):
        materialize(existing, dict(external_binding(), searchRouteId='42'))


def test_existing_routes_with_disjoint_paths_or_methods_are_preserved():
    routes = [
        {'id': 'different-method', 'uris': ['/provider/search'], 'hosts': ['*.example'], 'methods': ['GET']},
        {'id': 'different-path', 'uri': '/provider/fetching*', 'methods': ['GET']},
    ]
    snapshot = {'routes': copy.deepcopy(routes)}
    assert materialize(snapshot, external_binding())['routes'][:2] == routes
    assert snapshot == {'routes': routes}


@pytest.mark.parametrize('changes', [
    {'rateLimitFile': None}, {'rateLimitFile': '/quota-data/../provider.json'},
    {'rateLimitFile': '/runtime/trust.pem'}, {'rateLimitStateDirectory': '/quota-data'},
    {'rateLimitStateDirectory': 'relative/path'}, {'rateLimit': binding()['rateLimit']},
    {'rateLimitRedis': redis_binding()['rateLimitRedis']},
])
def test_invalid_or_mixed_external_binding_is_refused(changes):
    with pytest.raises(ValueError):
        materialize({'routes': []}, {**external_binding(), **changes})


def test_external_binding_requires_both_paths():
    cfg = external_binding()
    del cfg['rateLimitFile']
    with pytest.raises(ValueError):
        materialize({'routes': []}, cfg)


INVALID_DATA = [
    b'', b'{}', b'{"count":200}', b'{"timeWindowSeconds":60}',
    b'{"count":200,"timeWindowSeconds":60,"count":201}',
    b'{"count":200,"timeWindowSeconds":60,"other":true}',
    b'{"count":true,"timeWindowSeconds":60}', b'{"count":200,"timeWindowSeconds":null}',
    b'{"count":"200","timeWindowSeconds":60}', b'{"count":200.0,"timeWindowSeconds":60}',
    b'{"count":200,"timeWindowSeconds":6e1}', b'{"count":0200,"timeWindowSeconds":60}',
    b'{"count":0,"timeWindowSeconds":60}', b'{"count":1001,"timeWindowSeconds":60}',
    b'{"count":200,"timeWindowSeconds":0}', b'{"count":200,"timeWindowSeconds":3601}',
    b'{"count":200,"timeWindowSeconds":60}' + b' ' * 128,
]


@pytest.mark.skipif(sys.platform != 'linux', reason='requires Linux POSIX quota reader')
def test_redis_quota_reader_supplies_only_validated_request_variables(tmp_path):
    from lupa.luajit21 import LuaRuntime

    rate_data = tmp_path / 'quota.json'
    cfg = dict(redis_binding(), rateLimitFile=rate_data.as_posix())
    routes = materialize({'routes': []}, cfg)['routes']
    lua = LuaRuntime()
    for route in routes:
        read_quota = lua.execute(route['plugins']['serverless-post-function']['functions'][-1])
        rate_data.unlink(missing_ok=True)
        ctx = lua.table(var=lua.table())
        assert read_quota(None, ctx) == 503
        for invalid in INVALID_DATA:
            rate_data.write_bytes(invalid)
            assert read_quota(None, ctx) == 503
        assert list(ctx.var.items()) == []
        for count, window in ((200, 60), (20, 15)):
            rate_data.write_text(json.dumps({'count': count, 'timeWindowSeconds': window}), encoding='utf-8')
            assert read_quota(None, ctx) is None
            assert dict(ctx.var.items()) == {'ouf_provider_quota_count': str(count),
                                             'ouf_provider_quota_window': str(window)}


@pytest.mark.skipif(sys.platform != 'linux', reason='requires Linux POSIX quota storage')
def test_sealed_reader_and_persistent_windows(tmp_path):
    from lupa.luajit21 import LuaRuntime

    rate_data = tmp_path / 'quota.json'
    state = tmp_path / 'state'
    for name in ('search', 'fetch'):
        initial = state / name / 'window'
        initial.parent.mkdir(parents=True)
        initial.write_bytes(b'0 0\n')
    cfg = dict(external_binding(), rateLimitFile=rate_data.as_posix(), rateLimitStateDirectory=state.as_posix())
    routes = materialize({'routes': []}, cfg)['routes']
    now = 10_000
    processes = []

    def load_worker():
        lua = LuaRuntime()
        lua.execute('ngx = {header = {}, update_time = function() end, now = function() return clock() end}')
        lua.globals().clock = lambda: now
        return [lua.execute(route['plugins']['serverless-post-function']['functions'][-1]) for route in routes]

    processes.extend(load_worker() for _ in range(2))
    assert [probe(None, None) for probe in processes[0]] == [503, 503]
    for invalid in INVALID_DATA:
        rate_data.write_bytes(invalid)
        assert [probe(None, None) for probe in processes[1]] == [503, 503]
    rate_data.write_bytes(b'{ "timeWindowSeconds": 60, "count": 200 }\n')
    for route in range(2):
        assert all(processes[i % 2][route](None, None) is None for i in range(200))
        assert load_worker()[route](None, None) == 429

    rate_data.unlink()
    assert processes[0][0](None, None) == 503
    rate_data.write_bytes(b'{"count":1,"timeWindowSeconds":3600}')
    now += 59.999
    assert processes[1][0](None, None) == 429
    now = 10_060
    assert [probe(None, None) for probe in processes[1]] == [None, None]
    assert [probe(None, None) for probe in processes[0]] == [429, 429]
    (state / 'search' / 'window').write_bytes(b'broken')
    (state / 'fetch' / 'window').unlink()
    assert [probe(None, None) for probe in processes[1]] == [503, 503]

    # Refreshing data after a long outage must leave broken storage blocked.
    rate_data.unlink()
    now += 8 * 3600
    assert [probe(None, None) for probe in load_worker()] == [503, 503]
    rate_data.write_bytes(b'{"count":1000,"timeWindowSeconds":1}')
    assert [probe(None, None) for probe in load_worker()] == [503, 503]


APISIX_IMAGE = 'apache/apisix:3.18.0-debian'


@pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX image')
def test_one_apisix_replica_shares_quotas_across_workers_per_route(tmp_path):
    class Provider(BaseHTTPRequestHandler):
        def serve(self):
            self.server.calls.append((self.command, self.path))
            self.send_response(204)
            self.end_headers()

        do_POST = do_GET = serve

        def log_message(self, *args):
            pass

    provider = ThreadingHTTPServer(('127.0.0.1', 0), Provider)
    provider.calls = []
    thread = Thread(target=provider.serve_forever, daemon=True)
    thread.start()
    cfg = external_binding()
    routes = materialize({'routes': []}, cfg)['routes']
    for route in routes:
        # Use the emitted quota code with a local provider and fixture admission.
        route['plugins'].pop('openid-connect')
        route['plugins']['serverless-post-function']['functions'][0] = (
            'return function() ngx.header["X-Test-Worker"] = tostring(ngx.worker.pid()) '
            'ngx.header["X-Test-IP"] = ngx.var.remote_addr end')
        route['upstream'] = {'type': 'roundrobin', 'scheme': 'http',
                             'nodes': {f'127.0.0.1:{provider.server_port}': 1}, 'retries': 0}
    routes_yaml = tmp_path / 'apisix.yaml'
    routes_yaml.write_text(yaml.safe_dump({'routes': routes}) + '\n#END\n', encoding='utf-8')
    data, state = tmp_path / 'data', tmp_path / 'state'
    data.mkdir(mode=0o755)
    state.mkdir(mode=0o755)
    for name in ('search', 'fetch'):
        route_state = state / name
        route_state.mkdir()
        route_state.chmod(0o777)  # The test container user owns writes to this fixture.
        (route_state / 'window').write_bytes(b'0 0\n')
    rate = data / 'provider.json'

    def publish_rate(raw):
        staging = data / 'next.json'
        staging.write_bytes(raw)
        staging.replace(rate)

    endpoints = [('POST', cfg['searchPath']), ('GET', cfg['fetchPath'] + '?target=fixture')]
    container = None

    def request(index, route=0):
        ip = ('127.0.0.2', '127.0.0.3')[index % 2]
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=3, source_address=(ip, 0))
        try:
            conn.request(*endpoints[route])
            response = conn.getresponse()
            payload = response.read()
            if response.status == 429:
                assert b'PROVIDER_RATE_LIMITED' not in payload
            return (response.status, response.getheader('X-Test-Worker'), response.getheader('X-Test-IP'),
                    response.getheader('Retry-After'))
        finally:
            conn.close()

    try:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        conf = {'apisix': {'node_listen': port, 'enable_admin': False, 'enable_control': False,
                           'enable_reuseport': True, 'ssl': {'enable': False}},
                'nginx_config': {'worker_processes': 2, 'http': {'enable_access_log': False}},
                'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
                'plugins': ['client-control', 'serverless-pre-function', 'serverless-post-function']}
        config_yaml = tmp_path / 'config.yaml'
        config_yaml.write_text(yaml.safe_dump(conf), encoding='utf-8')
        container = subprocess.check_output([
            'docker', 'run', '-d', '--network', 'host',
            '-v', f'{config_yaml}:/usr/local/apisix/conf/config.yaml:ro',
            '-v', f'{routes_yaml}:/usr/local/apisix/conf/apisix.yaml:ro',
            '-v', f'{data}:/quota-data:ro', '-v', f'{state}:/quota-state:rw', APISIX_IMAGE,
        ], text=True, timeout=120).strip()
        until = time.monotonic() + 30
        while True:
            try:
                status, worker, _, _ = request(0)
                if status == 503 and worker:
                    break
            except OSError:
                pass
            assert time.monotonic() < until, 'APISIX route did not fail closed on missing data'
            time.sleep(0.1)
        assert not provider.calls
        publish_rate(b'{"count":200,"timeWindowSeconds":60,"count":201}')
        assert all(request(i, route)[0] == 503 for i in range(2) for route in range(2))
        assert not provider.calls

        publish_rate(b'{"count":200,"timeWindowSeconds":60}\n')
        for route in range(2):
            responses = [request(i, route) for i in range(201)]
            assert [res[0] for res in responses] == [204] * 200 + [429]
            assert {res[2] for res in responses} == {'127.0.0.2', '127.0.0.3'}
            assert len({res[1] for res in responses}) == 2
            assert 0 < int(responses[-1][3]) <= 60
        assert provider.calls == [endpoints[0]] * 200 + [endpoints[1]] * 200

        # Replacing the data preserves in-flight state. Both routes now wait out
        # their original window before using the new count and duration.
        publish_rate(b'{"count":20,"timeWindowSeconds":15}')
        for route in range(2):
            assert request(route, route)[0] == 429
        until = time.monotonic() + 61
        for route in range(2):
            while True:
                status, _, _, retry = request(route, route)
                if status == 204:
                    break
                assert status == 429 and time.monotonic() < until
                time.sleep(min(int(retry), 1))
            with ThreadPoolExecutor(max_workers=8) as burst:
                statuses = list(burst.map(lambda i: request(i, route)[0], range(32)))
            assert set(statuses) <= {204, 429, 503}
            admitted = statuses.count(204)
            assert admitted <= 19  # One permit was used at the reset probe.
            assert all(request(i, route)[0] == 204 for i in range(19 - admitted))
            assert request(1 - route, route)[0] == 429
        assert provider.calls[400:] == [endpoints[0]] * 20 + [endpoints[1]] * 20
    except Exception:
        if container:
            subprocess.run(['docker', 'logs', '--tail', '40', container], check=False, timeout=10)
        raise
    finally:
        if container:
            subprocess.run(['docker', 'rm', '-f', container], capture_output=True, check=False, timeout=10)
        provider.shutdown()
        provider.server_close()
        thread.join(timeout=3)
