"""The bulk routes inside the production APISIX image: what NGINX really does with the body.

One container, its own ports, no shared network. The recipient demands mTLS and reads the body only when told to.
"""
import hashlib
import json
import os
import socket
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from copy import deepcopy
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from uuid import uuid4

import jwt
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.test_codelist_exchange_live import CONF, IMAGE, Authority, Issuer, Service, bind_address, der, server_context
from tests.test_lot_bulk import API, CONTRACT, CSV, IDS, routes  # noqa: F401 (fixture)
from tools.release_family_source_api import upstream_tls_configuration

HOST = 'private-host'
SERVICE = 'udp.bulk.invalid'
pytestmark = pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX image')


def content(message):
    """The exact bytes behind Content-Length and X-OUF-Content-Hash of a vector."""
    body = message.get('content')
    if body is None:
        body = json.dumps(message['body'], sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    body = body.encode()
    assert 'sha256:' + hashlib.sha256(body).hexdigest() == message['headers']['X-OUF-Content-Hash']
    return body


class Owner(BaseHTTPRequestHandler):
    """Records the headers as soon as they arrive, then the body."""
    protocol_version = 'HTTP/1.1'

    def reply(self):
        length = int(self.headers.get('Content-Length') or 0)
        call = dict(method=self.command, path=self.path, headers={k.lower(): v for k, v in self.headers.items()},
                    received=0, digest=hashlib.sha256(), peer=self.connection.getpeercert(True))
        self.server.calls.append(call)
        status, headers, payload = self.server.answer
        early = headers.get('X-Early')
        while not early and call['received'] < length:
            piece = self.rfile.read1(min(65536, length - call['received']))
            if not piece:
                call['truncated'] = True
                return
            call['digest'].update(piece)
            call['received'] += len(piece)
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = bool(early)
        if early:
            time.sleep(0.5)

    do_POST = do_PUT = reply

    def log_message(self, *_):
        pass


class Bench:
    """Throwaway identities and the generated routes. Only the installation values differ from the release."""

    def __init__(self, folder, routes, *, service=None, extra=()):
        self.folder, self.ca = folder, Authority(folder, 'ca')
        self.ingestion, self.stranger = self.ca.issue('ingestion.invalid'), self.ca.issue('stranger.invalid')
        self.gateway, self.listener = self.ca.issue('gateway.invalid'), self.ca.issue(HOST)
        self.identity = self.ca.issue(SERVICE)
        self.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        bind = bind_address()
        self.service = Service(bind, server_context(self.identity, self.ca))
        self.service.RequestHandlerClass = Owner
        self.issuer = ThreadingHTTPServer((bind, 0), Issuer)
        self.port = service or self.service.server_port
        base = f'http://issuer.bulk.invalid:{self.issuer.server_port}'
        self.routes = deepcopy({key: routes[key] for key in (*IDS.values(), *extra)})
        for route in self.routes.values():
            route['labels']['ouf-ingestion-cert'] = hashlib.sha256(der(self.ingestion[0])).hexdigest()
            route['upstream'].update(upstream_host=SERVICE, nodes=[dict(host=SERVICE, port=self.port, weight=1)])
            oidc = route['plugins']['openid-connect']
            oidc.update(discovery=base + '/discovery', client_secret='$ENV://OIDC_SECRET')
            self.issuer_url, self.audience = oidc['claim_validator']['issuer']['valid_issuers'][0], oidc['client_id']
            self.workload = route['labels']['ouf-ingestion-workload']
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.signer.public_key()))
        self.issuer.documents = {
            '/discovery': dict(issuer=self.issuer_url, jwks_uri=base + '/jwks', token_endpoint=base + '/token',
                               authorization_endpoint=base + '/auth', id_token_signing_alg_values_supported=['RS256']),
            '/jwks': dict(keys=[dict(jwk, kid='fixture', use='sig', alg='RS256')])}
        for server in (self.service, self.issuer):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def close(self):
        for server in (self.service, self.issuer):
            server.shutdown()
            server.server_close()

    def token(self, claims):
        now = int(time.time())
        claims = dict(dict(iss=self.issuer_url, aud=self.audience, iat=now, exp=now + 600, sub='service-ingestion',
                           azp=self.workload, tenant_id='tenant', ouf_actor_type='SERVICE'), **claims)
        return jwt.encode(claims, self.signer, 'RS256', {'kid': 'fixture'})

    def arguments(self, *, workers=1):
        """Write the configuration. Return the arguments of docker run shared with the measurement."""
        cert, key = (CONF + name for name in ('gateway.pem', 'gateway.key'))
        tls = upstream_tls_configuration(CONF + 'test-ca.pem')
        tls['http_server_location_configuration_snippet'] += (
            f'\nproxy_ssl_certificate {cert};\nproxy_ssl_certificate_key {key};')
        config = {
            'apisix': {'node_listen': 9080, 'enable_admin': False,
                       'ssl': {'enable': True, 'listen': [{'port': 9443}], 'ssl_trusted_certificate': CONF + 'test-ca.pem'}},
            'plugins': sorted({p for r in self.routes.values() for p in r['plugins']}), 'stream_plugins': [],
            'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
            # The warning level reports every body written to a file.
            'nginx_config': {'worker_processes': workers, 'error_log_level': 'warn', 'envs': ['OIDC_SECRET'], **tls}}
        resources = {'routes': list(self.routes.values()), 'ssls': [{
            'id': 'bulk', 'snis': [HOST], 'cert': self.listener[0].read_text(), 'key': self.listener[1].read_text(),
            'client': {'ca': self.ca.path.read_text(), 'depth': 2}}]}
        folder = self.folder / uuid4().hex
        folder.mkdir()
        (folder / 'config.yaml').write_text(yaml.safe_dump(config))
        (folder / 'apisix.yaml').write_text(yaml.safe_dump(resources) + '\n#END\n')
        self.gateway[1].chmod(0o644)  # The worker of the container runs as another user.
        mounts = {folder / 'config.yaml': 'config.yaml', folder / 'apisix.yaml': 'apisix.yaml', self.ca.path: 'test-ca.pem',
                  self.gateway[0]: 'gateway.pem', self.gateway[1]: 'gateway.key'}
        return ['-e', 'OIDC_SECRET=fixture-only', '--add-host', 'issuer.bulk.invalid:host-gateway',
                *(part for path, name in mounts.items() for part in ('-v', f'{path}:{CONF}{name}:ro'))]

    @contextmanager
    def apisix(self):
        name = '445-g-lot-bulk-' + uuid4().hex[:12]
        subprocess.run(['docker', 'run', '--pull=never', '-d', '--name', name, '--memory', '768m',
                        '-p', socket.gethostbyname('localhost') + '::9443', '--add-host', SERVICE + ':host-gateway',
                        *self.arguments(), IMAGE], check=True, stdout=subprocess.DEVNULL)
        try:
            listed = subprocess.check_output(['docker', 'port', name, '9443/tcp'], text=True).splitlines()[0]
            self.address = listed.rsplit(':', 1)[0], int(listed.rsplit(':', 1)[1])
            deadline = time.monotonic() + 60
            while True:
                try:
                    if self.send(CSV['groups'][0], bearer=False)[0] == 401:
                        break
                except OSError:
                    pass
                assert time.monotonic() < deadline, 'APISIX not ready'
                time.sleep(0.5)
            yield lambda: subprocess.run(['docker', 'logs', name], capture_output=True, text=True, encoding='utf-8').stderr
        finally:
            subprocess.run(['docker', 'rm', '-f', name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @contextmanager
    def connection(self, certificate=None):
        context = ssl.create_default_context(cafile=self.ca.path)
        context.load_cert_chain(*(certificate or self.ingestion))
        with socket.create_connection(self.address, 10) as plain:
            with context.wrap_socket(plain, server_hostname=HOST) as secure:
                secure.settimeout(20)
                yield secure

    def head(self, message, *, path=None, headers=None, claims=None, bearer=True):
        spec = CONTRACT['routes'][message['route']]
        sent = {'Host': HOST, **message['headers'], **(headers or {})}
        if bearer:
            sent['Authorization'] = 'Bearer ' + self.token({'scope': spec['scope'], **(claims or {})})
        lines = [f"{spec['method']} {path or message.get('path', spec['path'])} HTTP/1.1"]
        lines += [f'{name}: {value}' for name, value in sent.items() if value is not None]
        return ('\r\n'.join(lines) + '\r\n\r\n').encode()

    @staticmethod
    def answer(secure):
        reply = HTTPResponse(secure)
        reply.begin()
        return reply.status, reply.read(), dict(reply.getheaders())

    def send(self, message, *, body=b'', certificate=None, **options):
        with self.connection(certificate) as secure:
            secure.sendall(self.head(message, **options) + body)
            return self.answer(secure)


@pytest.fixture(scope='module')
def bench(tmp_path_factory, routes):  # noqa: F811
    bench = Bench(tmp_path_factory.mktemp('bulk'), routes)
    for route in bench.routes.values():
        route['plugins']['limit-count']['count'] = 60
    yield bench
    bench.close()


def padded(message, size):
    """The same request with a body of this size. The recipient of the test does not interpret it."""
    body = b'x' * size
    digest = 'sha256:' + hashlib.sha256(body).hexdigest()
    return dict(message, headers={**message['headers'], 'Content-Length': str(size), 'X-OUF-Content-Hash': digest}), body


def test_bulk_delivery_through_apisix(bench):
    service, group = bench.service, CSV['groups'][0]
    service.answer = 200, {}, b'{}'
    with bench.apisix() as logs:
        # Every vector arrives byte for byte, with the headers of the contract and nothing forged.
        for vector, claims in ((CSV, {}), (API, {'source_id': API['groups'][0]['headers']['X-OUF-Source-Id']})):
            for message in (*vector['originals'], *vector['manifests'], *vector['groups']):
                status, _, headers = bench.send(message, body=content(message), claims=claims,
                                                headers={'X-OUF-Tenant-ID': 'forged', 'Cookie': 'a=b'})
                call = service.calls[-1]
                assert status == 200 and headers['Cache-Control'] == 'no-store', message['route']
                assert call['digest'].hexdigest() == message['headers']['X-OUF-Content-Hash'][7:]
                assert call['path'] == message.get('path', CONTRACT['routes'][message['route']]['path'])
                assert call['peer'] == der(bench.gateway[0]) and call['headers']['authorization'].startswith('Bearer ')
                assert call['headers'].items() >= {k.lower(): v for k, v in message['headers'].items()}.items()
                assert call['headers'].get('x-ouf-source-binding') == (None if claims else 'OWNER')
                assert not call['headers'].keys() & {'x-ouf-tenant-id', 'cookie', 'transfer-encoding', 'x-userinfo'}

        # The body reaches UDP while the sender is still sending it, up to the exact limit of each route.
        for message in (CSV['originals'][0], CSV['manifests'][0], group):
            large, body = padded(message, CONTRACT['routes'][message['route']]['maxBytes'])
            before = len(service.calls)
            with bench.connection() as secure:
                secure.sendall(bench.head(large) + body[:1000000])
                deadline = time.monotonic() + 10
                while len(service.calls) == before or service.calls[-1]['received'] < 900000:
                    assert time.monotonic() < deadline, 'the body waits for its end'
                    time.sleep(0.02)
                secure.sendall(body[1000000:])
                assert bench.answer(secure)[0] == 200
            assert service.calls[-1]['received'] == len(body)
            assert service.calls[-1]['digest'].digest() == hashlib.sha256(body).digest()
        # A sender that disappears leaves a truncated body, never a complete one.
        with bench.connection() as secure:
            secure.sendall(bench.head(large) + body[:300000])
            time.sleep(0.5)
        deadline = time.monotonic() + 10
        while not service.calls[-1].get('truncated'):
            assert time.monotonic() < deadline
            time.sleep(0.05)

        # Tests 16 and 17 of the design: refused from the headers, with no connection to UDP and no byte of the body.
        accepted, invalid = service.accepted, 'UDP_LOT_HEADER_INVALID'
        for name, message in (('ORIGINAL', CSV['originals'][0]), ('MANIFEST', CSV['manifests'][0]), ('GROUP', group)):
            chunked = {'Content-Length': None, 'Transfer-Encoding': 'chunked'}
            for options, status, code in (
                    (dict(headers={'Content-Length': str(CONTRACT['routes'][name]['maxBytes'] + 1)}), 413, 'UDP_LOT_TOO_LARGE'),
                    (dict(headers=chunked), 411, 'UDP_LOT_LENGTH_REQUIRED'),
                    (dict(headers={'Content-Length': None}), 411, 'UDP_LOT_LENGTH_REQUIRED'),
                    (dict(headers={'Expect': '100-continue'}), 400, invalid),
                    (dict(headers={'Content-Encoding': 'gzip'}), 400, invalid),
                    (dict(headers={'Content-Type': None}), 400, invalid),
                    (dict(headers={'X-OUF-Content-Hash': None}), 400, invalid),
                    (dict(path=message.get('path', CONTRACT['routes'][name]['path']) + '?a=1'), 400, invalid),
                    (dict(claims={'source_id': 'other'}), 403, None), (dict(claims={'scope': 'other'}), 403, None),
                    (dict(claims={'azp': 'other'}), 403, None), (dict(certificate=bench.stranger), 403, None),
                    (dict(bearer=False), 401, None)):
                reply = bench.send(message, **options)
                assert reply[0] == status, (name, options, reply)
                if code:
                    assert json.loads(reply[1]) == {'code': code}
        assert service.accepted == accepted

        # The answers of UDP pass unchanged, also when it refuses before reading the body.
        for status, headers, payload in ((409, {}, b'{"code":"UDP_LOT_MANIFEST_REQUIRED"}'),
                                         (413, {}, b'{"code":"UDP_LOT_TOO_LARGE"}'), (503, {'Retry-After': '1'}, b'')):
            service.answer = status, headers, payload
            reply = bench.send(group, body=content(group))
            assert reply[:2] == (status, payload) and reply[2].items() >= headers.items()
        service.answer = 409, {'X-Early': '1'}, b'{"code":"UDP_LOT_CLOSED"}'
        with bench.connection() as secure:
            secure.sendall(bench.head(large) + body[:100000])
            assert bench.answer(secure)[:2] == (409, b'{"code":"UDP_LOT_CLOSED"}')

        # The quota counts admitted requests only, per route.
        service.answer = 200, {}, b'{}'
        statuses = [bench.send(group, body=content(group))[0] for _ in range(60)]
        assert statuses[-1] == 429 and set(statuses) == {200, 429}
        assert bench.send(CSV['originals'][0], body=content(CSV['originals'][0]))[0] == 200
        assert 'buffered to a temporary file' not in logs()
