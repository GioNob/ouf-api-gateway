"""The generated exchange routes inside the production APISIX image, against a server demanding mTLS.

The Lua suite simulates resty.http. Only the real client shows which TLS options it reads and how it names
a failed handshake. One APISIX container at a time, with its own ports and no shared network.
"""
import base64
import hashlib
import hmac
import json
import os
import socket
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode
from uuid import uuid4

import jwt
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from tests import test_execute_delegation as lua
from tests import test_row_model_gateway as gw
from tests.test_codelist_exchange import CASES, INVALID, INVALID_SUMMARY, ROLES, ROUTES, digest, select, service_claims, wire
from tests.test_codelist_dual import CASES as V2
from tests.test_codelist_triple import CASES as V3, PUBLISHED, REFUSALS, ROWS, crossing, published, triple
from tests.test_onboarding_review import request as review_request
from tools.release_family_source_api import upstream_tls_configuration

IMAGE = 'apache/apisix:3.18.0-debian'
SERVICE = 'service.exchange.invalid'
CONF = '/usr/local/apisix/conf/'
STATE = 'mcp-managed-file-review-read'
pytestmark = pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX image')


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


class Authority:
    """A throwaway CA. Every key lives only in the test directory."""

    def __init__(self, folder, name, parent=None):
        self.folder, self.name = folder, name
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cert = self.sign(name, self.key.public_key(), parent or self, ca=True)
        self.path = folder / (name + '.pem')
        self.path.write_bytes(self.cert.public_bytes(serialization.Encoding.PEM))

    @staticmethod
    def sign(name, public, issuer, *, ca=False, days=(-1, 1), uris=()):
        now = datetime.now(timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = x509.CertificateBuilder(subject if issuer.name == name else issuer.cert.subject, subject, public,
                                          x509.random_serial_number(), now + timedelta(days=days[0]),
                                          now + timedelta(days=days[1]))
        builder = builder.add_extension(x509.BasicConstraints(ca, None), True)
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), True)
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), False)
        if not ca:
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(name), *(x509.UniformResourceIdentifier(u) for u in uris)]), False)
            builder = builder.add_extension(x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False)
        return builder.sign(issuer.key, hashes.SHA256())

    def issue(self, name, **options):
        """Return the certificate and key files of one identity."""
        key = ec.generate_private_key(ec.SECP256R1())
        cert = self.sign(name, key.public_key(), self, **options)
        stem = self.folder / uuid4().hex
        paths = stem.with_suffix('.crt'), stem.with_suffix('.key')
        paths[0].write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        paths[1].write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        return paths


def der(path):
    return ssl.PEM_cert_to_DER_cert(path.read_text())


def server_context(identity, clients):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*identity)
    context.load_verify_locations(clients.path)
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class Service(ThreadingHTTPServer):
    """A recipient that demands a client certificate and records what really arrives."""
    daemon_threads = True

    def __init__(self, bind, context):
        self.context, self.accepted, self.calls, self.answer = context, 0, [], None
        self.free = threading.Event()  # Cleared, it holds every answer.
        self.free.set()
        super().__init__((bind, 0), Recipient)

    def finish_request(self, request, address):
        self.accepted += 1
        request.settimeout(10)
        try:
            with self.context.wrap_socket(request, server_side=True) as secure:
                self.RequestHandlerClass(secure, address, self)
        except OSError:
            pass  # Refused handshake. The assertions read the calls.


class Recipient(BaseHTTPRequestHandler):
    def reply(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        self.server.calls.append(dict(method=self.command, path=self.path, headers=dict(self.headers.items()),
                                      body=body, peer=self.connection.getpeercert(True)))
        self.server.free.wait(30)
        status, headers, payload = self.server.answer
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if status != 204:
            self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_HEAD = reply

    def log_message(self, *_):
        pass


class Issuer(BaseHTTPRequestHandler):
    def do_GET(self):
        payload = json.dumps(self.server.documents[self.path]).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        """The plain recipient of the state of a practice."""
        raw = self.rfile.read(int(self.headers['Content-Length']))
        if hasattr(self.server, 'calls'):
            self.server.calls.append((self.path, self.headers, raw))
        self.do_GET()

    def log_message(self, *_):
        pass


def bind_address():
    """Where a container reaches this process through host-gateway, on Docker Desktop and on Linux."""
    if os.name == 'nt':
        return 'localhost'
    return subprocess.check_output(['docker', 'network', 'inspect', 'bridge', '--format',
                                    '{{(index .IPAM.Config 0).Gateway}}'], text=True).strip()


class Bench:
    def __init__(self, folder, routes, ordinary=()):
        self.folder = folder
        self.ca = Authority(folder, 'ca')
        self.other = Authority(folder, 'other-ca')
        self.middle = Authority(folder, 'middle-ca', self.ca)
        self.roles = {role: self.ca.issue(role + '.invalid') for role in ROLES.values()}
        self.roles['authorization'] = self.ca.issue('authorization.invalid')
        self.gateway = self.ca.issue('gateway.invalid')
        self.good = server_context(self.ca.issue(SERVICE), self.ca)
        bind = bind_address()
        self.service = Service(bind, self.good)
        self.issuer = ThreadingHTTPServer((bind, 0), Issuer)
        self.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.signer.public_key()))
        base = f'http://issuer.exchange.invalid:{self.issuer.server_port}'
        self.routes = deepcopy({k: r for k, r in routes.items() if r.get('host') == 'exchange.invalid'
                                and r['labels'].get('ouf-mediation') in
                                ('ouf.codelist-exchange.v1', 'ouf.codelist-exchange.v2', 'ouf.codelist-exchange.v3')})
        for name in ordinary:  # Services that ask for no client certificate, on the only listener of this bench.
            self.routes[name] = dict(deepcopy(routes[name]), host='exchange.invalid')
        self.keys = {}
        for route in self.routes.values():
            if 'ouf-owner-key-env' in route['labels']:
                self.keys.update({route['labels']['ouf-delegation-key-env']: lua.KEY,
                                  route['labels']['ouf-owner-key-env']: gw.OWNER_KEY})
            # Installation parameters of this bench. The generated functions stay untouched.
            for role, (certificate, _) in self.roles.items():
                route['labels'][f'ouf-{role}-cert'] = hashlib.sha256(der(certificate)).hexdigest()
            route['upstream']['nodes'] = [dict(host=SERVICE, port=self.service.server_port, weight=1)]
            if 'limit-count' in route['plugins']:
                route['plugins']['limit-count']['count'] = 1000
        state = self.routes[STATE] = deepcopy(routes[STATE])
        state['upstream']['nodes'] = [dict(host='issuer.exchange.invalid', port=self.issuer.server_port, weight=1)]
        for route in self.routes.values():
            if 'openid-connect' in route['plugins']:
                oidc = route['plugins']['openid-connect']
                oidc['discovery'] = base + '/discovery'
                self.issuer_url = oidc['claim_validator']['issuer']['valid_issuers'][0]
                self.audience = oidc['client_id']
        self.issuer.documents = {
            '/discovery': dict(issuer=self.issuer_url, jwks_uri=base + '/jwks', token_endpoint=base + '/token',
                               authorization_endpoint=base + '/auth',
                               id_token_signing_alg_values_supported=['RS256']),
            '/jwks': dict(keys=[dict(jwk, kid='fixture', use='sig', alg='RS256')])}
        for server in (self.service, self.issuer):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def close(self):
        for server in (self.service, self.issuer):
            server.shutdown()
            server.server_close()

    @contextmanager
    def apisix(self, *, client=True, meaning_token=None):
        listener = self.ca.issue('exchange.invalid')
        config = {
            'apisix': {'node_listen': 9080, 'enable_admin': False,
                       'ssl': {'enable': True, 'listen': [{'port': 9443}], 'ssl_trusted_certificate': CONF + 'test-ca.pem'}},
            'plugins': sorted({p for r in self.routes.values() for p in r['plugins']}), 'stream_plugins': [],
            'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
            'nginx_config': {'worker_processes': 1,
                             'envs': ['OIDC_SECRET', 'OUF_CODELIST_CLIENT_CERT', 'OUF_CODELIST_CLIENT_KEY',
                                      'OUF_CODELIST_NATIVE_BINDINGS', *self.keys],
                             **upstream_tls_configuration(CONF + 'test-ca.pem')}}
        resources = {'routes': list(self.routes.values()), 'ssls': [{
            'id': 'exchange', 'snis': ['exchange.invalid'], 'cert': listener[0].read_text(),
            'key': listener[1].read_text(), 'client': {'ca': self.ca.path.read_text(), 'depth': 2}}]}
        folder = self.folder / uuid4().hex
        folder.mkdir()
        (folder / 'config.yaml').write_text(yaml.safe_dump(config))
        (folder / 'apisix.yaml').write_text(yaml.safe_dump(resources) + '\n#END\n')
        name = 'ouf-codelist-live-' + uuid4().hex[:12]
        # Key material reaches Docker through the environment, never on the command line.
        bindings = {}
        for matrix in (CASES, V2, V3):
            native = matrix['SNAPSHOT']['request']['body']['request']
            binding = digest({k: native[k] for k in ('tenant', 'sourceId', 'collection', 'generation')})
            bindings[binding] = dict(host=SERVICE, port=self.service.server_port)
        env = dict(os.environ, OIDC_SECRET='fixture-only', **self.keys,
                   OUF_CODELIST_NATIVE_BINDINGS=json.dumps(bindings))
        passed = [part for key in ('OIDC_SECRET', 'OUF_CODELIST_NATIVE_BINDINGS', *self.keys) for part in ('-e', key)]
        if meaning_token:
            token = folder / 'verify-token'
            token.write_text(meaning_token)
            passed += ['-v', f'{token}:{CONF}verify-token:ro']
        if client:
            env.update(OUF_CODELIST_CLIENT_CERT=self.gateway[0].read_text(),
                       OUF_CODELIST_CLIENT_KEY=self.gateway[1].read_text())
            passed += ['-e', 'OUF_CODELIST_CLIENT_CERT', '-e', 'OUF_CODELIST_CLIENT_KEY']
        subprocess.run([
            'docker', 'run', '--pull=never', '-d', '--name', name, '--memory', '768m',
            '-p', socket.gethostbyname('localhost') + '::9443', *passed,
            '--add-host', SERVICE + ':host-gateway', '--add-host', 'issuer.exchange.invalid:host-gateway',
            '-v', f'{folder / "config.yaml"}:{CONF}config.yaml:ro',
            '-v', f'{folder / "apisix.yaml"}:{CONF}apisix.yaml:ro',
            '-v', f'{self.ca.path}:{CONF}test-ca.pem:ro', IMAGE], env=env, check=True, stdout=subprocess.DEVNULL)
        try:
            listed = subprocess.check_output(['docker', 'port', name, '9443/tcp'], text=True).splitlines()[0]
            self.address = listed.rsplit(':', 1)[0], int(listed.rsplit(':', 1)[1])
            self.ready(name)
            yield lambda: subprocess.run(['docker', 'logs', name], capture_output=True, text=True).stderr
        finally:
            subprocess.run(['docker', 'rm', '-f', name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ready(self, name):
        """Wait for a loaded route. The unauthenticated request never reaches the service."""
        deadline, last = time.monotonic() + 60, None
        while time.monotonic() < deadline:
            try:
                last = self.exchange('VERIFY', bearer=False)[0]
                if last == 401:
                    return
            except OSError as failure:
                last = repr(failure)
            time.sleep(0.5)
        pytest.fail('APISIX not ready')

    def delegation(self, q, claims, now):
        scope = 'ouf.managed-source.preview' if q['method'] == 'GET' else q['scope']
        proof = encode(wire(dict(v=1, purpose='mcp-execute', aud=self.audience, iss=self.issuer_url,
                                 workload=claims['azp'], iat=now, exp=now + 60, principal='operator',
                                 tenant=claims['tenant_id'], actor='HUMAN', acr='session', client='mcp',
                                 scope=scope, roles='')))
        mac = hmac.new(lua.KEY.encode(), ('ouf-mcp-delegation-v1.' + proof).encode(), hashlib.sha256)
        return proof + '.' + encode(mac.digest())

    def state(self, answer):
        """Read the state of a practice like MCP, on the ordinary route."""
        route, body = self.routes[STATE], review_request('review-read')
        self.issuer.documents[route['plugins']['proxy-rewrite']['uri']] = answer
        now, scope = int(time.time()), body['CapabilityID']
        claims = dict(iss=self.issuer_url, aud=self.audience, iat=now, exp=now + 120, sub='service-mcp', scope=scope,
                      azp=route['labels']['ouf-mcp-workload'], ouf_actor_type='SERVICE', tenant_id='tenant-a')
        q = dict(method='POST', scope=scope)
        identity = body['Identity']
        identity.update(PrincipalID='operator', TenantID='tenant-a', ActorType='HUMAN', ServicePrincipalID='mcp',
                        AuthenticationContextRef='session')
        headers = {'Host': 'exchange.invalid', 'Content-Type': 'application/json',
                   'Authorization': 'Bearer ' + jwt.encode(claims, self.signer, 'RS256', {'kid': 'fixture'}),
                   'X-OUF-Delegation': self.delegation(q, claims, now), 'X-Correlation-ID': body['CorrelationID'],
                   'Idempotency-Key': body['IdempotencyKey'], 'X-Tool-Attempt-ID': body['AttemptID']}
        return self.send('POST', route['uri'], wire(body), headers, 'mcp')

    def send(self, method, path, raw, headers, role=None):
        context = ssl.create_default_context(cafile=self.ca.path)
        context.verify_flags |= ssl.VERIFY_X509_STRICT  # The default since Python 3.13.
        if role:
            context.load_cert_chain(*self.roles[role])
        with socket.create_connection(self.address, 10) as plain:
            with context.wrap_socket(plain, server_hostname='exchange.invalid') as secure:
                connection = HTTPSConnection('exchange.invalid')
                connection.sock = secure
                secure.settimeout(40)
                connection.request(method, path, raw or None, headers)
                reply = connection.getresponse()
                self.headers = reply.headers
                return reply.status, reply.read()

    def exchange(self, name, *, body=None, answer=None, bearer=True, certificate=True, cases=CASES, response=None):
        """Send the vector's request like its real client. Return the reply and what the service received."""
        q, s = cases[name]['request'], response or cases[name]['response']
        role = ROLES[ROUTES[name]['from']]
        body = q['body'] if body is None else body
        raw = wire(body) if body is not None else b''
        headers = {**q['headers'], 'Host': 'exchange.invalid'}
        if 'Idempotency-Key' in headers:
            headers['Idempotency-Key'] = digest(body)
        if q['method'] != 'HEAD' and bearer:
            now = int(time.time())
            claims = dict(iss=self.issuer_url, aud=self.audience, iat=now, exp=now + 120, sub='service-' + role,
                          azp=select(self.routes, q)['labels'][f'ouf-{role}-workload'], scope=q['scope'],
                          ouf_actor_type='SERVICE', **service_claims(name))
            headers['Authorization'] = 'Bearer ' + jwt.encode(claims, self.signer, 'RS256', {'kid': 'fixture'})
            if role == 'mcp':
                headers['X-OUF-Delegation'] = self.delegation(q, claims, now)
        payload = s['body'] if answer is None else answer
        self.service.answer = s['status'], s['headers'], wire(payload) if payload is not None else b''
        before = len(self.service.calls)
        path = q['path'] + ('?' + urlencode(q['query']) if 'query' in q else '')
        reply = self.send(q['method'], path, raw, headers, role if certificate else None)
        return *reply, self.service.calls[before:]


@pytest.fixture(scope='module')
def bench(tmp_path_factory, triple):
    bench = Bench(tmp_path_factory.mktemp('tls'), triple)
    yield bench
    bench.close()


def test_exchange_through_apisix(bench):
    service, leaf = bench.service, der(bench.gateway[0])
    with bench.apisix() as logs:
        # The fake really demands the certificate, whatever the client is.
        bare = ssl.create_default_context(cafile=bench.ca.path)
        with pytest.raises(OSError):
            with socket.create_connection(service.server_address, 10) as plain:
                with bare.wrap_socket(plain, server_hostname=SERVICE) as secure:
                    secure.sendall(b'GET / HTTP/1.0\r\n\r\n')
                    if not secure.recv(1):
                        raise ConnectionError('closed')
        assert not service.calls

        for cases, name, v in ((m, k, v) for m in (CASES, V2, V3) for k, v in m.items()):
            if name == 'PREFLIGHT':
                continue  # below, with the fingerprint of this bench
            status, body, calls = bench.exchange(name, cases=cases)
            assert status == v['response']['status'], (name, status)
            assert body == (wire(v['response']['body']) if v['response']['body'] is not None else b''), name
            call, = calls
            assert call['peer'] == leaf and call['method'] == v['request']['method']
            assert call['body'] == (wire(v['request']['body']) if v['request']['body'] is not None else b'')
            assert call['path'] == v['request']['path'] + (
                '?' + urlencode(v['request']['query']) if 'query' in v['request'] else '')
            assert call['headers'].get('X-OUF-Source-Binding') == (
                'OWNER' if name in ('CHECK_I', 'CHECK_U') else None)

        # The attested fingerprint is the one of the certificate really presented to the services.
        pre = dict(CASES['PREFLIGHT']['request']['body'],
                   gatewayCertificateSha256='sha256:' + hashlib.sha256(leaf).hexdigest())
        answer = dict(CASES['PREFLIGHT']['response']['body'], preflightHash=digest(pre))
        status, body, calls = bench.exchange('PREFLIGHT', body=pre, answer=answer)
        assert (status, body, len(calls)) == (200, wire(answer), 1)
        assert calls[0]['headers']['X-OUF-Source-Binding'] == 'OWNER'
        assert bench.exchange('PREFLIGHT')[::2] == (409, [])
        for cases in (V2, V3):
            pre = dict(cases['PREFLIGHT']['request']['body'], gatewayCertificateSha256=pre['gatewayCertificateSha256'])
            answer = dict(preflightHash=digest(pre))
            status, body, calls = bench.exchange('PREFLIGHT', cases=cases, body=pre, answer=answer)
            assert (status, body, len(calls)) == (200, wire(answer), 1)
            assert bench.exchange('VERIFY', cases=cases, answer=CASES['VERIFY']['response']['body'])[:2] == (502, INVALID)
            assert bench.exchange('PAGE_I', cases=cases, body=dict(cases['PAGE_I']['request']['body'], ordinal=65536)) == (
                400, b'', [])

        summary = deepcopy(V3['SUMMARY']['response']['body'])
        summary['codelistSummaries'][0]['status'] = 'UNKNOWN'
        assert bench.exchange('SUMMARY', cases=V3, answer=summary)[:2] == (502, INVALID_SUMMARY)
        assert bench.exchange('VERIFY', cases=V3, answer=V2['VERIFY']['response']['body'])[:2] == (502, INVALID)

        # Repairable certificates wait. Only another identity is refused. None receives the request.
        refused = {
            'wrong name': (server_context(bench.ca.issue('other.exchange.invalid'), bench.ca), 409),
            'expired': (server_context(bench.ca.issue(SERVICE, days=(-3, -1)), bench.ca), 503),
            'not yet valid': (server_context(bench.ca.issue(SERVICE, days=(1, 3)), bench.ca), 503),
            'incomplete chain': (server_context(bench.middle.issue(SERVICE), bench.ca), 503),
            'unknown authority': (server_context(bench.other.issue(SERVICE), bench.ca), 503)}
        for case, (context, expected) in refused.items():
            service.context, before = context, service.accepted
            assert bench.exchange('VERIFY') == (expected, b'', []), case
            assert service.accepted == before + 1, case

        # The service does not accept our certificate. With TLS 1.3 this is known only after the request leaves.
        for version, expected in ((ssl.TLSVersion.TLSv1_2, 503), (ssl.TLSVersion.TLSv1_3, 504)):
            service.context = server_context(bench.ca.issue(SERVICE), bench.other)
            service.context.minimum_version = service.context.maximum_version = version
            assert bench.exchange('VERIFY') == (expected, b'', []), version

        service.context = bench.good
        assert bench.exchange('VERIFY')[0] == 200
        assert 'failed to call' not in logs() and 'runtime error' not in logs()


def test_renewal_with_saved_preflight(bench, monkeypatch):
    role = ROLES[ROUTES['PREFLIGHT']['from']]
    caller = 'spiffe://site.test/ouf/' + role
    gateway = 'spiffe://site.test/ouf/gateway'
    for route in bench.routes.values():
        label = f'ouf-{role}-cert'
        if label in route['labels']:
            monkeypatch.setitem(route['labels'], label, hashlib.sha256(caller.encode()).hexdigest())
    saved = dict(CASES['PREFLIGHT']['request']['body'],
                 gatewayCertificateSha256='sha256:' + hashlib.sha256(gateway.encode()).hexdigest())
    answer = dict(CASES['PREFLIGHT']['response']['body'], preflightHash=digest(saved))
    for _ in range(2):
        monkeypatch.setattr(bench, 'gateway', bench.ca.issue('gateway.invalid', uris=[gateway]))
        with bench.apisix():
            for uris in ([caller], [caller], [caller + '-other'], [caller.replace('site.', 'other.')],
                         [caller, caller], [caller + '/']):
                monkeypatch.setitem(bench.roles, role, bench.ca.issue(role + '.invalid', uris=uris))
                status, _, calls = bench.exchange('PREFLIGHT', body=saved, answer=answer)
                if uris == [caller]:
                    assert status == 200 and calls[0]['peer'] == der(bench.gateway[0])
                else:
                    assert (status, calls) == (403, [])


def test_missing_client_certificate_waits(bench):
    bench.service.context, before = bench.good, bench.service.accepted
    with bench.apisix(client=False):
        for name in ('VERIFY', 'PIN_CSV', 'READY_VERIFY'):
            assert bench.exchange(name) == (503, b'', []), name
    assert bench.service.accepted == before


def test_refusals_and_state_of_a_practice(bench):
    bench.service.context = bench.good
    with bench.apisix() as logs:
        for name, refusal in REFUSALS.items():
            status, body, calls = bench.exchange('PROPOSE', cases=V3, response=refusal)
            assert (status, body and json.loads(body), len(calls)) == (*crossing(refusal), 1), name
        for name in PUBLISHED['answers']:
            answer = {**V3['SUMMARY']['response']['body'], **published(name)}
            assert bench.exchange('SUMMARY', cases=V3, answer=answer)[:2] == (200, wire(answer)), name
            wrong = {**answer, 'publishedDataUrl': 'https://other.invalid/'}
            status, body, _ = bench.exchange('SUMMARY', cases=V3, answer=wrong)
            assert (status, json.loads(body)) == (200, V3['SUMMARY']['response']['body']), name
        for name, rows in ROWS.items():
            state = dict(state='IN_REVIEW', rowCount=rows['rows'], heldRows=rows['held'], rowOutcome=rows)
            assert bench.state(state) == (200, json.dumps(state).encode()), name
        assert 'failed to call' not in logs() and 'runtime error' not in logs()
