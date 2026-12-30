import base64
import concurrent.futures
import http.client
import os
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from tools.analysis_batch_mandate import (
    DISCOVERY_BINDING_HEADER, MANDATE_BINDING, START_BINDING, BatchMandates, Clock,
)
from tools.analysis_batch_protocol import (
    Denied, OPERATIONS, START_DOMAIN, TTL_MS, arguments, digest, mac, parse, sign_binding, verify_binding, wire,
)
from tools.analysis_batch_service import AUTHORIZATION_PATH, BASE, Authorization, Listener, tls_context
from tools.analysis_batch_store import BatchMandateAudit
from tools.operational_incidents import SQLiteOperationalIncidentStore


def new_id():
    return str(uuid.uuid4())


def hash_text(text):
    return digest(text.encode('ascii'))


def key():
    return secrets.token_hex(32).encode('ascii')


SEARCH = 'semantic.search.batch'
REQUEST = 'semantic.discovery.request'
STATUS = 'semantic.discovery.status'
CANDIDATES = 'semantic.discovery.candidates'
SCOPE = 'ouf.semantic.discovery ouf.semantic.search'


class Time:
    def __init__(self):
        self.utc = time.time_ns() // 1_000_000
        self.tick = 0
        self.offset = 0

    def advance(self, delta):
        self.utc += delta
        self.tick += delta

    def clock(self):
        return Clock(1000, lambda: self.utc + self.offset, lambda: self.tick)


class WorkEvidence:
    def __init__(self, clock):
        self.clock = clock
        self.epoch = hash_text('policy')
        self.plans = {}
        self.discovery = {}
        self.stale = False
        self.receipt_queries = []

    def envelope(self, raw, **value):
        now = self.clock.utc
        return dict(requestHash=digest(raw) if not self.stale else hash_text('previous request'),
                    clockSynchronized=True, observedAtMs=now, validUntilMs=now + 10_000, **value)

    def state(self, raw):
        q = parse(raw)
        saved = self.plans.get((q['tenant'], q['subject'], q['commandKey']))
        bound = (saved is not None and saved['immutable']
                 and all(saved[k] == q[k] for k in ('profileId', 'assetId', 'schemaHash', 'analysisId')))
        if not bound:
            return self.envelope(raw, bound=False)
        work_ref = hash_text(saved['analysisId'] + 'first-column')
        return self.envelope(raw, bound=True, analysisId=saved['analysisId'], policyEpoch=self.epoch,
                             phase=saved['phase'], workRef=work_ref, **self.discovery.get(saved['analysisId'], {}))

    def receipt_context(self, raw):
        self.receipt_queries.append(parse(raw))
        return self.envelope(raw, active=True, allowed=True, policyEpoch=self.epoch, decisionRef=new_id(),
                             acr='verified', scope=SCOPE, roles=['analyst'])


class AuthorizationOwner:
    """Private HTTPS peer, shared by all listeners but backed by neither local store."""
    def __init__(self, clock, workload):
        self.clock, self.workload = clock, workload
        self.lock = threading.Lock()
        self.keys, self.rows = {}, {}
        self.calls, self.admissions = [], []
        self.receipt_claims = []
        self.inactive = False
        self.failure = None
        self.lost_reply = None
        self.admit_hook = None
        self.corrupt_admit = None
        self.epoch = hash_text('policy')

    def view(self, ref):
        view = self.rows[ref]
        if view['state'] == 'ACTIVE' and self.clock.utc >= view['expiresAtMs']:
            view.update(state='EXPIRED', version=2)
        return dict(view)

    def execute(self, action, payload, bearer):
        self.calls.append((action, payload, bearer))
        if self.failure:
            raise Denied(*self.failure)
        if action == 'admit' and self.admit_hook:
            self.admit_hook()
        with self.lock:
            return self.decide(action, dict(payload), bearer)

    def decide(self, action, q, bearer):
        if action == 'mine':
            if bearer != 'Bearer holder':
                raise Denied(403, 'OPERATION_DENIED')
            return self.page
        if action == 'issue':
            proof = q.pop('proof', None)
            key_used = tuple(q[k] for k in ('issuer', 'tenant', 'subject', 'issueKey'))
            if key_used in self.keys:
                ref, previous = self.keys[key_used]
                if previous != q:
                    raise Denied(409, 'ISSUE_KEY_CONFLICT')
                return self.view(ref)
            if proof is None:
                raise Denied(403, 'HUMAN_PROOF_REQUIRED')
            if self.inactive:
                raise Denied(403, 'PRINCIPAL_INACTIVE')
            ref = new_id()
            self.rows[ref] = dict(mandateRef=ref, generation=1, version=1, state='ACTIVE',
                                  analysisId=q['analysisId'], expiresAtMs=self.clock.utc + TTL_MS)
            self.keys[key_used] = ref, q
            return self.view(ref)
        if q['mandateRef'] not in self.rows:
            raise Denied(404, 'MANDATE_NOT_FOUND')
        view = self.view(q['mandateRef'])
        if view['generation'] != q['generation']:
            raise Denied(409, 'MANDATE_GENERATION_CHANGED')
        if action == 'read':
            return view
        if action == 'revoke' and bearer not in ('Bearer holder', 'Bearer authorized-ths'):
            raise Denied(403, 'REVOCATION_DENIED')
        if action == 'admit' and view['state'] != 'ACTIVE':
            raise Denied(403, 'MANDATE_REVOKED' if view['state'] == 'REVOKED' else 'MANDATE_EXPIRED')
        if action == 'expire' and view['state'] != 'ACTIVE':
            return view
        if q['expectedVersion'] != view['version']:
            raise Denied(409, 'MANDATE_VERSION_CHANGED')
        if action == 'revoke':
            self.rows[q['mandateRef']].update(state='REVOKED', version=2)
            return self.view(q['mandateRef'])
        if q['analysisId'] != view['analysisId']:
            raise Denied(403, 'MANDATE_BINDING_MISMATCH')
        if action == 'expire':
            self.rows[q['mandateRef']].update(state='EXPIRED', version=2)
            return self.view(q['mandateRef'])
        if q['workload'] != self.workload:
            raise Denied(403, 'GATEWAY_WORKLOAD_DENIED')
        if q['policyEpoch'] != self.epoch:
            raise Denied(403, 'POLICY_EPOCH_CHANGED')
        if self.inactive:
            raise Denied(403, 'PRINCIPAL_INACTIVE')
        self.admissions.append(q)
        binding = next(saved for ref, saved in self.keys.values() if ref == q['mandateRef'])
        claims = {k: binding[k] for k in ('issuer', 'tenant', 'subject', 'client', 'workload', 'scope')}
        claims.update(actorType='HUMAN', decisionRef=new_id(), acr='admitted-acr',
                      roles=['reviewer', 'analyst'], validUntilMs=self.clock.utc + 5_000)
        self.receipt_claims.append(claims)
        return self.corrupt_admit or dict(view, receiptContext=claims)


class AuthorizationHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        cert = self.connection.getpeercert(binary_form=True)
        action = self.path.removeprefix(AUTHORIZATION_PATH)
        body = self.rfile.read(int(self.headers['Content-Length']))
        bearer = self.headers.get('Authorization')
        status, headers = 200, {}
        try:
            if not cert or self.server.pins.get(digest(cert)) != 'gateway':
                raise Denied(403, 'GATEWAY_WORKLOAD_DENIED')
            if action not in ('issue', 'admit', 'revoke', 'expire', 'read', 'mine') or (bearer and action not in ('revoke', 'mine')):
                raise Denied(400, 'INVALID_REQUEST')
            result = self.server.owner.execute(action, parse(body), bearer)
            if self.server.owner.lost_reply == action:
                self.server.owner.lost_reply = None
                return
        except Denied as error:
            status, result = error.status, {'code': error.code}
            if error.retry_after:
                headers['Retry-After'] = error.retry_after
        raw = wire(result)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        for name, value in headers.items():
            self.send_header(name, value)
        try:
            self.end_headers()
            self.wfile.write(raw)
        except OSError:
            # The caller can time out after this simulated owner commits.
            pass



class Owner:
    def __init__(self):
        self.calls = []
        self.requests = {}
        self.lose_ack = False
        self.hook = None

    def send(self, path, body, headers, _):
        self.calls.append((path, body, headers))
        if self.hook is not None:
            self.hook()
        envelope = parse(body)
        args = envelope['Arguments']
        if path.endswith('/request'):
            identity = envelope['Identity']
            key = identity['PrincipalID'], identity['TenantID'], args['idempotencyKey']
            request_id = self.requests.setdefault(key, new_id())
            if self.lose_ack:
                self.lose_ack = False
                raise Denied(503, 'ANALYSIS_OWNER_OUTCOME_UNCERTAIN')
            return 200, wire({'requestId': request_id}), {}
        return 200, b'{}', {}


class TLSFixture:
    def __init__(self, directory):
        self.address = socket.getaddrinfo(None, 0, socket.AF_INET, socket.SOCK_STREAM)[0][4]
        now = datetime.now(timezone.utc)
        self.directory = directory
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'mandate-test-ca')])
        ca_key = Ed25519PrivateKey.generate()

        def certificate(subject, public_key, *, ca=False):
            return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public_key)
                    .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                    .not_valid_after(now + timedelta(days=1))
                    .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
                    .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                                   critical=False)
                    .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
                    .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                                                key_encipherment=False, data_encipherment=False, key_agreement=False,
                                                key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False),
                                   critical=True))

        ca = certificate(issuer, ca_key.public_key(), ca=True).sign(ca_key, None)
        self.ca = directory / 'ca.pem'
        self.ca.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        self.profiles, self.pins = {}, {}
        for role in ('server', 'mcp', 'mcp-renewed', 'human', 'foreign', 'gateway'):
            private = Ed25519PrivateKey.generate()
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, role)])
            names = [x509.IPAddress(ip_address(self.address[0]))]
            if role in ('mcp', 'mcp-renewed'):
                names.append(x509.UniformResourceIdentifier('spiffe://site.test/ouf/mcp'))
            cert = (certificate(subject, private.public_key())
                    .add_extension(x509.SubjectAlternativeName(names), False)
                    .sign(ca_key, None))
            cert_file, key_file = directory / (role + '-cert.pem'), directory / (role + '-key.pem')
            cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_file.write_bytes(private.private_bytes(serialization.Encoding.PEM,
                                                       serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            self.profiles[role] = dict(caFile=str(self.ca), certFile=str(cert_file), keyFile=str(key_file))
            if role == 'mcp':
                self.pins[digest(b'spiffe://site.test/ouf/mcp')] = role
            elif role in ('human', 'gateway'):
                self.pins[digest(cert.public_bytes(serialization.Encoding.DER))] = role

    def server(self, api):
        return Listener(self.address, api, tls_context(self.profiles['server'], server=True), self.pins, 2, 4)

    def client(self, server, role):
        context = (tls_context(self.profiles[role], server=False) if role
                   else ssl.create_default_context(cafile=self.ca))
        return http.client.HTTPSConnection(*server.server_address, context=context, timeout=5)


class AnalysisBatchCommandSmoke(unittest.TestCase):
    def test_analysis_batch_command_prepares_csv_and_xlsx(self):
        entrypoint = os.environ.get('OUF_TEST_AUTHORITY_ENTRYPOINT')
        command = [sys.executable, entrypoint] if entrypoint else [sys.executable, '-m', 'deploy.authority.entrypoint']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tls = TLSFixture(root)
            with socket.socket() as reserve:
                reserve.bind(tls.address)
                host, port = reserve.getsockname()
            peer = dict(url=f'https://{host}:1', **tls.profiles['gateway'])
            cert_pin = {role: pin for pin, role in tls.pins.items()}
            identity = dict(issuer='test-issuer', audience='test-gateway', workload='test-mcp')
            profile = dict(contract='ouf.analysis.batch.installation.v2', installationId='test-installation',
                           **identity, authorization=peer, rights=peer, mcpState=peer, semantic=peer,
                           clockSkewMs=1000, timeoutSeconds=1, readinessSeconds=1, maxResultBytes=1024,
                           dispatchCapacity=2, listen=dict(**tls.profiles['server'], host=host, port=port,
                                                           mcpCertSha256=cert_pin['mcp'],
                                                           humanRelayCertSha256=cert_pin['human']))
            start_key = key()
            for name, value in (('startKey', start_key), ('bindingKey', key()), ('semanticReadKey', key()),
                                ('semanticDiscoveryKey', key())):
                path = root / name
                path.write_bytes(value + b'\n')
                profile[name + 'File'] = str(path)
            profile_path = root / 'analysis-batch.json'
            profile_path.write_bytes(wire(profile))
            env = dict(os.environ, OUF_ANALYSIS_BATCH_PROFILE=str(profile_path))
            server = SimpleNamespace(server_address=(host, port))

            def request(method, path, body=None, role=None):
                with closing(tls.client(server, role)) as client:
                    client.request(method, path, body, {'Content-Type': 'application/json'})
                    with client.getresponse() as response:
                        return response.status, response.read()

            with subprocess.Popen([*command, 'analysis-batch'], env=env) as listener:
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        try:
                            live = request('GET', '/health/live')
                            break
                        except ConnectionRefusedError:
                            if listener.poll() is not None or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.05)
                    self.assertEqual(live, (204, b''))
                    self.assertEqual(request('GET', '/health/ready'), (503, b''))
                    self.assertEqual(request('POST', BASE + 'prepare', b'{}')[0], 403)
                    for unit in ('table:0', 'sheet:3'):
                        with self.subTest(unit=unit):
                            ref = dict(unitRef=unit, profileId=new_id(), profileVersion=1,
                                       schemaHash='sha256:' + hash_text(unit))
                            plan = dict(mode='BATCH_V1', commandKey=new_id(), tableDiscoveryVersion=1,
                                        assetId=new_id(), unitProfileRef=ref)
                            now = int(time.time())
                            proof = dict(v=1, installation=profile['installationId'], **identity,
                                         tenant='tenant-one', subject='human-one', client='fixture-client',
                                         actor='HUMAN', scope=SCOPE, iat=now, exp=now + 60, authTime=now, plan=plan)
                            signed = sign_binding(start_key, START_DOMAIN, proof)
                            status, raw = request('POST', BASE + 'prepare', wire(dict(startProof=signed)), role='mcp')
                            self.assertEqual(status, 200)
                            self.assertEqual(parse(raw)['state'], 'PENDING')
                finally:
                    listener.kill()


class BatchMandatePET(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        certificates = tempfile.TemporaryDirectory()
        cls.addClassCleanup(certificates.cleanup)
        cls.tls = TLSFixture(Path(certificates.name))

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.time = Time()
        self.work = WorkEvidence(self.time)
        self.semantic = Owner()
        self.settings = SimpleNamespace(
            installation='install-one', issuer='test-issuer', audience='test-gateway', workload='test-mcp',
            start_key=key(), binding_key=key(), owner_keys={'read': key(), 'discovery': key()},
            max_result_bytes=264192,
        )
        self.authorization = AuthorizationOwner(self.time, self.settings.workload)
        remote = ThreadingHTTPServer(self.tls.address, AuthorizationHandler)
        remote.owner, remote.pins = self.authorization, self.tls.pins
        remote.socket = tls_context(self.tls.profiles['server'], server=True).wrap_socket(remote.socket, server_side=True)
        self.run_server(remote)
        self.authorization_server = remote
        self.servers = [self.replica('a'), self.replica('b')]

    def run_server(self, server):
        thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def replica(self, name):
        path = self.directory / (name + '.db')
        SQLiteOperationalIncidentStore(path).close()
        host, port = self.authorization_server.server_address
        owner = Authorization(dict(url=f'https://{host}:{port}', **self.tls.profiles['gateway']), 1)
        api = BatchMandates(self.settings, BatchMandateAudit(path, self.settings.installation), owner,
                            SimpleNamespace(evidence=self.work.receipt_context), SimpleNamespace(evidence=self.work.state),
                            self.semantic, self.time.clock())
        server = self.tls.server(api)
        self.run_server(server)
        return server

    def call(self, replica, action, data, role='mcp', *, with_headers=False, **extra):
        headers = {'Content-Type': 'application/json', **extra}
        connection = self.tls.client(self.servers[replica], role)
        try:
            connection.request('POST', BASE + action, wire(data), headers)
            with connection.getresponse() as response:
                result = response.status, parse(response.read())
                return (*result, response.headers) if with_headers else result
        finally:
            connection.close()

    def plan(self, tenant='tenant-one', command=None):
        args = dict(mode='BATCH_V1', assetId=new_id(), profileId=new_id(), schemaHash=hash_text('schema'),
                    commandKey=command or new_id())
        iat = self.time.utc // 1000
        return dict(v=1, installation=self.settings.installation, issuer=self.settings.issuer,
                    audience=self.settings.audience, workload=self.settings.workload, tenant=tenant,
                    subject='human-one', client='same-oauth-client', actor='HUMAN', scope=SCOPE,
                    authTime=iat - 2, iat=iat, exp=iat + 60, plan=args)

    def api_plan(self):
        plan = self.plan()
        args = plan['plan']
        plan['plan'] = dict(mode=args['mode'], commandKey=args['commandKey'], unitProfileRef=dict(
            profileId=args['profileId'], profileVersion=2, unitRef='collection:0',
            schemaHash='sha256:' + args['schemaHash'],
        ))
        return plan

    def prepare(self, plan):
        proof = sign_binding(self.settings.start_key, START_DOMAIN, plan)
        request = {'startProof': proof}
        status, pending = self.call(0, 'prepare', request)
        self.assertEqual((status, pending['state']), (200, 'PENDING'))
        self.assertEqual(self.call(1, 'prepare', request), (200, pending))
        args = plan['plan']
        profile = args.get('unitProfileRef', args)['profileId']
        return dict(mandateRef=pending['mandateRef'], generation=1, startBinding=pending['startBinding'],
                    commandKey=args['commandKey'], analysisId=hash_text(plan['tenant'] + profile),
                    policyEpoch=self.work.epoch, startProof=proof)

    def save_mcp(self, plan, issue, *, immutable=True):
        args = plan['plan']
        ref = args.get('unitProfileRef')
        if ref is not None and ref['unitRef'] == 'collection:0':
            args = dict(args, assetId='', profileId=ref['profileId'], schemaHash=ref['schemaHash'][7:])
        self.work.plans[plan['tenant'], plan['subject'], args['commandKey']] = {
            **args, 'analysisId': issue['analysisId'], 'phase': 'FIRST_ROUND', 'immutable': immutable,
        }

    def active(self, plan=None):
        plan = plan or self.plan()
        issue = self.prepare(plan)
        self.save_mcp(plan, issue)
        status, view = self.call(1, 'issue', issue)
        self.assertEqual((status, view['state']), (200, 'ACTIVE'))
        self.assertNotEqual(view['mandateRef'], issue['mandateRef'])
        return view

    def dispatch_data(self, view, name=SEARCH, args=None):
        if args is None:
            args = dict(contract='ouf.semantic.published-batch.v1', limitPerIntent=4,
                        intents=[dict(intentId='first', intent='private-column-label', preferredLanguages=['it'],
                                      requestedArtifactType='PROPERTY', context={})])
        return dict(mandateRef=view['mandateRef'], generation=view['generation'], analysisId=view['analysisId'],
                    mandateBinding=view['mandateBinding'], operation=name, arguments=args,
                    correlationId=new_id(), attemptId=new_id())

    def discovery_data(self, view, args=None):
        args = args or dict(requestedArtifactType='PROPERTY', intent='private-discovery-intent',
                            preferredLanguages=['it'], idempotencyKey=new_id())
        self.work.discovery[view['analysisId']] = {'discoveryArgumentsHash': arguments(REQUEST, args)}
        return self.dispatch_data(view, REQUEST, args)

    def save_discovery_binding(self, view, headers):
        self.work.discovery[view['analysisId']]['discoveryBinding'] = headers[DISCOVERY_BINDING_HEADER]

    def read(self, view, replica=1):
        return self.call(replica, 'read', {k: view[k] for k in ('mandateRef', 'generation', 'mandateBinding')})

    def revoke(self, view, bearer='Bearer holder'):
        req = dict(mandateRef=view['mandateRef'], generation=view['generation'], expectedVersion=view['version'])
        return self.call(0, 'revoke', req, role='human', Authorization=bearer)

    def denied(self, data, expected, replica=1, role='mcp'):
        count = len(self.semantic.calls)
        status, result = self.call(replica, 'dispatch', data, role)
        self.assertEqual((status, result['code']), expected)
        self.assertEqual(len(self.semantic.calls), count)

    def events(self, name):
        with closing(sqlite3.connect(self.directory / (name + '.db'))) as db:
            return [parse(event) for event, in db.execute('select event from analysis_batch_audit_v1 order by sequence')]

    def test_renewed_mcp_reads_active_mandate(self):
        view = self.active()
        request = {k: view[k] for k in ('mandateRef', 'generation', 'mandateBinding')}
        status, current = self.call(1, 'read', request, role='mcp-renewed')
        self.assertEqual((status, current['state']), (200, 'ACTIVE'))

    def test_issue_attests_human_and_replays_after_lost_response_and_restart(self):
        plan = self.plan()
        issue = self.prepare(plan)
        self.assertEqual(self.call(1, 'issue', issue), (403, {'code': 'ANALYSIS_WORK_NOT_BOUND'}))
        self.save_mcp(plan, issue)
        replay = {k: v for k, v in issue.items() if k != 'startProof'}
        self.assertEqual(self.call(1, 'issue', replay), (403, {'code': 'HUMAN_PROOF_REQUIRED'}))
        self.authorization.lost_reply = 'issue'
        self.assertEqual(self.call(0, 'issue', issue)[0], 503)
        action, sent, bearer = self.authorization.calls[-1]
        self.assertEqual((action, bearer), ('issue', None))
        fields = ('analysisId assetId profileId schemaHash issuer tenant subject client workload startRef commandKey '
                  'issueKey policyEpoch scope generation expectedVersion proof')
        self.assertEqual(set(sent), set(fields.split()))
        self.assertEqual((sent['startRef'], sent['issueKey']), (issue['mandateRef'], issue['commandKey']))
        self.assertEqual((sent['generation'], sent['expectedVersion']), (1, 0))
        self.assertEqual(sent['proof']['authenticatedAtMs'], plan['authTime'] * 1000)
        self.assertEqual((sent['proof']['actorType'], sent['proof']['mode'], sent['proof']['phase']),
                         ('HUMAN', 'BATCH_V1', 'FIRST_ROUND'))
        self.assertTrue(0 < sent['proof']['validUntilMs'] - sent['proof']['observedAtMs'] <= 30_000)
        self.time.advance(61_000)
        self.servers.append(self.replica('restarted'))
        status, active = self.call(2, 'issue', replay)
        self.assertEqual((status, active['state']), (200, 'ACTIVE'))
        self.assertEqual(active['expiresAtMs'], sent['proof']['observedAtMs'] + TTL_MS)
        self.assertEqual(self.call(2, 'issue', issue), (403, {'code': 'ANALYSIS_START_PROOF_DENIED'}))
        self.assertEqual(len(self.authorization.rows), 1)
        status, revoked = self.revoke(active)
        self.assertEqual((status, revoked['state']), (200, 'REVOKED'))
        self.assertEqual(self.call(2, 'issue', replay), (200, revoked))
        self.assertEqual(self.call(2, 'issue', {**replay, 'policyEpoch': hash_text('different policy')}),
                         (409, {'code': 'ISSUE_KEY_CONFLICT'}))

    def test_api_collection_issues_and_dispatches_with_the_same_mandate(self):
        plan = self.api_plan()
        ref = plan['plan']['unitProfileRef']
        issue = self.prepare(plan)
        self.save_mcp(plan, issue)
        status, view = self.call(1, 'issue', issue)
        self.assertEqual((status, view['state']), (200, 'ACTIVE'))
        action, sent, bearer = self.authorization.calls[-1]
        self.assertEqual((action, bearer), ('issue', None))
        self.assertEqual((sent['tenant'], sent['subject']), (plan['tenant'], plan['subject']))
        self.assertEqual((sent['assetId'], sent['profileId'], sent['schemaHash']),
                         ('', ref['profileId'], ref['schemaHash'][7:]))
        self.assertEqual(sent['unitProfileRef'], ref)
        replay = {k: v for k, v in issue.items() if k != 'startProof'}
        self.assertEqual(self.call(0, 'issue', replay), (200, view))
        self.assertEqual(self.call(0, 'dispatch', self.dispatch_data(view))[0], 200)
        self.assertEqual(self.revoke(view)[1]['state'], 'REVOKED')
        self.denied(self.dispatch_data(view), (403, 'MANDATE_REVOKED'))

    def test_file_units_issue_with_the_asset_and_exact_unit_binding(self):
        for unit, discovery in (('table:0', False), ('sheet:3', False), ('table:0', True), ('sheet:3', True)):
            with self.subTest(unit=unit, discovery=discovery):
                plan = self.plan()
                args = plan['plan']
                ref = dict(unitRef=unit, profileId=args['profileId'], profileVersion=2,
                           schemaHash='sha256:' + args['schemaHash'])
                args['unitProfileRef'] = ref
                if discovery:
                    args['tableDiscoveryVersion'] = 1
                issue = self.prepare(plan)
                self.save_mcp(plan, issue)
                for change in (dict(assetId=new_id()), dict(unitProfileRef=dict(ref, profileVersion=3))):
                    changed = dict(plan, plan=dict(args, **change))
                    changed_proof = sign_binding(self.settings.start_key, START_DOMAIN, changed)
                    self.assertEqual(self.call(1, 'issue', dict(issue, startProof=changed_proof)),
                                     (403, {'code': 'ANALYSIS_MANDATE_BINDING_MISMATCH'}))
                status, active = self.call(1, 'issue', issue)
                self.assertEqual((status, active['state']), (200, 'ACTIVE'))
                action, sent, _ = self.authorization.calls[-1]
                self.assertEqual(action, 'issue')
                for signed, domain in ((issue['startBinding'], START_BINDING),
                                       (active['mandateBinding'], MANDATE_BINDING)):
                    bound = verify_binding(signed, self.settings.binding_key, domain, 'TEST_BINDING_INVALID')
                    for field in ('assetId', 'profileId', 'schemaHash', 'unitProfileRef'):
                        self.assertEqual(bound[field], args[field])
                        self.assertEqual(sent[field], args[field])
                    self.assertEqual(bound.get('tableDiscoveryVersion'), args.get('tableDiscoveryVersion'))
                replay = {k: v for k, v in issue.items() if k != 'startProof'}
                self.assertEqual(self.call(0, 'issue', replay), (200, active))

    def test_api_collection_requires_owned_immutable_work_and_a_matching_start(self):
        for case in ('tenant', 'subject', 'mutable', 'owner digest', 'signed version'):
            with self.subTest(case=case):
                plan = self.api_plan()
                issue = self.prepare(plan)
                saved = plan
                if case in ('tenant', 'subject'):
                    saved = dict(plan, **{case: 'other'})
                elif case == 'owner digest':
                    args = plan['plan']
                    ref = dict(args['unitProfileRef'], schemaHash='sha256:' + hash_text('other schema'))
                    saved = dict(plan, plan=dict(args, unitProfileRef=ref))
                self.save_mcp(saved, issue, immutable=case != 'mutable')
                code = 'ANALYSIS_WORK_NOT_BOUND'
                if case == 'signed version':
                    args = plan['plan']
                    ref = dict(args['unitProfileRef'], profileVersion=3)
                    changed = dict(plan, plan=dict(args, unitProfileRef=ref))
                    issue['startProof'] = sign_binding(self.settings.start_key, START_DOMAIN, changed)
                    code = 'ANALYSIS_MANDATE_BINDING_MISMATCH'
                self.assertEqual(self.call(1, 'issue', issue), (403, {'code': code}))
        self.assertEqual(self.authorization.calls, [])

    def test_api_collection_signed_proof_rejects_unsupported_and_invalid_profiles(self):
        plan = self.api_plan()
        args = plan['plan']
        ref = args['unitProfileRef']
        for invalid_args in (
            dict(args, unitProfileRef=dict(ref, unitRef='other:0')),
            dict(args, unitProfileRef=dict(ref, unitRef='sheet:0')),
            dict(args, unitProfileRef=dict(ref, unitRef='collection:1')),
            dict(args, unitProfileRef=dict(ref, profileVersion=True)),
            dict(args, unitProfileRef=dict(ref, profileVersion=0)),
            dict(args, unitProfileRef=dict(ref, schemaHash=ref['schemaHash'][7:])),
            dict(args, assetId=new_id()),
        ):
            with self.subTest(arguments=invalid_args):
                proof = sign_binding(self.settings.start_key, START_DOMAIN, dict(plan, plan=invalid_args))
                self.assertEqual(self.call(0, 'prepare', {'startProof': proof}),
                                 (403, {'code': 'ANALYSIS_START_PROOF_DENIED'}))
        self.assertEqual(self.authorization.calls, [])

    def test_d129_compact_plan_issues_with_evidence_for_the_signed_asset(self):
        for unit in ('table:0', 'sheet:3'):
            with self.subTest(unit=unit):
                plan = self.plan()
                args = plan['plan']
                ref = dict(unitRef=unit, profileId=args['profileId'], profileVersion=2,
                           schemaHash='sha256:' + args['schemaHash'])
                compact = dict(mode='BATCH_V1', tableDiscoveryVersion=1, commandKey=args['commandKey'],
                               assetId=args['assetId'], unitProfileRef=ref)
                issue = self.prepare(dict(plan, plan=compact))
                bound = verify_binding(issue['startBinding'], self.settings.binding_key, START_BINDING,
                                       'TEST_BINDING_INVALID')
                self.assertEqual(bound['profileId'], args['profileId'])
                self.assertEqual(bound['schemaHash'], args['schemaHash'])
                self.assertEqual(bound['assetId'], args['assetId'])
                self.assertEqual(bound['unitProfileRef'], ref)
                self.assertEqual(bound['tableDiscoveryVersion'], 1)

                without_asset = {k: v for k, v in compact.items() if k != 'assetId'}
                for bad in (without_asset, dict(compact, assetId='invalid'), dict(compact, unknown=True),
                            dict(compact, schemaHash=hash_text('other schema')),
                            dict(compact, tableDiscoveryVersion=2)):
                    proof = sign_binding(self.settings.start_key, START_DOMAIN, dict(plan, plan=bad))
                    self.assertEqual(self.call(0, 'prepare', {'startProof': proof}),
                                     (403, {'code': 'ANALYSIS_START_PROOF_DENIED'}))

                saved = dict(plan, plan=dict(args, unitProfileRef=ref))
                other_asset = dict(saved, plan=dict(saved['plan'], assetId=new_id()))
                call_count = len(self.authorization.calls)
                self.save_mcp(other_asset, issue)
                self.assertEqual(self.call(1, 'issue', issue), (403, {'code': 'ANALYSIS_WORK_NOT_BOUND'}))
                self.assertEqual(len(self.authorization.calls), call_count)

                self.save_mcp(saved, issue)
                status, active = self.call(1, 'issue', issue)
                self.assertEqual((status, active['state']), (200, 'ACTIVE'))
                action, sent, _ = self.authorization.calls[-1]
                self.assertEqual(action, 'issue')
                issued = verify_binding(active['mandateBinding'], self.settings.binding_key, MANDATE_BINDING,
                                        'TEST_BINDING_INVALID')
                for field in ('assetId', 'profileId', 'schemaHash', 'unitProfileRef'):
                    self.assertEqual(sent[field], bound[field])
                    self.assertEqual(issued[field], bound[field])

    def test_positive_all_four_operations_and_receipts(self):
        active = self.active()
        self.assertEqual(self.call(0, 'dispatch', self.dispatch_data(active))[0], 200)
        create = self.discovery_data(active)
        status, job, headers = self.call(1, 'dispatch', create, with_headers=True)
        self.assertEqual(status, 200)
        self.save_discovery_binding(active, headers)
        for name in (STATUS, CANDIDATES):
            self.assertEqual(self.call(0, 'dispatch', self.dispatch_data(active, name, job))[0], 200)
        self.assertEqual([q['operation'] for q in self.authorization.admissions], list(OPERATIONS))
        for q, (path, body, headers), op in zip(self.authorization.admissions, self.semantic.calls,
                                               OPERATIONS.values(), strict=True):
            self.assertEqual(path, op.path)
            fields = ('mandateRef generation expectedVersion analysisId workload policyEpoch operation '
                      'argumentsHash attemptId correlationId')
            if q['operation'] in (STATUS, CANDIDATES):
                fields += ' requestId'
                self.assertEqual(q['requestId'], job['requestId'])
            self.assertEqual(set(q), set(fields.split()))
            self.assertEqual((q['expectedVersion'], q['workload']), (active['version'], self.settings.workload))
            self.assertNotIn('Authorization', headers)
            proof = headers[f'X-OUF-Semantic-{op.family.title()}-Receipt']
            encoded, tag = proof.split('.')
            receipt = parse(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
            self.assertEqual(tag, mac(self.settings.owner_keys[op.family], f'ouf-semantic-{op.family}-owner-v1', encoded))
            self.assertEqual(receipt['bodyHash'], digest(body))
            self.assertLessEqual(receipt['exp'] - receipt['iat'], 30)
        audit = wire(self.events('b'))
        self.assertNotIn(b'private-', audit)
        self.assertNotIn(create['arguments']['idempotencyKey'].encode(), audit)

    def test_semantic_receipt_uses_claims_from_each_admit(self):
        data = self.dispatch_data(self.active(self.plan(tenant='tenant-two')))
        for replica in (0, 1):
            self.assertEqual(self.call(replica, 'dispatch', data)[0], 200)
            claims = self.authorization.receipt_claims[-1]
            _, body, headers = self.semantic.calls[-1]
            encoded, _ = headers['X-OUF-Semantic-Read-Receipt'].split('.')
            receipt = parse(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
            self.assertEqual(receipt['bodyHash'], digest(body))
            self.assertEqual({k: receipt[k] for k in ('issuer', 'tenant', 'subject', 'workload', 'acr')},
                             {k: claims[k] for k in ('issuer', 'tenant', 'subject', 'workload', 'acr')})
            self.assertEqual(receipt['roles'].split(), claims['roles'])
            self.assertEqual(receipt['scope'].split(), claims['scope'])
            envelope = parse(body)
            self.assertEqual(envelope['AuthorizationDecisionRef'], claims['decisionRef'])
            self.assertEqual(envelope['Identity'], dict(ServicePrincipalID=claims['client'],
                                                       PrincipalID=claims['subject'], TenantID=claims['tenant'],
                                                       ActorType=claims['actorType'], AuthenticationContextRef=claims['acr']))
            self.assertLessEqual(receipt['exp'] * 1000, claims['validUntilMs'])
        self.assertEqual(self.work.receipt_queries, [])

    def test_discovery_admit_hash_covers_rewritten_idempotency_key(self):
        create = self.discovery_data(self.active())
        self.assertEqual(self.call(1, 'dispatch', create)[0], 200)
        _, body, headers = self.semantic.calls[-1]
        envelope = parse(body)
        forwarded_args = envelope['Arguments']
        self.assertNotEqual(forwarded_args['idempotencyKey'], create['arguments']['idempotencyKey'])
        self.assertEqual(forwarded_args['idempotencyKey'], envelope['IdempotencyKey'])
        self.assertEqual(forwarded_args['idempotencyKey'], headers['Idempotency-Key'])
        self.assertEqual(self.authorization.admissions[-1]['argumentsHash'], digest(wire(forwarded_args)))
        self.assertEqual(envelope['RequestHash'], self.authorization.admissions[-1]['argumentsHash'])

    def test_remote_revocation_with_distinct_stores_blocks_retries_and_reads(self):
        self.assertNotEqual(self.servers[0].api.audit.uri, self.servers[1].api.audit.uri)
        active = self.active()
        search, create = self.dispatch_data(active), self.discovery_data(active)
        self.assertEqual(self.call(1, 'dispatch', search)[0], 200)
        status, job, headers = self.call(1, 'dispatch', create, with_headers=True)
        self.assertEqual(status, 200)
        self.save_discovery_binding(active, headers)
        status, revoked = self.revoke(active)
        self.assertEqual((status, revoked['state']), (200, 'REVOKED'))
        self.assertEqual(self.read(active), (200, revoked))
        attempts = len(self.authorization.calls)
        allowed, forwarded = len(self.authorization.admissions), len(self.semantic.calls)
        for data in (search, create, *(self.dispatch_data(active, op, job) for op in (STATUS, CANDIDATES))):
            self.denied(data, (403, 'MANDATE_REVOKED'))
        self.assertEqual(len(self.authorization.admissions), allowed)
        self.assertEqual(len(self.semantic.calls), forwarded)
        self.assertEqual([action for action, _, _ in self.authorization.calls[attempts:]], ['admit'] * 4)

    def test_unreachable_authorization_denies_repeated_attempt(self):
        data = self.dispatch_data(self.active())
        self.assertEqual(self.call(0, 'dispatch', data)[0], 200)
        self.authorization_server.shutdown()
        self.authorization_server.server_close()
        self.denied(data, (503, 'ANALYSIS_AUTHORIZATION_UNAVAILABLE'))
        self.assertEqual(len(self.authorization.admissions), 1)

    def test_authorization_timeout_denies_without_forwarding(self):
        active = self.active()
        self.authorization.lost_reply = 'admit'
        self.denied(self.dispatch_data(active), (503, 'ANALYSIS_AUTHORIZATION_UNAVAILABLE'))
        self.assertEqual(len(self.authorization.admissions), 1)
        unblock = threading.Event()
        self.authorization.admit_hook = lambda: unblock.wait(4)
        try:
            self.denied(self.dispatch_data(active), (503, 'ANALYSIS_AUTHORIZATION_UNAVAILABLE'))
        finally:
            unblock.set()

    def test_inactive_principal_denied_by_authorization_on_repeated_attempt(self):
        data = self.dispatch_data(self.active())
        for replica in (0, 1):
            self.assertEqual(self.call(replica, 'dispatch', data)[0], 200)
        self.assertEqual([q['attemptId'] for q in self.authorization.admissions], [data['attemptId']] * 2)
        self.authorization.inactive = True
        self.denied(data, (403, 'PRINCIPAL_INACTIVE'))
        self.assertEqual(len(self.authorization.admissions), 2)
        self.assertEqual(sum(action == 'admit' for action, *_ in self.authorization.calls), 3)

    def test_mine_then_revoke_from_another_conversation(self):
        # LocalMandatePostgresTest sends {} and uses MandateRecovery.Item.id for Revoke.
        active = self.active()
        row = dict(id=active['mandateRef'], generation=1, version=1, assetId=None,
                   profileId=new_id(), expiresAtMs=active['expiresAtMs'])
        page = self.authorization.page = dict(items=[row], truncated=False, canWrite=False)
        auth = {'Authorization': 'Bearer holder'}
        self.assertEqual(self.call(1, 'mine', {}, **auth), (200, page))
        self.assertEqual(self.authorization.calls[-1], ('mine', {}, 'Bearer holder'))
        cursor = dict(after=row['id'], expiry=row['expiresAtMs'])
        self.authorization.page = dict(page, items=[])
        self.assertEqual(self.call(0, 'mine', cursor, role='human', **auth), (200, self.authorization.page))
        self.assertEqual(self.authorization.calls[-1], ('mine', cursor, 'Bearer holder'))
        command = dict(mandateRef=row['id'], generation=row['generation'], expectedVersion=row['version'])
        self.assertEqual(self.call(1, 'revoke', command, **auth)[1]['state'], 'REVOKED')

    def test_mine_denies_impersonation_and_invalid_pages(self):
        auth = {'Authorization': 'Bearer holder'}
        self.assertEqual(self.call(0, 'mine', {}), (403, {'code': 'ANALYSIS_HUMAN_REQUIRED'}))
        for body in [dict(subject='alice'), dict(after=new_id()), dict(expiry=1), dict(expiry=False),
                     dict(after='bad', expiry=1), dict(after=new_id(), expiry=2**63)]:
            self.assertEqual(self.call(0, 'mine', body, **auth)[0], 400)
        self.assertFalse(self.authorization.calls)
        self.assertEqual(self.call(0, 'mine', {}, Authorization='Bearer unauthorized'),
                         (403, {'code': 'OPERATION_DENIED'}))
        item = dict(id=new_id(), generation=1, version=1, assetId=new_id(), profileId=new_id(), expiresAtMs=1)
        page = dict(items=[item], truncated=False, canWrite=False)
        self.authorization.page = dict(page, items=[item]*50, truncated=True)
        self.assertEqual(self.call(0, 'mine', {}, **auth), (200, self.authorization.page))
        for invalid in [dict(canWrite=True), dict(items=[item]*51), dict(items=[dict(item, subject='other')]),
                        dict(items=[dict(item, generation=True)]), dict(truncated='false')]:
            self.authorization.page = {**page, **invalid}
            self.assertEqual(self.call(0, 'mine', {}, **auth),
                             (502, {'code': 'ANALYSIS_AUTHORIZATION_RESPONSE_INVALID'}))

    def test_remote_outage_retry_after_restart_and_recovery(self):
        data = self.dispatch_data(self.active())
        self.authorization.failure = (503, 'CURRENT_RIGHTS_UNAVAILABLE', '300')
        status, result, headers = self.call(0, 'dispatch', data, with_headers=True)
        self.assertEqual((status, result['code'], headers['Retry-After']), (503, 'ANALYSIS_AUTHORIZATION_UNAVAILABLE', '300'))
        self.time.advance(3 * 60 * 60 * 1000)
        self.servers.append(self.replica('restarted'))
        self.denied(data, (503, 'ANALYSIS_AUTHORIZATION_UNAVAILABLE'), replica=2)
        self.authorization.failure = None
        self.assertEqual(self.call(2, 'dispatch', data)[0], 200)
        self.assertEqual(len(self.semantic.calls), 1)

    def test_local_audit_unavailable_cannot_decide_dispatch(self):
        data = self.dispatch_data(self.active())
        path = self.directory / 'b.db'
        path.rename(self.directory / 'b.paused')
        self.assertEqual(self.call(1, 'dispatch', data)[0], 200)
        with self.assertLogs('tools.analysis_batch_mandate') as logs:
            self.denied({**data, 'operation': 'semantic.discovery.adopt'}, (403, 'ANALYSIS_OPERATION_NOT_ALLOWED'))
        self.assertIn('ANALYSIS_LOCAL_AUDIT_UNAVAILABLE', str(logs.output))
        self.assertFalse(path.exists())

    def test_mismatched_owner_success_does_not_authorize_dispatch(self):
        active = self.active()
        view = {k: v for k, v in active.items() if k != 'mandateBinding'}
        data = self.dispatch_data(active)
        self.assertEqual(self.call(1, 'dispatch', data)[0], 200)
        claims = self.authorization.receipt_claims[-1]
        view['receiptContext'] = claims
        for change in (dict(analysisId=hash_text('another analysis')), dict(generation=True),
                       dict(state='REVOKED', version=2), dict(expiresAtMs=active['expiresAtMs'] + 1),
                       dict(receiptContext={**claims, 'subject': 'another-human'}),
                       dict(receiptContext={**claims, 'acr': None})):
            with self.subTest(change=change):
                self.authorization.corrupt_admit = {**view, **change}
                self.denied(data, (502, 'ANALYSIS_AUTHORIZATION_RESPONSE_INVALID'))
        view.pop('receiptContext')
        self.authorization.corrupt_admit = view
        self.denied(data, (502, 'ANALYSIS_AUTHORIZATION_RESPONSE_INVALID'))
        self.authorization.corrupt_admit = dict(view, receiptContext={**claims, 'validUntilMs': self.time.utc})
        self.denied(data, (403, 'ANALYSIS_EVIDENCE_EXPIRED'))

    def test_cross_analysis_and_cross_tenant_reject_discovery_binding_swap(self):
        command = new_id()
        first = self.active(self.plan(command=command))
        create = self.discovery_data(first)
        _, first_job, first_headers = self.call(0, 'dispatch', create, with_headers=True)
        for foreign in (self.active(self.plan(command=command, tenant='tenant-two')), self.active()):
            self.denied({**self.dispatch_data(foreign), 'mandateBinding': first['mandateBinding']},
                        (403, 'ANALYSIS_MANDATE_BINDING_MISMATCH'))
            data = self.discovery_data(foreign, create['arguments'])
            _, job, _ = self.call(1, 'dispatch', data, with_headers=True)
            self.assertNotEqual(job['requestId'], first_job['requestId'])
            self.save_discovery_binding(foreign, first_headers)
            for op in (STATUS, CANDIDATES):
                self.denied(self.dispatch_data(foreign, op, first_job), (403, 'ANALYSIS_DISCOVERY_REQUEST_NOT_BOUND'))

    def test_pinned_workload_and_fresh_evidence_required(self):
        data = self.dispatch_data(self.active())
        for role in (None, 'foreign', 'human'):
            self.denied(data, (403, 'ANALYSIS_WORKLOAD_PROOF_REQUIRED'), role=role)
        self.denied({**data, 'mandateBinding': 'forged'}, (403, 'ANALYSIS_BINDING_PROOF_DENIED'))
        self.work.stale = True
        self.denied(data, (503, 'ANALYSIS_EVIDENCE_UNVERIFIED'))
        self.assertEqual(self.authorization.admissions, [])

    def test_expiry_for_closed_phase_and_at_deadline(self):
        for phase in ('FIRST_ROUND_COMPLETE', 'CLOSED', 'CANCELLED'):
            active = self.active()
            saved = next(plan for plan in self.work.plans.values() if plan['analysisId'] == active['analysisId'])
            saved['phase'] = phase
            self.denied(self.dispatch_data(active), (403, 'ANALYSIS_MANDATE_EXPIRED'))
            self.assertEqual(self.read(active)[1]['state'], 'EXPIRED')
            action, payload, _ = self.authorization.calls[-2]
            self.assertEqual((action, payload['reason']), ('expire', phase))
        active = self.active()
        self.time.advance(TTL_MS)
        self.denied(self.dispatch_data(active), (403, 'MANDATE_EXPIRED'))
        self.assertEqual(self.read(active)[1]['state'], 'EXPIRED')

    def test_revocation_commit_wins_while_admission_is_pending(self):
        active = self.active()
        data = self.dispatch_data(active)
        entered, resume = threading.Event(), threading.Event()

        def pause():
            entered.set()
            resume.wait(4)

        self.authorization.admit_hook = pause
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.call, 1, 'dispatch', data)
            try:
                self.assertTrue(entered.wait(3))
                self.assertEqual(self.revoke(active)[0], 200)
            finally:
                resume.set()
            self.assertEqual(pending.result(), (403, {'code': 'MANDATE_REVOKED'}))
        self.assertEqual(self.authorization.admissions, [])
        self.assertEqual(self.semantic.calls, [])

    def test_ambiguous_discovery_creation_reconciles_on_other_listener(self):
        active = self.active()
        data = self.discovery_data(active)
        self.semantic.lose_ack = True
        self.assertEqual(self.call(0, 'dispatch', data)[0], 503)
        for change in (dict(intent='changed'), dict(idempotencyKey=new_id())):
            self.denied({**data, 'arguments': {**data['arguments'], **change}}, (409, 'ANALYSIS_DISCOVERY_KEY_CONFLICT'))
        status, job, headers = self.call(1, 'dispatch', {**data, 'attemptId': new_id()}, with_headers=True)
        self.assertEqual(status, 200)
        self.assertEqual(list(self.semantic.requests.values()), [job['requestId']])
        self.save_discovery_binding(active, headers)
        self.assertEqual(self.call(0, 'dispatch', self.dispatch_data(active, STATUS, job))[0], 200)

    def test_already_admitted_call_can_finish_after_revocation(self):
        active = self.active()
        data = self.discovery_data(active)
        entered, resume = threading.Event(), threading.Event()

        def pause():
            entered.set()
            resume.wait(4)

        self.semantic.hook = pause
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.call, 1, 'dispatch', data, with_headers=True)
            try:
                self.assertTrue(entered.wait(3))
                self.assertEqual(self.revoke(active)[0], 200)
                self.denied(data, (403, 'MANDATE_REVOKED'))
            finally:
                resume.set()
            status, job, headers = pending.result()
        self.assertEqual(status, 200)
        self.save_discovery_binding(active, headers)
        self.denied(self.dispatch_data(active, STATUS, job), (403, 'MANDATE_REVOKED'))

    def test_revocation_forwards_bearer_and_reconciles_ambiguous_outcome(self):
        active = self.active()
        self.assertEqual(self.revoke(active, 'Bearer unauthorized'), (403, {'code': 'REVOCATION_DENIED'}))
        self.authorization.lost_reply = 'revoke'
        self.time.offset = -5000
        self.assertEqual(self.revoke(active, 'Bearer authorized-ths'),
                         (503, {'code': 'ANALYSIS_REVOCATION_OUTCOME_UNCERTAIN'}))
        revoke, read = self.authorization.calls[-2:]
        self.assertEqual((revoke[0], revoke[2]), ('revoke', 'Bearer authorized-ths'))
        self.assertEqual((read[0], read[2]), ('read', None))
        self.assertEqual(self.read(active)[1]['state'], 'REVOKED')
        self.assertNotIn(b'authorized-ths', wire(self.events('a')))


if __name__ == '__main__':
    unittest.main()
