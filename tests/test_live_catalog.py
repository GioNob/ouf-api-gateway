"""Offline. No listen, DNS, external connections or private material."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from email.utils import formatdate
import io
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode

from tools import live_catalog as live
from tools import live_http
from tools.live_cache import Reads
from tools import semantic_provider_relay as relay
from tools.semantic_provider_boundary import validate_search_form

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / 'deploy/live-catalog/catalogs.example.json'
FIXTURES = ROOT / 'tests/fixtures/semantic-hlazy-queries'
JSON = b'{"results":{"bindings":[{"label":{"value":"name"}}]}}'
# Synthetic answers are used only by the injected resolver and in-memory socket.
GLOBAL = str(ipaddress.IPv6Address((1 << 125) + (12345 << 64) + 1))
PRIVATE = str(ipaddress.IPv6Address((253 << 120) + 1))


def fixture(name):
    return (FIXTURES / (name + '.rq')).read_text(encoding='utf8')


def form(query):
    return urlencode(dict(query=query, format='application/sparql-results+json')).encode()


class Wire:
    def __init__(self):
        self.addresses = [GLOBAL]
        self.resolved, self.connected, self.sent = [], [], []
        self.reply()

    def reply(self, status=200, body=JSON, media='application/json', headers=''):
        self.raw = (f'HTTP/1.1 {status} test\r\nContent-Type: {media}\r\n'
                    f'{headers}Content-Length: {len(body)}\r\n\r\n').encode() + body

    def resolve(self, host, port, **kwargs):
        self.resolved.append(host)
        if isinstance(self.addresses, Exception):
            raise self.addresses
        return [(None, None, None, None, (a, port)) for a in self.addresses]

    def connect(self, address):
        self.connected.append(address)

    def settimeout(self, seconds):
        self.timeout = seconds

    def sendall(self, block):
        self.sent.append(bytes(block))

    def makefile(self, *args):
        return io.BytesIO(self.raw)

    def close(self):
        pass


class Live(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / 'calls.db'
        self.now = 1800000000
        self.entries = json.loads(EXAMPLE.read_text(encoding='utf8'))['catalogs']
        self.entry = self.entries[0]
        self.query = fixture('standalone-address-native')
        self.entry['graph'] = re.search(r'FROM <([^>]+)>', self.query)[1]
        self.entry.update(id='one', baseUrl='https://first.example', queryPath='/query',
                          maxResponseBytes=512, concurrency=3, quotaPerMinute=120)
        self.other = dict(self.entry, id='two', baseUrl='https://catalogo.example/base',
                          queryPath='/select', authority='LOW', order=9, name='Second')
        self.wire = Wire()
        self.enterContext(patch.object(socket, 'socket', return_value=self.wire))
        self.enterContext(patch.object(socket, 'getaddrinfo', self.wire.resolve))
        self.wrap = self.enterContext(patch.object(ssl.SSLContext, 'wrap_socket',
                                                   autospec=True, return_value=self.wire))
        if sys.platform == 'win32':
            self.enterContext(patch.object(relay, 'request_deadline', return_value=nullcontext()))
        self.open()

    def open(self):
        self.app = live.Service(self.entries, self.db, clock=lambda: self.now, reads=Reads(lambda: self.now))

    def post(self, query=None, name='one'):
        return self.app.handle('POST', '/catalogs/' + name + '/search', form(query or self.query))

    def test_second_by_configuration_only(self):
        self.assertEqual(self.post(name='two').status, 404)
        self.entries.append(self.other)
        self.open()
        self.assertEqual([x['id'] for x in json.loads(self.app.handle('GET', '/catalogs', b'').body)],
                         ['one', 'two'])
        result = self.post(name='two')
        self.assertEqual(result.status, 200)
        self.assertEqual(result.headers['X-OUF-Catalog'], 'two')
        self.assertEqual(result.headers['X-OUF-Authority'], 'LOW')
        self.assertEqual(result.body, JSON)
        self.assertEqual(self.wire.resolved, ['catalogo.example'])
        self.assertEqual(self.wire.connected, [(GLOBAL, 443)])
        self.assertEqual(self.wrap.call_args.kwargs['server_hostname'], 'catalogo.example')
        context = self.wrap.call_args.args[0]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertIn(b'POST /base/select ', self.wire.sent[0])
        self.assertNotIn(b'Authorization', self.wire.sent[0])

    def test_second_with_own_graph_namespace_and_quota(self):
        prefix = self.entry['namespaces'][0]
        self.other.update(graph='https://catalogo.example/graph',
                          namespaces=['https://catalogo.example/vocab/'], metadataPrefixes=[],
                          quotaPerMinute=1)
        self.entries.append(self.other)
        self.open()
        second = self.query.replace(self.entry['graph'], self.other['graph']).replace(
            prefix, self.other['namespaces'][0])
        self.assertEqual(self.post(name='two').status, 403)
        self.assertEqual(self.post(second).status, 403)
        self.assertEqual(self.post(second, name='two').status, 200)
        self.assertEqual(self.post(second, name='two').status, 200)
        self.now += Reads.TTL
        self.assertEqual(self.post(second, name='two').status, 429)
        self.assertEqual(self.post().status, 200)

    def test_expired_result_cannot_publish(self):
        def late(*args, **kwargs):
            self.now += 60
            return self.wire
        self.wrap.side_effect = late
        self.assertEqual(self.post().status, 424)

    def test_native_fallback_and_invalid_rows(self):
        self.wire.reply(422)
        self.assertEqual(self.post().status, 422)
        self.wire.reply(body=json.dumps({'results': {'bindings': [{}] * 51}}).encode())
        self.assertEqual(self.post(fixture('standalone-address-portable')).status, 424)
        self.wire.reply(headers='Content-Encoding: gzip\r\n')
        self.assertEqual(self.post().status, 424)
        self.wire.reply(headers='Transfer-Encoding: chunked\r\n')
        self.assertEqual(self.post().status, 424)
        self.wire.reply()
        self.assertEqual(self.post().status, 200)

    def test_fetch_only_construct(self):
        prefix = self.entry['namespaces'][0]
        uri = prefix + 'School/Name'
        self.wire.reply(body=b'<x> <y> <z> .', media='text/turtle')
        def fetch(value):
            return self.app.handle('GET', '/catalogs/one/fetch?' + urlencode(dict(uri=value)), b'')
        for bad in ['https://else.example/a', prefix + '../name', prefix + 'x%20y', prefix + 'a@b']:
            self.assertEqual(fetch(bad).status, 403)
        self.assertFalse(self.wire.resolved)
        result = fetch(uri)
        self.assertEqual(result.status, 200)
        self.assertEqual(result.headers['X-OUF-Catalog'], 'one')
        self.assertIn('CONSTRUCT { <' + uri + '>', parse_qs(self.wire.sent[-1].decode())['query'][0])

    def test_closed_grammar_and_minimisation(self):
        for bad in ['DELETE WHERE {}', 'SELECT (1 AS ?ok) WHERE {} LIMIT 1',
                    self.query + ' ', self.query.replace('50', '51'),
                    self.query.replace(self.entry['graph'], 'https://other.example/graph'),
                    self.query.replace(self.entry['namespaces'][0], 'https://other.example/'),
                    self.query.replace('Address', 'A' * 70).replace('address', 'a' * 70),
                    self.query.replace('Address', '123456').replace('address', '123456'),
                    fixture('standalone-quoted-identifier'), fixture('standalone-theatre-eight-words'),
                    fixture('values-native'), fixture('values-notation'), fixture('values-portable')]:
            with self.subTest(case=bad[:12]):
                self.assertEqual(self.post(bad).status, 403)
        self.assertFalse(self.wire.resolved)
        for good in ['standalone-address-native', 'standalone-address-portable',
                     'standalone-denomination-native', 'profile-properties-school',
                     'profile-classes-school', 'text-pec-portable']:
            with self.subTest(good=good):
                self.assertEqual(self.post(fixture(good)).status, 200)

    def test_existing_forms_and_scoped_samples(self):
        for path in FIXTURES.glob('*.rq'):
            query = fixture(path.stem)
            self.assertEqual(validate_search_form(form(query), max_bytes=65536,
                                                  max_intent_chars=2000)['query'], query)
        # Ensure the long phrase is rejected even when its graph is admitted.
        query = fixture('standalone-theatre-eight-words')
        self.entry['graph'] = re.search(r'FROM <([^>]+)>', query)[1]
        self.open()
        self.assertEqual(self.post(query).status, 403)
        self.assertFalse(self.wire.resolved)

    def test_bad_config(self):
        for change in [dict(baseUrl='http://else.example'), dict(baseUrl='https://user@else.example'),
                       dict(queryPath='//other.example'), dict(profile='unknown'), dict(order=True),
                       dict(concurrency=0), dict(credentialFile='../value'), dict(extra='inline')]:
            with self.assertRaises(ValueError):
                live.Service([dict(self.entry, **change)], self.db)
        with self.assertRaises(ValueError):
            live.Service([self.entry, self.entry], self.db)

    def test_rebinding_and_mixed_answers(self):
        self.assertEqual(self.post().status, 200)
        self.now += Reads.TTL
        for answers in [[PRIVATE], [GLOBAL, PRIVATE]]:
            self.wire.addresses = answers
            self.assertEqual(self.post().status, 424)
        self.assertEqual(len(self.wire.connected), 1)

    def test_redirect_certificate_and_size(self):
        self.wire.reply(302, headers='Location: https://else.example/\r\n')
        self.assertEqual(self.post().status, 424)
        self.assertEqual(len(self.wire.resolved), 1)
        self.wire.reply(body=b'x' * 513)
        self.assertEqual(self.post().status, 424)
        self.wrap.side_effect = ssl.SSLCertVerificationError()
        self.assertEqual(self.post().status, 424)
        self.wrap.side_effect = None
        self.wire.reply()
        self.assertEqual(self.post().status, 200)

    def test_pause_shared_isolated_and_resumed(self):
        self.entries.append(self.other)
        self.open()
        self.wire.reply(503, headers='Retry-After: 10800\r\n')
        first = self.post()
        self.assertEqual(first.status, 503)
        self.assertIn(b'10800', first.body)
        self.open()
        self.wire.reply()
        self.assertEqual(self.post(name='two').status, 200)
        self.now += 10799
        self.assertEqual(self.post().headers['Retry-After'], '1')
        self.assertEqual(len(self.wire.resolved), 2)
        self.now += 1
        self.assertEqual(self.post().status, 200)

    def test_rate_limit_and_quota(self):
        self.entry['quotaPerMinute'] = 1
        self.open()
        self.wire.reply(429, headers='Retry-After: ' + formatdate(self.now + 90, usegmt=True) + '\r\n')
        self.assertEqual(self.post().headers['Retry-After'], '90')
        self.now += 90
        self.wire.reply()
        self.assertEqual(self.post().status, 200)
        self.open()
        self.assertEqual(self.post().status, 429)
        self.assertEqual(len(self.wire.resolved), 2)

    def test_absent_dns_and_slow_provider(self):
        self.wire.addresses = socket.gaierror()
        self.assertEqual(self.post().status, 503)
        self.wire.addresses = [GLOBAL]
        self.now += 7
        self.wrap.side_effect = TimeoutError()
        failure = self.post()
        self.assertEqual(failure.status, 503)
        self.assertGreaterEqual(int(failure.headers['Retry-After']), 15)
        self.assertEqual(self.post().status, 503)
        self.assertEqual(len(self.wire.resolved), 2)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'production SIGALRM deadline')
    def test_elapsed_deadline(self):
        import time
        self.entry['timeoutSeconds'] = 1
        self.open()
        self.wrap.side_effect = lambda *a, **k: time.sleep(5)
        start = time.monotonic()
        self.assertEqual(self.post().status, 503)
        self.assertLess(time.monotonic() - start, 3)

    def test_same_incident_and_single_probe(self):
        gate, catalog = self.app.gate, self.app.catalogs['one']
        first, second = [gate.enter(catalog)[0] for _ in range(2)]
        gate.finish(catalog, second, 503, '180')
        gate.finish(catalog, first, 200)
        self.assertEqual(gate.enter(catalog), (None, 503, 180))
        self.now += 180
        probe = gate.enter(catalog)[0]
        self.assertIsNotNone(probe)
        self.assertEqual(gate.enter(catalog)[1], 429)
        gate.finish(catalog, probe, 200)
        self.assertEqual(self.post().status, 200)

    @patch.object(relay, 'request_deadline', return_value=nullcontext())
    def test_hundred_identical(self, deadline):
        start = threading.Barrier(100, timeout=15)
        flying = threading.Event()
        release = threading.Event()
        def block(*args, **kwargs):
            flying.set()
            release.wait(10)
            return self.wire
        self.wrap.side_effect = block
        def call(_):
            start.wait()
            return self.post()
        with ThreadPoolExecutor(100) as pool:
            futures = [pool.submit(call, n) for n in range(100)]
            try:
                self.assertTrue(flying.wait(5))
                self.assertFalse(any(f.done() for f in futures))
            finally:
                release.set()
        for f in futures:
            self.assertEqual((f.result().status, f.result().body), (200, JSON))
        self.assertEqual(len(self.wire.resolved), 1)
        self.assertEqual(self.post().status, 200)
        self.assertEqual(len(self.wire.resolved), 1)
        self.now += Reads.TTL
        self.assertEqual(self.post().status, 200)
        self.assertEqual(len(self.wire.resolved), 2)
        self.assertNotIn(b'Address', self.db.read_bytes())

    def test_expired_flight_and_error_sharing(self):
        reads = Reads(lambda: self.now)
        for expired in (False, True):
            owner, _ = reads.acquire('read', 5)
            future = reads.pending['read'][2]
            waiting = threading.Event()
            get = future.result
            def joined(timeout):
                waiting.set()
                return get(timeout)
            with patch.object(future, 'result', joined), ThreadPoolExecutor(1) as pool:
                waiter = pool.submit(reads.acquire, 'read', 5)
                self.assertTrue(waiting.wait(2))
                error = live.paused(503, 90)
                if expired:
                    self.now += 6
                    reads.sweep()
                self.assertEqual(reads.finish('read', owner, error), not expired)
                self.assertEqual(waiter.result(), (None, None if expired else error))
                self.assertFalse(reads.cache)

    def test_bounds_and_stale_worker(self):
        reads = Reads(lambda: self.now)
        reads.MAX_ENTRIES = 2
        reads.MAX_BYTES = 5
        def publish(k, data):
            owner, _ = reads.acquire(k, 1)
            self.assertIsNotNone(owner)
            self.assertTrue(reads.finish(k, owner, live.Reply(200, data, {})))
        publish('a', b'a')
        publish('b', b'b')
        publish('c', b'c')
        self.assertEqual(list(reads.cache), ['b', 'c'])
        publish('d', b'12345')
        self.assertEqual(list(reads.cache), ['d'])
        old, _ = reads.acquire('a', 1)
        self.now += 2
        current, _ = reads.acquire('a', 1)
        self.assertFalse(reads.finish('a', old, live.Reply(200, b'x', {})))
        self.assertTrue(reads.finish('a', current, live.paused(503, 60)))
        self.assertNotIn('a', reads.cache)

    @patch.object(relay, 'request_deadline', return_value=nullcontext())
    def test_hundred_different(self, deadline):
        start = threading.Barrier(100, timeout=20)
        release = threading.Event()
        successes = []
        def block(*args, **kwargs):
            successes.append(1)
            release.wait(25)
            return self.wire
        self.wrap.side_effect = block
        def call(i):
            word = 'Term' + chr(97 + i // 26) + chr(97 + i % 26) + 'z'
            query = self.query.replace('Address', word).replace('address', word.lower())
            start.wait()
            return self.post(query).status
        with ThreadPoolExecutor(100) as pool:
            from concurrent.futures import as_completed
            futures = [pool.submit(call, n) for n in range(100)]
            try:
                results = as_completed(futures, timeout=20)
                self.assertEqual([next(results).result() for _ in range(97)], [429] * 97)
            finally:
                release.set()
            self.assertEqual([f.result() for f in results], [200] * 3)
        self.assertEqual(len(successes), 3)

    def test_killed_worker(self):
        script = """
import json,sys,time
from tools.live_catalog import Service
s=Service(json.loads(sys.argv[1]),sys.argv[2],clock=lambda:1800000000)
s.gate.enter(s.catalogs['one'])
print('admitted',flush=True)
time.sleep(30)
"""
        self.entry['concurrency'] = 1
        with subprocess.Popen([sys.executable, '-B', '-c', script, json.dumps(self.entries), str(self.db)],
                              stdout=subprocess.PIPE) as proc:
            try:
                self.assertEqual(proc.stdout.readline().strip(), b'admitted')
            finally:
                proc.kill()
                proc.wait(timeout=10)
        self.open()
        self.assertEqual(self.post().status, 429)
        self.now += 61
        self.assertEqual(self.post().status, 200)

    def request(self, method, path, headers='', peer=True):
        body = form(self.query) if method == 'POST' else b''
        req = (f'{method} {path} HTTP/1.1\r\nHost: unit.example\r\n{headers}'
               f'Content-Length: {len(body)}\r\nContent-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n\r\n')
        incoming = Wire()
        incoming.raw = req.encode() + body
        incoming.getpeercert = lambda: {'subject': 'fixture'} if peer else None
        with patch('sys.stderr', new_callable=io.StringIO) as log:
            live_http.Handler(incoming, ('peer', 0), self.app)
            self.assertEqual(log.getvalue(), '')
        return b''.join(incoming.sent)

    def test_http_does_not_log_or_pass_identity(self):
        path = '/catalogs/one/search'
        self.assertIn(b'403 ', self.request('POST', path, peer=False))
        for header in ['Transfer-Encoding: chunked', 'Authorization: fixture', 'Content-Length: 3']:
            self.assertIn(b'400 ', self.request('POST', path, header + '\r\n'))
        self.assertFalse(self.wire.resolved)
        self.assertIn(b'200 OK', self.request('POST', path, 'X-User: fixture\r\n'))
        self.assertNotIn(b'fixture', b''.join(self.wire.sent))

    def test_health_is_local(self):
        self.wire.addresses = socket.gaierror()
        self.assertEqual(self.post().status, 503)
        self.open()
        for path in ('/live', '/ready'):
            self.assertIn(b'200 OK', self.request('GET', path, peer=False))
        self.assertEqual(len(self.wire.resolved), 1)

    def test_no_catalog_constants(self):
        defaults = json.loads(EXAMPLE.read_text(encoding='utf8'))['catalogs'][0]
        from urllib.parse import urlsplit
        forbidden = [urlsplit(s).hostname for s in [defaults['baseUrl'], defaults['graph'],
                                                      *defaults['namespaces'], *defaults['metadataPrefixes']]]
        forbidden.extend([defaults['queryPath'], defaults['name']])
        for path in [*ROOT.glob('tools/live_*.py'), ROOT / 'tools/semantic_provider_relay.py',
                     ROOT / 'tools/semantic_provider_boundary.py', ROOT / 'deploy/live-catalog/Dockerfile',
                     ROOT / 'deploy/live-catalog/Dockerfile.dockerignore']:
            code = path.read_text(encoding='utf8').lower().replace('application/sparql-results+json', '')
            for word in forbidden:
                self.assertNotIn(word.lower(), code, path.name)
            self.assertNotRegex(code, r'\b[\w.-]+\.(?:it|com|net|eu|gov)\b')
