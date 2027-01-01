"""Offline. No listen, DNS, external connections or private material."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from email.utils import formatdate
import errno
import io
import ipaddress
import json
import multiprocessing
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode

from tools import live_catalog as live
from tools import live_http
from tools.live_cache import Reads
from tools import semantic_provider_relay as relay
from tools.semantic_provider_boundary import ProviderRequestDenied, validate_search_form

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


def by_words(terms, expanded, native=True):
    """Keep the fixture's ranking, scope and dialect, vary the two inputs independently."""
    query = fixture('standalone-address-' + ('native' if native else 'portable'))
    scope = query.split(' WHERE { ', 1)[1].split(' FILTER(isIRI(?resource)) OPTIONAL', 1)[0]
    labels = ' + '.join(f'IF(CONTAINS(?searchLabel,"{t}"),1,0)' for t in terms)
    hits = ' '.join(f'(MAX(IF(CONTAINS(?searchDescription,"{t}"),1,0)) AS ?descriptionHit{i})'
                    for i, t in enumerate(terms))
    descriptions = ' + '.join(f'IF(CONTAINS(?searchLabel,"{t}"),0,COALESCE(?descriptionHit{i},0))'
                              for i, t in enumerate(terms))
    segment = (f' BIND({labels} AS ?labelMatchCount) OPTIONAL {{ SELECT ?resource {hits} WHERE {{ {scope}'
               ' ?resource rdfs:comment|skos:definition ?description . FILTER(isLiteral(?description))'
               ' BIND(LCASE(STR(?description)) AS ?searchDescription) } GROUP BY ?resource }'
               f' BIND({descriptions} AS ?descriptionMatchCount)'
               ' BIND(?labelMatchCount + ?descriptionMatchCount AS ?matchCount) BIND(?matchCount >= 1 AS ?legacyMatch)')
    before, after = query.split(' AS ?searchLabel)')
    ranking, fulltext = after[after.index(' BIND(REPLACE'):].split(' OPTIONAL { SELECT ?resource')
    ranking = ranking.replace('"address",95', '"' + ''.join(terms) + '",95').replace('address', ' '.join(terms))
    if native:
        fulltext = fulltext.replace("'address'", ' OR '.join(f"'{word}'" for word in expanded))
    else:
        test = 'IF((CONTAINS(?normalizedText, "address")), 1, 0)'
        fulltext = fulltext.replace(test, ' + '.join(test.replace('address', word) for word in expanded))
    fulltext = fulltext.replace('DESC(?labelMatchCount) DESC(?labelQuality) DESC(?languagePoints)',
                                'DESC(?matchCount) DESC(?labelMatchCount) DESC(?languagePoints) DESC(?labelQuality)')
    return before + ' AS ?searchLabel)' + segment + ranking + ' OPTIONAL { SELECT ?resource' + fulltext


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
        upstream = self.post()
        self.assertEqual((upstream.status, json.loads(upstream.body)), (422, {'error': 'PROVIDER_REJECTED'}))
        self.wire.reply(body=json.dumps({'results': {'bindings': [{}] * 51}}).encode())
        self.assertEqual(self.post(fixture('standalone-address-portable')).status, 424)
        self.wire.reply(headers='Content-Encoding: gzip\r\n')
        self.assertEqual(self.post().status, 424)
        self.wire.reply(headers='Transfer-Encoding: chunked\r\n')
        self.assertEqual(self.post().status, 424)
        self.wire.reply()
        self.assertEqual(self.post().status, 200)

    def test_discovery_iri_bytes(self):
        prefix = self.entry['namespaces'][0]
        uri = prefix + 'é' + 'a' * (2046 - len(prefix.encode()))
        self.wire.reply(body=b'<x> <y> <z> .', media='text/turtle')
        def fetch(value):
            return self.app.handle('GET', '/catalogs/one/fetch?' + urlencode(dict(uri=value)), b'')
        self.assertEqual(fetch(uri + 'a').status, 403)
        self.assertFalse(self.wire.resolved)
        self.assertEqual(fetch(uri).status, 200)
        self.assertIn(uri, parse_qs(self.wire.sent[-1].decode())['query'][0])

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

    def test_fetch_graph_and_ontology(self):
        self.entries.append(dict(self.entry, id='two', graph=self.entry['graph'] + '/second'))
        self.open()
        self.wire.reply(body=b'<x> <y> <z> .', media='text/turtle')
        prefix = self.entry['namespaces'][0]
        def fetch(name, uri):
            return self.app.handle('GET', f'/catalogs/{name}/fetch?' + urlencode(dict(uri=uri)), b'')
        for suffix in ('', '/', 'A//', 'A//B/', 'A/../', 'A#/', 'A%2F/', 'a' * (2048 - len(prefix.encode())) + '/'):
            self.assertEqual(fetch('one', prefix + suffix).status, 403)
        profile = self.app.catalogs['one'].profile
        with self.assertRaises(ProviderRequestDenied):
            profile.prefix(prefix + 'A//', False)
        with self.assertRaises(ProviderRequestDenied):
            profile.identifier(prefix + 'A/')
        self.assertFalse(self.wire.resolved)
        for suffix in ('A/lat', 'A/'):
            uri = prefix + suffix
            triple = f'<{uri}> ?p ?o .'
            for entry in self.entries:
                with self.subTest(suffix=suffix, name=entry['id']):
                    self.assertEqual(fetch(entry['id'], uri).status, 200)
                    query = parse_qs(self.wire.sent[-1].decode())['query'][0]
                    self.assertEqual(query, f'CONSTRUCT {{ {triple} }} FROM <{entry["graph"]}> WHERE {{ {triple} }}')
            plain = relay.prepare_fetch(self.app.catalogs['one'].binding, urlencode(dict(uri=uri)).encode())
            self.assertEqual(parse_qs(plain.decode())['query'][0], f'CONSTRUCT {{ {triple} }} WHERE {{ {triple} }}')

    def test_same_terms_in_both_dialects(self):
        terms = ['pòrto', 'teatro', 'centro']
        for native in (True, False):
            expected = ['port*', 'teatr*', 'theatr*', 'theater', 'centr*']
            if not native:
                expected = [w.rstrip('*') for w in expected]
            for changed in (['market', 'forest', 'garden'], expected[::-1], expected[:-1], expected + ['garden']):
                with self.subTest(native=native, changed=changed):
                    self.assertEqual(self.post(by_words(terms, changed, native)).status, 403)
            self.assertEqual(self.post(by_words(terms, expected, native)).status, 200)
        self.assertEqual(len(self.wire.resolved), 2)

    def test_expansion_keeps_order_stemming_and_deduplication(self):
        terms = ['paese', 'nazione', 'dati']
        expected = ['paes*', 'country', 'nazion*']
        # "country" is shared by the first two roots, "dati" is a stop word.
        self.assertEqual(self.post(by_words(terms, expected)).status, 200)
        for changed in (['paes', 'country', 'nazion*'], expected + ['country'], expected + ['dati']):
            self.assertEqual(self.post(by_words(terms, changed)).status, 403)
        self.assertEqual(len(self.wire.resolved), 1)

    def test_intent_limits_before_admission(self):
        self.entry['quotaPerMinute'] = 1
        self.open()
        exact = ['x' * 16, 'y' * 16, 'z' * 16]
        too_long = exact[:-1] + ['z' * 17]
        reviewed = ['internazionalizzazione', 'responsabilizzazione', 'organizzazione']
        text = fixture('text-class-resolution-native')
        def roots(words):
            return text.replace("'istitu*' OR 'scolast*'", ' OR '.join(f"'{w}'" for w in words))
        for bad in [by_words(too_long, too_long), roots(too_long), roots(['aa', 'bb', 'cc', 'dd']),
                    by_words(reviewed, ['internazionalizza*', 'responsabilizza*', 'organizza*']),
                    by_words(['porto', 'porto'], ['port*']), by_words(['porto', 'classe'], ['port*']),
                    self.query.replace('Address', 'Classe').replace('address', 'classe'),
                    self.query.replace('Address', 'A' * 33).replace('address', 'a' * 33)]:
            with self.subTest(length=len(bad)):
                result = self.post(bad)
                self.assertEqual((result.status, json.loads(result.body)), (422, {'error': 'INTENT_INVALID'}))
                self.assertNotIn('Retry-After', result.headers)
        self.assertFalse(self.wire.resolved)
        self.assertEqual(self.post(by_words(exact, exact)).status, 200)
        self.now += 60
        self.assertEqual(self.post(roots(exact)).status, 200)

    def test_closed_grammar_and_minimisation(self):
        for bad in ['DELETE WHERE {}', 'SELECT (1 AS ?ok) WHERE {} LIMIT 1',
                    self.query + ' ', self.query.replace('50', '51'),
                    self.query.replace(self.entry['graph'], 'https://other.example/graph'),
                    self.query.replace(self.entry['namespaces'][0], 'https://other.example/'),
                    fixture('standalone-quoted-identifier'), fixture('standalone-theatre-eight-words'),
                    fixture('values-native'), fixture('values-notation'), fixture('values-portable')]:
            with self.subTest(case=bad[:12]):
                self.assertEqual(self.post(bad).status, 403)
        self.assertFalse(self.wire.resolved)
        for word in ('A' * 70, '123456'):
            self.assertEqual(self.post(self.query.replace('Address', word).replace('address', word.lower())).status, 422)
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
        self.assertEqual(self.post(query).status, 422)
        self.assertFalse(self.wire.resolved)

    def test_bad_config(self):
        for change in [dict(baseUrl='http://else.example'), dict(baseUrl='https://user@else.example'),
                       dict(graph=self.entry['graph'] + '> FROM <' + self.entry['graph']),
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

    def test_d245_waits_and_independent_catalog(self):
        self.entries.append(self.other)
        for status in (408, 425, 429, 503):
            self.open()
            self.wire.reply(status, headers='Retry-After: 10800\r\n')
            first = self.post()
            self.assertEqual((first.status, first.headers.get('Retry-After')),
                             (429 if status == 429 else 503, '10800'))
            self.wire.reply()
            self.open()
            self.assertEqual(self.post(name='two').status, 200)
            self.now += 10799
            self.assertEqual(self.post().headers['Retry-After'], '1')
            self.now += 1
            self.assertEqual(self.post().status, 200)
            self.now += 60

    def test_d245_store_and_tls_wait(self):
        import sqlite3
        unavailable = sqlite3.OperationalError()
        unavailable.sqlite_errorcode = sqlite3.SQLITE_CANTOPEN
        with patch.object(self.app.gate, 'enter', side_effect=unavailable):
            self.assertEqual(self.post().status, 503)
        self.wrap.side_effect = ssl.SSLEOFError()
        result = self.post()
        self.assertEqual(result.status, 503)
        self.wrap.side_effect = None
        self.now += int(result.headers['Retry-After'])
        self.open()
        self.assertEqual(self.post().status, 200)

    def test_short_catalog(self):
        for raw in (self.wire.raw[:-1],
                    b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{'):
            self.wire.raw = raw
            result = self.post()
            self.assertEqual(result.status, 503)
            self.wire.reply()
            self.open()
            self.assertEqual(self.post().status, 503)
            self.now += int(result.headers['Retry-After'])
            self.assertEqual(self.post().status, 200)
            self.now += Reads.TTL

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

    def test_network_pause_survives_reopen(self):
        for number in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN, errno.ENETRESET):
            with self.subTest(number=number), patch.object(self.wire, 'connect', side_effect=OSError(number, 'offline')):
                failure = self.post()
                self.assertEqual(failure.status, 503)
                wait = int(failure.headers['Retry-After'])
                self.assertIn(wait, (5, 6))
                self.open()
                self.assertEqual(self.post().status, 503)
                self.assertEqual(len(self.wire.resolved), 1)
                self.now += wait
            self.assertEqual(self.post().status, 200)
            self.now += Reads.TTL
            self.wire.resolved.clear()

    def test_permanent_failures_never_pause(self):
        def rejected(code):
            result = self.post()
            self.assertEqual((result.status, json.loads(result.body)), (424, {'error': code}))
            self.assertNotIn('Retry-After', result.headers)
        self.wrap.side_effect = ssl.SSLError(errno.ENETDOWN, 'tls')
        rejected('PROVIDER_TLS_REJECTED')
        self.wrap.side_effect = None
        self.wire.addresses = [PRIVATE]
        rejected('PROVIDER_DESTINATION_REJECTED')
        self.wire.addresses = [GLOBAL]
        self.wire.reply(302)
        rejected('PROVIDER_DESTINATION_REJECTED')
        self.wire.reply(body=b'{}')
        rejected('PROVIDER_CONTENT_REJECTED')
        self.wire.reply()
        with patch.object(self.wire, 'connect', side_effect=OSError(errno.EINVAL, 'unknown')):
            rejected('PROVIDER_REJECTED')
        self.assertEqual(self.post().status, 200)

    def test_legacy_relay_still_denies_unreachable(self):
        binding = self.app.catalogs['one'].binding
        with patch.object(self.wire, 'connect', side_effect=OSError(errno.ENETUNREACH, 'offline')):
            with self.assertRaises(relay.RelayDenied) as failure:
                relay.search(binding, form(self.query), resolver=self.wire.resolve)
        self.assertIs(type(failure.exception), relay.RelayDenied)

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


def saturated(server, coordinator):
    # Real children blocked on local pipes, no TCP or TLS. Kill the manager
    # only once collection has started, with all worker slots still occupied.
    with ExitStack() as stack:
        workers = {}
        for _ in range(server.max_children):
            child = stack.enter_context(subprocess.Popen(
                [sys.executable, '-B', '-S', '-c', 'import sys; sys.stdin.read(1)'], stdin=subprocess.PIPE))
            workers[child.pid] = child
        server.active_children = set(workers)
        visited = set()

        def nonblocking(pid, flags):
            if pid not in workers or not flags:
                raise AssertionError('unexpected wait')
            visited.add(pid)
            if len(visited) == len(workers) and coordinator.is_alive():
                coordinator.kill()
            if hasattr(os, 'fork'):
                return os.waitpid(pid, flags)
            return (0 if workers[pid].poll() is None else pid), 0

        stack.enter_context(patch.object(live_http, 'os', SimpleNamespace(
            waitpid=nonblocking, WNOHANG=getattr(os, 'WNOHANG', 1))))
        try:
            server.service_actions()
        finally:
            server.active_children.clear()


def run_generation(db, scenario):
    """Run the listener's maintenance loop with real local IPC, without a network listener."""
    manager = live_http.ReadManager()  # Named pipe on Windows, AF_UNIX on Linux.
    entries = json.loads(EXAMPLE.read_text(encoding='utf8'))['catalogs']

    def exercise(server):
        server.service_actions()
        server.reads.sweep()
        if scenario == 'fresh':
            return
        coordinator = manager._process
        if scenario == 'saturated':
            return saturated(server, coordinator)
        # A different live child must not count as evidence for the manager.
        other = multiprocessing.Process(target=time.sleep, args=(15,))
        other.start()
        try:
            coordinator.kill()
            if hasattr(os, 'fork'):
                # Reproduce the exit status having been consumed by another reaper.
                os.waitpid(coordinator.pid, 0)
            else:
                coordinator.join(5)
            server.service_actions()
        finally:
            other.kill()
            other.join(5)

    # Windows lacks ForkingMixIn. Only stand in for its worker collection there.
    class WindowsForkingMixIn:
        active_children = None

        def service_actions(self):
            self.collect_children()

    service = live.Service
    with (patch.object(live_http, 'ReadManager', return_value=manager),
          patch.object(live_http, 'Service', lambda entries, path, reads: service(entries, db, reads=reads)),
          patch.object(socketserver, 'ForkingMixIn', getattr(socketserver, 'ForkingMixIn', WindowsForkingMixIn), create=True),
          patch.object(live_http.ssl, 'SSLContext'),
          patch.object(live_http.HTTPServer, '__init__', return_value=None),
          patch.object(live_http.HTTPServer, 'server_close'),
          patch.object(live_http.HTTPServer, 'serve_forever', exercise)):
        try:
            live_http.serve(entries)
        except RuntimeError as exc:
            if str(exc) != 'CATALOG_COORDINATOR_UNAVAILABLE':
                raise
            sys.exit(23)


class Coordinator(unittest.TestCase):
    def test_exit_and_fresh_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            for scenario, expected in (('reaped', 23), ('saturated', 23), ('fresh', 0)):
                generation = multiprocessing.get_context('spawn').Process(
                    target=run_generation, args=(str(Path(tmp) / 'calls.db'), scenario))
                generation.start()
                generation.join(40)
                if generation.is_alive():
                    generation.kill()
                    generation.join(5)
                    self.fail('listener did not exit')
                self.assertEqual(generation.exitcode, expected, scenario)
