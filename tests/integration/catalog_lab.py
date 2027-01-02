"""Container-only fixtures, on a private TEST-NET bridge. Standard library only."""
import concurrent.futures
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import ssl
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode

ROOT = Path('/fixture')
JSON = b'{"results":{"bindings":[{"label":{"value":"lab"}}]}}'
TTL = b'<https://vocab.example/LabFetchMarker> <https://vocab.example/type> "lab" .'
ADDRESSES = {'one.example': '192.0.2.12', 'two.example': '192.0.2.13', 'three.example': '192.0.2.13'}


def relay():
    # The production profile deliberately has no private-address option.
    # Supply only the two exact test endpoints to the existing pinned transport.
    from dataclasses import replace
    from urllib.parse import urlsplit
    from tools.live_http import Service, ReadManager, listen, unique
    assert os.geteuid() == 10001
    entries = json.loads(Path('/config/catalogs.json').read_bytes(), object_pairs_hook=unique)['catalogs']
    with ReadManager(address='\0lab-' + os.urandom(16).hex()) as manager:
        service = Service(entries, '/state/admission.db', reads=manager.reads())
        for catalog in service.catalogs.values():
            address = ADDRESSES[urlsplit(catalog.binding.endpoint).hostname]
            catalog.binding = replace(catalog.binding, allowed_cidrs=(address + '/32',))
        listen(service, manager._process.sentinel)


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, body, media='application/json', status=200):
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Content-Type', media)
        if status == 429:
            self.send_header('Retry-After', '90')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == '/count':
            return self.reply(str(self.server.calls).encode())
        name = {'/.well-known/openid-configuration': 'discovery', '/jwks': 'keys'}[self.path]
        self.reply((ROOT / name).read_bytes())

    def do_POST(self):
        if self.path != '/query' or any(h.lower().startswith(('x-', 'cookie', 'authorization', 'forwarded'))
                                       for h in self.headers):
            return self.reply(b'', status=400)
        form = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        with self.server.lock:
            self.server.calls += 1
        query = form['query'][0]
        if 'Delayedz' in query:
            return self.reply(b'', status=429)
        if 'Batch' in query:
            time.sleep(0.6)
        if 'CONSTRUCT' in query:
            return self.reply(TTL, 'text/turtle')
        self.reply(JSON, 'application/sparql-results+json')


def fake():
    server = ThreadingHTTPServer(('', 443), Fake)
    server.calls, server.lock = 0, threading.Lock()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ROOT / 'server.pem', ROOT / 'server.key')
    server.socket = context.wrap_socket(server.socket, server_side=True)
    # Stop the HTTPS listener but keep its network endpoint, so a connection
    # refusal is observable without depending on ARP, DNS or bridge timeouts.
    def stop(*_):
        server.server_close()
        Path('/tmp/stopped').touch()
        signal.pause()
    signal.signal(signal.SIGUSR1, stop)
    server.serve_forever()


def search(word):
    query = (ROOT / 'query').read_text().replace('Address', word).replace('address', word.lower())
    return urlencode(dict(query=query, format='application/sparql-results+json')).encode()


def client(case):
    context = ssl.create_default_context(cafile=str(ROOT / 'trust.pem'))
    token = (ROOT / 'token').read_text()

    def request(path='/catalogs', body=None, auth=token, host='gateway.example', port=9443):
        conn = http.client.HTTPSConnection(host, port, context=context, timeout=9)
        headers = {'Cookie': 'synthetic', 'X-User': 'synthetic', 'X-OUF-Actor': 'synthetic',
                   'Proxy-Authorization': 'synthetic', 'Content-Type': 'application/x-www-form-urlencoded'}
        if host != 'gateway.example':
            headers = {}
        if auth:
            headers['Authorization'] = 'Bearer ' + auth
        try:
            conn.request('POST' if body else 'GET', path, body=body, headers=headers)
            res = conn.getresponse()
            return res.status, res.headers, res.read()
        finally:
            conn.close()

    def post(name, word):
        return request('/catalogs/' + name + '/search', search(word))

    def count():
        return int(request('/count', host='one.example', port=443, auth=None)[2])

    def successful(result, name, data=JSON):
        status, headers, body = result
        assert status == 200 and body == data, ('success expected', status)
        assert headers['X-OUF-Catalog'] == name and headers['X-OUF-Authority'] == 'LOW'
        if data == TTL:
            assert headers['X-OUF-RDF-Scope'] == 'OUTGOING_ASSERTED_SUBJECT_TRIPLES'
        return status

    def burst(same):
        barrier = threading.Barrier(100, timeout=6)
        def run(i):
            word = 'Batchsharedz' if same else 'Batch' + chr(97 + i // 26) + chr(97 + i % 26) + 'z'
            barrier.wait()
            result = post('one', word)
            if result[0] == 429:
                assert not same and int(result[1]['Retry-After']) > 0
                return 429
            return successful(result, 'one')
        before = count()
        with concurrent.futures.ThreadPoolExecutor(100) as pool:
            codes = list(pool.map(run, range(100)))
        delta = count() - before
        if same:
            assert codes.count(200) == 100 and delta == 1
        else:
            assert 0 < delta == codes.count(200) <= 30 - before and codes.count(429) == 100 - delta
        print('same' if same else 'distinct', '200', codes.count(200), '429', codes.count(429), 'sends', delta)

    if case == 'initial':
        for _ in range(60):
            try:
                if request(auth=None)[0] == 401:
                    break
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError('gateway unavailable')
    if case == 'expired':
        # Distinguish an expired leaf from an absent or not-yet-ready server.
        try:
            request('/live', host='egress.example', port=8443, auth=None)
        except ssl.SSLCertVerificationError as exc:
            assert exc.verify_code == 10
        else:
            raise AssertionError('valid leaf')
        assert request()[0] == 503
        return
    if case == 'client-expired':
        assert request('/live', host='egress.example', port=8443, auth=None)[0] == 200
        assert request()[0] in (502, 503)
        return
    if case == 'aggregate':
        for target in ('/catalogs', '/catalogs/one/fetch?uri=unused'):
            status, headers, _ = request(target)
            assert status == 429 and int(headers['Retry-After']) > 0
        return
    status, _, listing = request()
    assert status == 200, ('directory', status)
    assert len(json.loads(listing)) == (3 if case == 'third' else 2)
    if case == 'initial':
        assert request('/catalogs/one/search', search('Privatemarkerz'), auth=None)[0] == 401
        assert request(auth=(ROOT / 'other').read_text())[0] == 403
        assert count() == 0
        successful(post('one', 'Privatemarkerz'), 'one')
        assert request('/catalogs/one/search', search('Privatemarkerz'), auth=None)[0] == 401
        successful(request('/catalogs/one/fetch?' + urlencode(dict(uri='https://vocab.example/LabFetchMarker'))), 'one', TTL)
        assert count() == 2
        successful(post('two', 'Privatemarkerz'), 'two')
        burst(True)
        burst(False)
    elif case == 'offline':
        status, headers, _ = post('two', 'Offlinez')
        assert status == 503 and int(headers['Retry-After']) > 0
        assert headers['X-OUF-Catalog'] == 'two'
        successful(post('one', 'Availablez'), 'one')
        limited = post('one', 'Delayedz')
        assert limited[0] == 429 and limited[1]['Retry-After'] == '90'
        assert limited[1]['X-OUF-Catalog'] == 'one'
    elif case == 'restarted':
        status, headers, _ = post('two', 'Offlinez')
        assert status == 503 and int(headers['Retry-After']) > 0
        assert headers['X-OUF-Catalog'] == 'two'
        before = count()
        status, headers, _ = post('one', 'Freshz')
        assert status == 429 and int(headers['Retry-After']) > 30 and count() == before
    elif case == 'third':
        successful(post('three', 'Freshz'), 'three')
    else:
        raise ValueError(case)


if __name__ == '__main__':
    role = sys.argv[1]
    if role == 'relay':
        relay()
    elif role == 'fake':
        fake()
    else:
        client(role)
