"""Loopback qualification of the native probe itself, with synthetic owners only."""
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import ssl
from threading import Thread

import pytest

from tests import row_model_native as probe
from tests.test_analysis_batch_mandate import TLSFixture


def test_probe_mtls_bytes_and_no_retry(tmp_path):
    trusted = TLSFixture(tmp_path)
    other = tmp_path / 'other'
    other.mkdir()
    foreign = TLSFixture(other)
    calls = []

    class Owner(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            calls.append(self.path)
            self.send_response(204)
            self.send_header('Set-Cookie', 'front=ignored; Secure; Path=/')
            self.send_header('Set-Cookie', probe.XSRF + '=fixture; Secure; Path=/')
            self.end_headers()

        def do_POST(self):
            calls.append(self.path)
            status = 200
            data = b'{}'
            case = self.path[1:]
            if case in ('below', 'exact'):
                data = b'x' * probe.SIZES[case]
            elif case == 'above':
                status, data = 413, b'{"code":"overflow"}'
            elif case == 'false-positive':
                status, data = 502, b'{"code":"overflow"}'
            elif case == 'retry':
                assert self.headers['Cookie'] == probe.XSRF + '=fixture'
                assert self.headers['Origin'] == origin
                assert self.headers['Authorization'] == 'Bearer synthetic'
                status = 403 if self.headers['X-CSRF-TOKEN'] or self.headers['X-XSRF-TOKEN'] != 'fixture' else 204
                data = b''
            elif case == 'rate':
                status, data = 429, b'{"status":429}'
            self.send_response(status)
            if status == 429:
                self.send_header('Retry-After', '17')
                self.send_header('Content-Type', 'application/problem+json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(trusted.ca))
    identity = trusted.profiles['server']
    context.load_cert_chain(identity['certFile'], identity['keyFile'])
    profile = dict(timeoutSeconds=5, ca=str(trusted.ca), clients={})
    for name, fixture in [('good', trusted), ('bad', foreign)]:
        credentials = fixture.profiles['mcp']
        profile['clients'][name] = dict(cert=credentials['certFile'], key=credentials['keyFile'])
    (tmp_path / 'headers.json').write_text(json.dumps({'Authorization': 'Bearer synthetic'}))
    with HTTPServer(trusted.address, Owner) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            origin = 'https://%s:%d' % server.server_address
            vector = dict(url=origin+'/catalog', headers='headers.json', client='good')
            assert probe.call('catalog', vector, profile, tmp_path)['status'] == 200
            result = probe.call('untrusted', dict(vector, client='bad'), profile, tmp_path)
            assert result['status'] == 'tls-rejected'
            for case, size in probe.SIZES.items():
                request = dict(vector, url=origin+'/'+case, sha256=sha256(b'x'*size).hexdigest(),
                               overflowCode='overflow')
                probe.call(case, request, profile, tmp_path)
            with pytest.raises(ValueError):
                probe.call('above', dict(request, url=origin+'/exact'), profile, tmp_path)
            with pytest.raises(ValueError):
                probe.call('above', dict(request, url=origin+'/false-positive'), profile, tmp_path)
            probe.call('rate', dict(vector, url=origin+'/rate', retryAfter=17), profile, tmp_path)
            assert calls == ['/catalog', '/below', '/exact', '/above', '/exact', '/false-positive', '/rate']
            csrf = dict(vector, url=origin+'/retry', issueUrl=origin+'/issue')
            with pytest.raises(ValueError):
                probe.call('csrf-valid', dict(csrf, issueUrl='https://other.invalid:443/issue'), profile, tmp_path)
            for case in ('csrf-invalid', 'csrf-legacy', 'csrf-valid'):
                probe.call(case, csrf, profile, tmp_path)
            assert calls[7:] == ['/issue', '/retry'] * 3
        finally:
            server.shutdown()
            worker.join()
