"""Opt-in Linux APISIX gate. A synthetic owner and a disposable Gateway have their own ports."""
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import socket
import subprocess
import threading
import time

import pytest
import yaml

from tests.test_row_model_gateway import release_routes
from tools.release_family_open_data import PUBLIC_ID, QUOTA, SERVICE, nginx_configuration

pytestmark = pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX')
HOST = '127.0.0.1'
FILE = '/opendata/example/dati.csv'
BIG = '/opendata/big/dati.csv'
SIZE = 200 * 1024 * 1024
BLOCK = b'x' * 65536


class Owner(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def do_GET(self):
        server = self.server
        server.calls.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
        status = server.status
        body = b'abcdef' if status == 200 else b'private owner diagnostic'
        big = '/big/' in self.path
        if '/pending/' in self.path:
            server.resume.wait(10)
        if self.headers.get('If-None-Match') == '"tag"':
            status, body = 304, b''
        if self.headers.get('Range') == 'bytes=1-3':
            status, body = 206, b'bcd'
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'text/csv' if self.path.endswith('.csv') else 'text/html')
            self.send_header('Content-Length', str(SIZE if big else len(body)))
            self.send_header('ETag', '"tag"')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.send_header('Accept-Ranges', 'bytes')
            self.send_header('Cache-Control', 'public, max-age=60, must-revalidate')
            self.send_header('Set-Cookie', 'private')
            self.send_header('X-OUF-Principal-ID', 'private')
            self.send_header('Location', '/private')
            if status == 206:
                self.send_header('Content-Range', 'bytes 1-3/6')
            if status == 503:
                self.send_header('Retry-After', '27')
            self.end_headers()
            if self.command == 'HEAD':
                return
            if big:
                self.wfile.write(b'x')
                if not server.resume.wait(12):
                    return
                for _ in range(SIZE // len(BLOCK) - 1):
                    self.wfile.write(BLOCK)
                self.wfile.write(BLOCK[1:])
            else:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            if big:
                server.aborted.set()

    do_HEAD = do_GET


@contextmanager
def gateway(tmp_path, tmp_path_factory, *, count=100, duration=60):
    with ThreadingHTTPServer((HOST, 0), Owner) as owner:
        owner.status, owner.calls = 200, []
        owner.resume, owner.aborted = threading.Event(), threading.Event()
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            port = sock.getsockname()[1]
        overrides = {QUOTA + 'count': count, QUOTA + 'maxDurationSeconds': str(duration),
                     QUOTA + 'downloadsPerAddress': '1', QUOTA + 'downloadsTotal': '2',
                     'services.bindings.' + SERVICE: HOST, 'services.ports.' + SERVICE: owner.server_port}
        route = release_routes(tmp_path_factory, False, False, batch=False, open_data=True,
                               overrides=overrides)[PUBLIC_ID]
        nginx = nginx_configuration([HOST + '/32'])
        nginx.update(worker_processes=2)
        config = {
            'apisix': {'node_listen': [{'ip': HOST, 'port': port}], 'enable_admin': False,
                       'enable_control': False, 'ssl': {'enable': False}, 'dns_resolver': [HOST]},
            'plugins': sorted(route['plugins']),
            'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
            'nginx_config': nginx,
        }
        mounts = []
        for name, doc in [('config.yaml', config), ('apisix.yaml', {'routes': [route]})]:
            (tmp_path / name).write_text(yaml.safe_dump(doc) + '\n#END\n', encoding='utf8')
            mounts.extend(['-v', f'{tmp_path / name}:/usr/local/apisix/conf/{name}:ro'])
        container = subprocess.check_output(
            ['docker', 'run', '-d', '--network', 'host', *mounts, 'apache/apisix:3.18.0-debian'],
            text=True, timeout=180).strip()
        threading.Thread(target=owner.serve_forever, daemon=True).start()
        try:
            for _ in range(60):
                try:
                    if request(port, FILE, source='192.0.2.240')[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(.5)
            else:
                pytest.fail('APISIX did not serve the generated public route')
            yield port, owner, container
        finally:
            owner.resume.set()
            owner.shutdown()
            subprocess.run(['docker', 'rm', '-f', container], check=True, timeout=30, capture_output=True)


@contextmanager
def connection(port, path, method='GET', headers=None, body=None, source='192.0.2.1', peer=HOST):
    conn = http.client.HTTPConnection(HOST, port, timeout=8, source_address=(peer, 0))
    try:
        conn.request(method, path, headers={'X-Forwarded-For': source, **(headers or {})}, body=body)
        with conn.getresponse() as response:
            yield response
    finally:
        conn.close()


def request(*args, **kwargs):
    with connection(*args, **kwargs) as response:
        return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()


def test_http(tmp_path, tmp_path_factory):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = jwt.encode({'sub': 'test', 'ouf_actor_type': 'HUMAN', 'exp': int(time.time()) + 120}, key, algorithm='RS256')
    with gateway(tmp_path, tmp_path_factory) as (port, owner, _):
        for path in ('/opendata/', '/opendata/example', '/opendata/catalogo.rdf', FILE):
            status, headers, data = request(port, path)
            assert (status, data) == (200, b'abcdef')
            assert headers['x-content-type-options'] == 'nosniff'
            if '.' not in path:
                assert "script-src 'none'" in headers['content-security-policy']
            assert not headers.keys() & {'set-cookie', 'x-ouf-principal-id', 'location'}
            assert headers['access-control-allow-origin'] == '*'
            creds = {'Authorization': 'Bearer ' + token, 'Cookie': 'session=private', 'X-Principal-Subject': 'test',
                     'X-OUF-Delegation': 'private', 'X-OUF-Source-Binding': 'OWNER', 'X-Other': 'test'}
            assert request(port, path, headers=creds)[::2] == (200, data)
            verb, target, sent = owner.calls[-1]
            assert verb == 'GET' and target == path.replace('/opendata/', '/api/public/v1/open-data/')
            assert sent.keys() <= {'host', 'connection', 'user-agent', 'content-length'}
            assert request(port, path, 'HEAD')[::2] == (200, b'')
            assert owner.calls[-1][0] == 'HEAD'
        status, headers, data = request(port, FILE, headers={'Range': 'bytes=1-3', 'If-Range': '"tag"'})
        assert (status, headers['content-range'], data) == (206, 'bytes 1-3/6', b'bcd')
        assert request(port, FILE, headers={'If-None-Match': '"tag"'})[0] == 304
        before = len(owner.calls)
        for path in ('/opendata//example', '/opendata/x/../example', '/opendata/%65xample', '/opendata/%2565xample',
                     '/opendata/Example', '/opendata/example/', '/api/public/v1/open-data/example',
                     '/opendata/api/udp/v1/open-data/preview', '/opendata'):
            assert request(port, path)[0] == 404
        for verb in ('POST', 'DELETE', 'OPTIONS', 'PUT', 'PATCH'):
            assert request(port, FILE, verb)[0] == 404
        for query in ('?', '?a=1'):
            assert request(port, FILE + query)[0] == 400
        assert request(port, FILE, body=b'x')[0] in (400, 413)
        assert len(owner.calls) == before
        assert request(port, FILE)[0] == 200
        owner.status = 410
        assert request(port, FILE)[::2] == (410, b'Gone')
        status, headers, data = request(port, '/opendata/example')
        assert (status, data) == (410, b'private owner diagnostic') and "script-src 'none'" in headers['content-security-policy']
        assert not headers.keys() & {'set-cookie', 'x-ouf-principal-id', 'location'}
        owner.status = 503
        status, headers, data = request(port, FILE)
        assert (status, headers['retry-after'], data) == (503, '27', b'Unavailable')
        owner.shutdown()
        owner.server_close()
        status, headers, data = request(port, FILE)
        assert (status, data) == (503, b'Unavailable') and int(headers['retry-after']) > 0


def rss(container):
    raw = subprocess.check_output(['docker', 'exec', container, 'sh', '-c',
                                   "awk '/^VmRSS:/ {sum+=$2} END {print sum}' /proc/[0-9]*/status"], timeout=10)
    return int(raw) * 1024


def test_stream_and_concurrency(tmp_path, tmp_path_factory):
    with gateway(tmp_path, tmp_path_factory) as (port, owner, container):
        start = rss(container)
        with connection(port, BIG) as slow:
            assert slow.read(1) == b'x'  # owner will not send byte two until explicitly released
            assert request(port, FILE, source='192.0.2.2')[0] == 200
            status, headers, _ = request(port, FILE)
            assert status == 429 and int(headers['retry-after']) > 0
            with connection(port, BIG, source='192.0.2.2') as other:
                assert other.read(1) == b'x'
                assert request(port, FILE, source='192.0.2.3')[0] == 503
                owner.resume.set()
        assert owner.aborted.wait(5)
        with connection(port, BIG, source='192.0.2.5') as stalled:
            assert stalled.read(1) == b'x'
            time.sleep(1)  # the Gateway is now blocked writing to a client that does not read
        time.sleep(1)
        assert request(port, FILE, source='192.0.2.5')[0] == 200
        with connection(port, BIG, source='192.0.2.4') as response:
            total = 0
            while data := response.read(1024 * 1024):
                total += len(data)
                if total % (50 * 1024 * 1024) == 0:
                    assert rss(container) - start < 64 * 1024 * 1024
            assert total == SIZE
        assert request(port, FILE)[0] == 200


def test_trusted_proxy_quota_and_deadline(tmp_path, tmp_path_factory):
    with gateway(tmp_path, tmp_path_factory, count=2, duration=2) as (port, owner, _):
        for i in range(3):
            # A direct peer outside the configured proxy list cannot change its quota key.
            status, headers, _ = request(port, FILE, source=f'192.0.2.{10+i}', peer='127.0.0.2')
            assert status == (429 if i == 2 else 200)
        assert int(headers['retry-after']) > 0
        assert request(port, FILE, source='192.0.2.21')[0] == 200
        status, headers, _ = request(port, '/opendata/pending/dati.csv', source='192.0.2.22')
        assert status == 503 and int(headers['retry-after']) > 0
