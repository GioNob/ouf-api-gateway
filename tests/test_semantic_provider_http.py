import base64
import contextlib
from dataclasses import replace
from email.utils import formatdate
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import socketserver
from threading import Thread
import time
from unittest.mock import patch
from urllib.parse import urlencode

import pytest

from tools import semantic_provider_admission as admission, semantic_provider_relay as relay

# Exercise the HTTP handler without starting the Linux fork/TLS listener.
with patch.object(socketserver, 'ForkingMixIn', getattr(socketserver, 'ForkingMixIn', type('Stub', (), {})),
                  create=True):
    from tools import semantic_provider_adapter as adapter


@contextlib.contextmanager
def serve(handler):
    with HTTPServer(('127.0.0.1', 0), handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


def receipt(binding, method, target, body):
    now = int(time.time())
    claims = dict(vars(binding.admission))
    claims.update(tenant=claims.pop('tenants')[0], purpose=admission.PURPOSE, actor='SERVICE',
                  subject='fixture', requestHash=admission.request_hash(method, target, body),
                  iat=now, exp=now + 30)
    encoded = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
    signature = hmac.new(binding.receipt_key.encode(), (admission.PURPOSE + '.' + encoded).encode(),
                         'sha256').hexdigest()
    return encoded + '.' + signature


@pytest.mark.parametrize('limit', [0, -1, True, 86401, '60'])
def test_retry_limit_rejected(limit):
    with pytest.raises(relay.RelayDenied, match='PROVIDER_BINDING_INVALID'):
        relay.ProviderBinding('https://schema.example/sparql', ('https://vocab.example/',),
                              max_retry_after_seconds=limit).validate()


@pytest.mark.parametrize('method', ['POST', 'GET'])
def test_provider_http(monkeypatch, method):
    calls = []

    class Provider(BaseHTTPRequestHandler):
        def do_POST(self):
            calls.append(self.rfile.read(int(self.headers['Content-Length'])))
            if status is None:
                return  # connection closed before status
            self.send_response(status)
            for value in values:
                self.send_header('Retry-After', value)
            self.send_header('Set-Cookie', 'secret')
            self.end_headers()
            self.wfile.write(b'secret provider body')

        def log_message(self, *args):
            pass

    prefix = 'https://vocab.example/'
    provider = relay.ProviderBinding('https://schema.example/sparql', (prefix,), ('192.0.2.1/32',))
    if method == 'GET':
        provider = replace(provider, max_retry_after_seconds=120)
    identity = admission.AdmissionBinding('site', 'https://issuer.example', 'gateway', 'semantic',
                                          'invoke', ('tenant',))
    binding = adapter.AdapterBinding(provider, identity, '/search', '/fetch', 'a' * 64)
    binding.validate()
    target, body = '/fetch?' + urlencode({'uri': prefix + 'Item'}), b''
    if method == 'POST':
        query = Path(__file__).with_name('fixtures') / 'semantic-hlazy-queries/values-native.rq'
        target = '/search'
        body = urlencode({'query': query.read_bytes().decode(), 'format': 'application/sparql-results+json'}).encode()
    headers = {admission.HEADER: receipt(binding, method, target, body),
               'Content-Type': 'application/x-www-form-urlencoded'}
    monkeypatch.setattr(relay, 'request_deadline', contextlib.nullcontext)
    exchange = relay.exchange
    with serve(Provider) as upstream, serve(adapter.handler_for(binding)) as address:
        def local_exchange(binding, form, *, accepted, **kwargs):
            return exchange(binding, form, accepted=accepted,
                            resolver=lambda *a, **kw: [(None, None, None, None, ('192.0.2.1', 443))],
                            connection_factory=lambda *a: http.client.HTTPConnection(*upstream, timeout=3))

        monkeypatch.setattr(relay, 'exchange', local_exchange)
        date = formatdate(time.time() + 60, usegmt=True)
        for status, values, expected in [
            (429, ['17'], '17'), (429, [date], date), (429, ['-1'], None), (429, [], None),
            (429, ['0'], '0'), (429, ['1', '2'], None), (429, ['86401'], None),
            (429, ['121'], None if method == 'GET' else '121'),
            (429, ['120'], '120'),
            (429, [formatdate(time.time() + 90000, usegmt=True)], None),
            (429, ['Sun, 31 Feb 2020 10:00:00 GMT'], None), (429, [date + ' junk'], None),
            (503, ['5'], '5'), (503, [], None), (503, ['1.5'], None),
            (500, ['17'], None), (None, [], None),
        ]:
            calls.clear()
            with contextlib.closing(http.client.HTTPConnection(*address, timeout=5)) as client:
                client.request(method, target, body, headers)
                response = client.getresponse()
                assert response.status == (status if status in (429, 503) else 502)
                assert response.headers.get_all('Retry-After') == ([expected] if expected else None)
                assert 'Set-Cookie' not in response.headers
                code = 'PROVIDER_RATE_LIMITED' if status == 429 else 'PROVIDER_UNAVAILABLE'
                assert json.loads(response.read()) == {'error': code}
                assert len(calls) == 1
                if method == 'POST':
                    assert calls[0] == body
