"""Synthetic OIDC issuer, TLS owner and mTLS caller inside the isolated APISIX network namespace."""
import base64
import http.client
import json
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

ROOT = Path(sys.argv[1])
PLAN = json.loads((ROOT / 'plan.json').read_bytes())
answer, seen = {}, []


class Issuer(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(PLAN['jwks'] if self.path == '/jwks' else PLAN['discovery']).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Owner(Issuer):
    def do_GET(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        seen.append([[name.lower(), value] for name, value in self.headers.items()])
        body = base64.b64decode(answer['body'])
        self.send_response(answer['status'])
        for name, value in answer['headers'].items():
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


def call(case):
    context = ssl.create_default_context(cafile=str(ROOT / 'ca.pem'))
    context.load_cert_chain(ROOT / (case['role'] + '.pem'))
    conn = http.client.HTTPSConnection(case['host'], 9443, context=context, timeout=10)
    try:
        conn.request(case['method'], case['target'], base64.b64decode(case['body']), case['headers'])
        with conn.getresponse() as response:
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        conn.close()


def main():
    Thread(target=ThreadingHTTPServer(('127.0.0.1', 8081), Issuer).serve_forever, daemon=True).start()
    owner = ThreadingHTTPServer(('127.0.0.1', 8443), Owner)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(ROOT / 'server.pem')
    owner.socket = context.wrap_socket(owner.socket, server_side=True)
    Thread(target=owner.serve_forever, daemon=True).start()
    results = []
    for index, case in enumerate(PLAN['cases']):
        answer.update(case['answer'])
        for _ in range(60 if index == 0 else 1):  # Only the first case waits for the cold start.
            seen.clear()
            try:
                status, headers, body = call(case)
            except (OSError, http.client.HTTPException) as exc:
                status, headers, body = 0, {}, repr(exc).encode()
            if status not in (0, 404):
                break
            time.sleep(1)
        results.append(dict(status=status, headers=headers, body=base64.b64encode(body).decode(), seen=list(seen)))
    print(json.dumps(results))


main()
