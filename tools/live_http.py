"""Private TLS listener. Only the Gateway client CA may authorize data traffic."""
import json
import os
import re
import socket
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from multiprocessing.connection import wait
from pathlib import Path

from tools.live_catalog import Service, check, reply
from tools.live_cache import ReadManager
from tools.semantic_provider_relay import request_deadline

CERTIFICATE = '/tls/server.pem'
PORT = 8443


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.respond(reply(code, {'error': 'INVALID_REQUEST'}))

    def respond(self, result):
        self.close_connection = True
        self.send_response_only(result.status)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.send_header('Content-Length', str(len(result.body)))
        for key, value in result.headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(result.body)

    def dispatch(self):
        if (len(self.path) > 3 * 2048 + len('/catalogs//fetch?uri=') + 32 or not self.path.isascii() or self.raw_requestline.split()[1].startswith(b'//')
                or any(k in self.headers for k in ('Transfer-Encoding', 'Content-Encoding', 'Expect',
                                                    'Authorization', 'Proxy-Authorization', 'Cookie'))):
            return self.send_error(400)
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) > 1 or (lengths and not re.fullmatch('[0-9]{1,6}', lengths[0])):
            return self.send_error(400)
        size = int(lengths[0]) if lengths else 0
        if size > 65536 or (self.command == 'GET' and size):
            return self.send_error(400)
        if self.command == 'GET' and self.path in ('/live', '/ready'):
            if self.path == '/ready':
                self.server.reads.sweep()
                with self.server.gate.transaction() as db:
                    db.execute('SELECT catalog FROM pause LIMIT 1')
            return self.respond(reply(200, {'status': 'OK'}))
        if not self.connection.getpeercert():
            return self.send_error(403)
        if self.command == 'POST':
            media = self.headers.get_all('Content-Type', [])
            if not size or len(media) != 1 or media[0].lower() not in (
                    'application/x-www-form-urlencoded', 'application/x-www-form-urlencoded; charset=utf-8'):
                return self.send_error(400)
        body = self.rfile.read(size)
        if len(body) != size:
            return self.send_error(400)
        self.respond(self.server.handle(self.command, self.path, body))

    do_GET = do_POST = dispatch


def serve(entries):
    # Linux abstract AF_UNIX, authenticated by a fresh process key. No TCP,
    # pathname, writable cache mount or persistent coordination state.
    with ReadManager(address='\0ouf-' + os.urandom(16).hex()) as manager:
        listen(Service(entries, '/state/admission.db', reads=manager.reads()), manager._process.sentinel)


def listen(service, coordinator):
    from socketserver import ForkingMixIn, TCPServer

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(CERTIFICATE, '/tls/server.key')
    context.load_verify_locations('/tls/gateway-ca.pem')
    context.verify_mode = ssl.CERT_OPTIONAL  # Only health may omit a verified peer.
    context.options |= ssl.OP_NO_TICKET
    context.num_tickets = 0

    class Server(ForkingMixIn, HTTPServer):
        max_children = 28  # child + manager thread per connection, pids-limit 64
        request_queue_size = 128
        server_bind = TCPServer.server_bind
        gate = service.gate
        reads = service.reads
        handle = service.handle

        def collect_children(self, *, blocking=False):
            # ForkingMixIn waits for *any* child at capacity, including the
            # manager. Reap only HTTP workers and keep monitoring during waits.
            while self.active_children:
                for pid in self.active_children.copy():
                    try:
                        exited, _ = os.waitpid(pid, os.WNOHANG)
                    except ChildProcessError:
                        exited = pid
                    self.active_children.discard(exited)
                if len(self.active_children) < (1 if blocking else self.max_children):
                    return
                if wait([coordinator], timeout=0.05):
                    return

        def service_actions(self):
            super().service_actions()
            # The sentinel remains readable even after another reaper consumed
            # the exit status. Only the fence may start a fresh generation.
            if wait([coordinator], timeout=0):
                raise RuntimeError('CATALOG_COORDINATOR_UNAVAILABLE')

        def finish_request(self, request, client_address):
            request.settimeout(5)
            with request_deadline(40), context.wrap_socket(request, server_side=True) as channel:
                Handler(channel, client_address, self)

        def handle_error(self, request, client_address):
            pass  # Never emit request targets, raw headers, or provider exceptions.

    with Server(('', PORT), Handler) as server:
        server.serve_forever()


def health(name):
    context = ssl.create_default_context(cafile=CERTIFICATE)
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    with socket.create_connection(('localhost', PORT), timeout=2) as raw:
        with context.wrap_socket(raw, server_hostname=name) as channel:
            channel.sendall(b'GET /ready HTTP/1.0\r\n\r\n')
            check(channel.makefile('rb').readline(100).startswith(b'HTTP/1.0 200 '))


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


if __name__ == '__main__':
    try:
        check(os.geteuid() != 0)
        with Path('/config/catalogs.json').open('rb') as stream:
            raw = stream.read(131073)
        check(len(raw) <= 131072)
        config = json.loads(raw, object_pairs_hook=unique)
        check(set(config) == {'tlsName', 'catalogs'})
        if sys.argv[1:] == ['health']:
            health(config['tlsName'])
        else:
            serve(config['catalogs'])
    except Exception:
        sys.exit('CATALOG_SERVICE_UNAVAILABLE')
