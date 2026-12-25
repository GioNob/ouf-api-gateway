"""A candidate of 100000 rows inside the production APISIX image, with one worker. The other requests keep their turn.

The checks give way to them (--csv-max-rows). The assertions compare waits of the same run, never seconds of a machine.
"""
import hashlib
import os
import socket
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from http.client import HTTPSConnection

import pytest

from tests import test_codelist_exchange_live as exchange
from tests import test_codelist_ordinary as ordinary
from tests import test_codelist_triple as triple
from tests import test_csv_reader_proofs_v2 as proofs
from tests import test_lot_bulk_live as bulk
from tests.test_codelist_exchange_live import der
from tests.test_large_files import ROWS, candidate, resolved
from tools.large_files import MOST_ROWS

pytestmark = pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX image')
CHECK, INSTALL = 'row-model-udp-mapping-compatibility', 'row-model-udp-onboarding-install'
# The longest wait of a small request, as a share of the time of the large one.
SHARE = 1 / 3


class Small(threading.Thread):
    """One small request after the other on its own connection. Unknown path: only the worker has to answer."""

    def __init__(self, address, host, authority, identity):
        super().__init__(daemon=True)
        self.context = ssl.create_default_context(cafile=authority)
        self.context.load_cert_chain(*identity)
        self.address, self.host, self.done, self.waits, self.failure = address, host, threading.Event(), [], None

    def run(self):
        try:
            with socket.create_connection(self.address, 10) as plain:
                with self.context.wrap_socket(plain, server_hostname=self.host) as secure:
                    secure.settimeout(60)
                    connection = HTTPSConnection(self.host)
                    connection.sock = secure
                    while not self.done.is_set():
                        start = time.monotonic()
                        connection.request('GET', '/small', headers={'Host': self.host})
                        reply = connection.getresponse()
                        reply.read()
                        assert reply.status == 404
                        self.waits.append(time.monotonic() - start)
                        time.sleep(0.005)
        except Exception as failure:  # shown by the test
            self.failure = failure

    def __enter__(self):
        self.start()
        time.sleep(0.5)
        self.waits.clear()
        self.begin = time.monotonic()
        return self

    def __exit__(self, *_):
        self.time = time.monotonic() - self.begin
        self.done.set()
        self.join(60)
        assert self.failure is None, self.failure
        self.waits.sort()


def container(port):
    running = subprocess.check_output(['docker', 'ps', '--format', '{{.ID}} {{.Ports}}'], text=True).splitlines()
    name, = (line.split()[0] for line in running if f':{port}->' in line)
    return name


def memory(port):
    """The largest resident size of the worker so far, in MiB."""
    name = container(port)
    peaks = subprocess.check_output(['docker', 'exec', name, 'sh', '-c', 'grep -h VmHWM /proc/[0-9]*/status'], text=True)
    return max(int(line.split()[1]) for line in peaks.splitlines()) // 1024


def watch(name, bench, host, calls):
    """Run the large requests together while the small ones go on."""
    results = [None] * len(calls)

    def one(number):
        try:
            results[number] = calls[number]()
        except Exception as failure:
            results[number] = failure, None

    before = memory(bench.address[1])
    with Small(bench.address, host, bench.ca.path, bench.identity_of_small) as small:
        threads = [threading.Thread(target=one, args=(number,)) for number in range(len(calls))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    print(f'{name}: large {small.time:.2f} s, small {len(small.waits)}, '
          f'longest {small.waits[-1]:.3f} s, 95% {small.waits[int(len(small.waits) * .95)]:.3f} s, '
          f'memory {before} -> {memory(bench.address[1])} MiB')
    return results, small


@pytest.fixture(scope='module')
def on_exchange(tmp_path_factory):
    bench = exchange.Bench(tmp_path_factory.mktemp('exchange'), resolved(tmp_path_factory, csv_max_rows=ROWS))
    bench.identity_of_small = bench.gateway
    yield bench
    bench.close()


@pytest.fixture(scope='module')
def on_ordinary(tmp_path_factory):
    routes = resolved(tmp_path_factory, csv_max_rows=MOST_ROWS, lot_bulk=True, include_source_api_conversation=True)
    bench = bulk.Bench(tmp_path_factory.mktemp('ordinary'), routes, extra=(CHECK, INSTALL))
    bench.identity_of_small = bench.gateway
    bench.onboarding = bench.ca.issue('onboarding.invalid')
    for name in (CHECK, INSTALL):
        route = bench.routes[name]
        route['plugins']['limit-count']['count'] = 1000
        route['labels']['ouf-onboarding-cert'] = hashlib.sha256(der(bench.onboarding[0])).hexdigest()
    yield bench
    bench.close()


def answer_of(name, doc):
    answer = dict(triple.CASES[name]['response']['body'], bundleHash=doc['mapping']['bundleHash'])
    if name == 'CHECK_I':
        answer['attestationRef'] = 'ingestion:' + ordinary.digest(doc)[7:]
    return answer


def test_exchange_check(on_exchange):
    """The answer is recomputed for each body: a value of the other request would close the check."""
    bench, source = on_exchange, triple.CASES['CHECK_I']['request']['body']
    docs = [candidate(ROWS, source, group=group) for group in ('uno', 'due')]
    answers = {hashlib.sha256(proofs.exchange.wire(doc)).digest(): answer_of('CHECK_I', doc) for doc in docs}

    class Recipient(exchange.Recipient):
        def reply(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            payload = proofs.exchange.wire(answers[hashlib.sha256(body).digest()])
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        do_POST = reply

    with bench.apisix() as logs:
        bench.service.RequestHandlerClass = Recipient
        for sent in (docs[:1], docs):
            results, small = watch(f'exchange x{len(sent)}', bench, 'exchange.invalid', [
                partial(bench.exchange, 'CHECK_I', cases=triple.CASES, body=doc) for doc in sent])
            assert [result[:2] for result in results] == [
                (200, proofs.exchange.wire(answers[hashlib.sha256(proofs.exchange.wire(doc)).digest()])) for doc in sent], logs()[-2000:]
            assert small.waits[-1] < small.time * SHARE
        assert 'runtime error' not in logs() and 'failed to call' not in logs()


def post(bench, name, raw, *, wait=60, **headers):
    route = bench.routes[name]
    token = bench.token(dict(scope=route['labels']['ouf-capability'], tenant_id=bench.tenant, sub='service-onboarding',
                             azp=route['labels']['ouf-onboarding-workload']))
    lines = [f'POST {route["uri"]} HTTP/1.1', f'Host: {bulk.HOST}', 'Content-Type: application/json',
             f'Content-Length: {len(raw)}', f'Authorization: Bearer {token}', *(f'{k}: {v}' for k, v in headers.items())]
    with bench.connection(bench.onboarding) as secure:
        secure.settimeout(wait)
        secure.sendall('\r\n'.join(lines).encode() + b'\r\n\r\n')
        secure.sendall(raw)
        return bench.answer(secure)


def installation(doc):
    attested = [dict(ordinary.CASES['CHECK_' + name]['response']['body'], bundleHash=doc['mapping']['bundleHash'],
                     extensions=doc['evidence']['extensions']) for name in ('I', 'U')]
    attested[0]['attestationRef'] = 'ingestion:' + ordinary.digest(doc)[7:]
    return dict(eventId=proofs.gw.uid(), candidate=dict(doc, evidence=dict(doc['evidence'], attestations=attested)),
                asset=doc['asset'], **{k: doc['mapping']['scope'][k] for k in ('tenant', 'sourceId', 'bundleRef')})


@pytest.mark.parametrize('name', [CHECK, INSTALL])
def test_ordinary_check(on_ordinary, name):
    bench, doc = on_ordinary, candidate(ROWS)
    bench.tenant = doc['evidence']['model']['tenant']
    body = installation(doc) if name == INSTALL else doc
    raw = proofs.exchange.wire(body)
    headers = {'Idempotency-Key': body['eventId']} if name == INSTALL else {}
    bench.service.answer = 200, {'Content-Type': 'application/json'}, b'{}'
    with bench.apisix() as logs:
        for times in (1, 2):
            before = len(bench.service.calls)
            results, small = watch(f'{name} x{times}', bench, bulk.HOST, [partial(post, bench, name, raw, **headers)] * times)
            assert [result[:2] for result in results] == [(200, b'{}')] * times, (results, logs()[-2000:])
            assert {call['digest'].digest() for call in bench.service.calls[before:]} == {hashlib.sha256(raw).digest()}
            assert small.waits[-1] < small.time * SHARE
        assert 'runtime error' not in logs() and 'failed to call' not in logs()


def test_requests_do_not_mix(on_ordinary):
    """Together: a good one, one with a wrong hash, one whose sender leaves halfway, one whose recipient is late."""
    bench = on_ordinary
    docs = {group: candidate(ROWS, group=group) for group in ('buono', 'sbagliato', 'interrotto', 'lento')}
    docs['sbagliato']['mapping']['bundleHash'] = docs['sbagliato']['evidence']['bundleHash'] = docs['buono']['mapping']['bundleHash']
    docs['sbagliato']['publication']['checksum'] = 'sha256:' + '0' * 64
    bench.tenant = docs['buono']['evidence']['model']['tenant']
    raws = {name: proofs.exchange.wire(doc) for name, doc in docs.items()}
    digests = {hashlib.sha256(raw).digest(): name for name, raw in raws.items()}

    class Owner(bulk.Owner):
        def reply(self):
            body = self.rfile.read(int(self.headers['Content-Length']))
            name = digests[hashlib.sha256(body).digest()]
            arrived.append(name)
            if name == 'lento':
                time.sleep(4)
            self.send_response(200)
            self.send_header('Content-Length', str(len(name)))
            self.end_headers()
            self.wfile.write(name.encode())

        do_POST = reply

    def leaves():
        with pytest.raises(TimeoutError):
            post(bench, CHECK, raws['interrotto'], wait=1)
        return 'left', None

    route, owner = bench.routes[CHECK], bench.service.RequestHandlerClass
    usual, route['upstream']['timeout'] = route['upstream']['timeout'], dict(connect=3, send=3, read=2)
    bench.service.RequestHandlerClass = Owner
    try:
        with bench.apisix() as logs:
            for _ in range(2):
                arrived = []
                results, small = watch('mixed', bench, bulk.HOST, [
                    partial(post, bench, CHECK, raws['buono']), partial(post, bench, CHECK, raws['sbagliato']), leaves,
                    partial(post, bench, CHECK, raws['lento'])])
                assert [result[0] for result in results] == [200, 409, 'left', 504], (results, logs()[-2000:])
                assert results[0][1] == b'buono' and 'sbagliato' not in arrived
                assert small.waits[-1] < small.time * SHARE
            assert 'runtime error' not in logs() and 'failed to call' not in logs()
    finally:
        route['upstream']['timeout'], bench.service.RequestHandlerClass = usual, owner


@pytest.mark.parametrize('route', [CHECK, INSTALL])
def test_eight_at_once(on_ordinary, monkeypatch, route):
    bench = on_ordinary
    arguments = bench.arguments
    monkeypatch.setattr(bench, 'arguments', lambda: ['--memory-swap', '768m', *arguments(workers=1)])
    doc = candidate(MOST_ROWS)
    bench.tenant = doc['evidence']['model']['tenant']
    body = installation(doc) if route == INSTALL else doc
    raw = proofs.exchange.wire(body)
    bench.service.answer = 200, {'Content-Type': 'application/json'}, b'{}'
    start = threading.Barrier(8, timeout=30)
    together = threading.Barrier(2, timeout=10)
    probe = threading.Event()

    class Owner(bulk.Owner):
        def do_POST(self):
            if probe.is_set():
                # Neither response may finish until both follow-up requests have acquired a slot.
                together.wait()
            self.reply()

    def send(_):
        data, headers = raw, {}
        if route == INSTALL:
            event = proofs.gw.uid()
            data = raw.replace(body['eventId'].encode(), event.encode())
            headers['Idempotency-Key'] = event
        start.wait()
        return post(bench, route, data, wait=120, **headers)

    def worker():
        top = subprocess.check_output(['docker', 'top', name, '-eo', 'pid,args'], text=True)
        pid, = (line.split()[0] for line in top.splitlines() if 'nginx: worker process' in line)
        return pid

    monkeypatch.setattr(bench.service, 'RequestHandlerClass', Owner)
    with bench.apisix() as logs, ThreadPoolExecutor(max_workers=8) as pool:
        name = container(bench.address[1])
        original = worker()
        results = list(pool.map(send, range(8)))
        assert worker() == original
        assert sum(status == 200 for status, _, _ in results) >= 2, logs()[-2000:]
        for status, _, headers in results:
            assert status in (200, 503), logs()[-2000:]
            if status == 503:
                assert {k.lower(): v for k, v in headers.items()}['retry-after'] == '5'
        probe.set()
        small = proofs.exchange.wire(candidate(1))
        assert [r[0] for r in pool.map(partial(post, bench, CHECK), [small, small])] == [200, 200]
        assert worker() == original and not together.broken
        assert 'runtime error' not in logs() and 'failed to call' not in logs()
