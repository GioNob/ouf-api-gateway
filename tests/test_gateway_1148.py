"""Cross the generated private routes in fresh Lua VMs without network I/O."""
from copy import deepcopy
from email.utils import formatdate, parsedate_to_datetime
import io
import json

import pytest

from tests import test_codelist_exchange as ex, test_csv_discovery_gateway as csv
from tests.test_codelist_exchange import routes
from tests.test_codelist_dual import dual
from tests.test_codelist_triple import REFUSALS, triple
from tests.test_csv_version import ask
from tests.test_execute_delegation import Engine
from tools.owner_timeouts import OWNER_READ_SECONDS, align_owner_reads
from tools.retry_after import retry_seconds


@pytest.mark.parametrize('framing', [None, {b'Transfer-Encoding': b'chunked'}])
def test_reconcile_after_lost_proposal(triple, framing):
    saved = csv.PROPOSAL
    query = dict(operation='PROPOSE', analysisId=saved['analysisId'], batchId=saved['batchId'],
                 commandKey=saved['commandKey'], requestHash=csv.v2.H(['PROPOSE', saved]),
                 practiceRef=saved['practiceRef'])
    for _ in range(2):
        sent = csv.delegated(triple['row-model-reconcile'], csv.CSV_READ, query, maximum=2**21)
        raw = ex.wire(REFUSALS['negato']['body']).ljust(65536)
        stream = io.BytesIO(raw)
        answer = ask(sent, sent.owner_hook, raw, 403, framing=framing, reader=lambda n: stream.read(min(n, 919)))
        assert answer == (403, b'{"code":"ROW_DENIED"}', None)
    for invalid in ({b'Content-Length': b'65536', b'Transfer-Encoding': b'chunked'},
                    {b'Transfer-Encoding': b'gzip'}, {b'Content-Length': b'65535'}, {}):
        assert ask(sent, sent.owner_hook, raw, 403, '137', framing=invalid)[::2] == (503, b'137')
    chunks = iter([raw, (None, b'timeout')])
    for reader in (io.BytesIO(raw+b' ').read, lambda n: next(chunks)):
        assert ask(sent, sent.owner_hook, raw, 403, '137', framing={b'Transfer-Encoding': b'chunked'},
                   reader=reader)[::2] == (503, b'137')


@pytest.mark.parametrize('profile', ['routes', 'dual', 'triple'])
def test_owner_chain(request, profile):
    generated = request.getfixturevalue(profile)
    for route in ('row-model-pin', 'row-model-source', 'row-model-read', 'row-model-reconcile',
                  'row-model-propose', 'codelist-propose', 'codelist-pin-csv', 'codelist-source-chat',
                  'row-model-assess'):
        owner, mcp = (45, 55) if route == 'row-model-assess' else (30, 40)
        gateway = generated[route]['upstream']['timeout']['read']
        assert owner < gateway == OWNER_READ_SECONDS[route] == mcp - 5
        # A longer inherited timeout would let the caller expire first.
        upstream = dict(timeout=dict(connect=3, send=3, read=90))
        align_owner_reads([dict(kind='routes', id=route, body=dict(upstream=upstream))])
        assert upstream['timeout'] == dict(connect=3, send=3, read=gateway)


@pytest.mark.parametrize('status', [408, 425, 429])
def test_immediate_wait(triple, status):
    def slow(n):
        pytest.fail('owner body read after transient headers')
    s = dict(status=status, headers={'Retry-After': '137', 'Content-Type': 'application/json'}, body={})
    code, _, headers, *_ = ex.invoke(triple, 'PROPOSE', response=s, reader=slow)
    assert (code, headers[b'Retry-After']) == (503 if status == 408 else status, b'137')


@pytest.mark.parametrize('profile', ['routes', 'dual'])
@pytest.mark.parametrize('cause', ['significati', 'argomenti', 'prove-lettori', 'rifare-verifica'])
def test_older_proposal_refusals(request, profile, cause):
    s = deepcopy(REFUSALS[cause])
    s['body']['detail'] = 'private'
    status, body, *_ = ex.invoke(request.getfixturevalue(profile), 'PROPOSE', response=s)
    assert (status, body) == (s['status'], ex.wire(dict(code=s['body']['code'])))


def test_v1_matrix():
    assert ex.ROUTES['PROBE_SNAPSHOT']['responseBytes'] == 65536


@pytest.mark.parametrize('seconds', [7200, 2678400, 2764800])
def test_mandate_hint(routes, seconds, monkeypatch):
    init = Engine.__init__

    def setup(self, *args, **kwargs):
        init(self, *args, **kwargs)
        ngx = self.lua.globals()[b'ngx']
        ngx[b'parse_http_time'] = lambda v: int(parsedate_to_datetime(v.decode()).timestamp())

    monkeypatch.setattr(Engine, '__init__', setup)
    for hint in (str(seconds), formatdate(1000 + seconds, usegmt=True)):
        s = dict(status=503, headers={'Retry-After': hint}, body=None)
        status, _, headers, *_ = ex.invoke(routes, 'PROBE_MANDATE', response=s)
        expected = min(seconds, 2678400)
        assert (status, headers[b'Retry-After']) == (503, str(expected).encode())
        assert retry_seconds(hint, 1000) == expected


def test_v1_resume_after_interrupted_page(routes):
    page = deepcopy(ex.CASES['SNAPSHOT'])
    first = deepcopy(page['response'])
    cursor = 'A' * 4096
    first['body']['page'].update(next=cursor, hasMore=True, snapshotComplete=False)
    status, raw, *_ = ex.invoke(routes, 'SNAPSHOT', response=first)
    assert status == 200
    saved = json.loads(raw)['page']['next']
    for side in ('request', 'response'):
        page[side]['body']['cursor'] = saved
    assert ex.invoke(routes, 'SNAPSHOT', request=page['request'], response=page['response'], outage=True)[0] == 504
    probe = deepcopy(ex.CASES['PROBE_SNAPSHOT'])
    for side in ('request', 'response'):
        probe[side]['body']['pin']['cursor'] = saved
    for size, expected in [(65536, 200), (65537, 503)]:
        raw = ex.wire(probe['response']['body']).ljust(size)
        result = ex.invoke(routes, 'PROBE_SNAPSHOT', request=probe['request'],
                           response=probe['response'], owner_raw=raw)
        assert result[0] == expected
    assert ex.invoke(routes, 'SNAPSHOT', request=page['request'], response=page['response'])[0] == 200
