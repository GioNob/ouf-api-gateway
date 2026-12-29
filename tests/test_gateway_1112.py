"""Offline owner boundaries and generated APISIX handlers."""
from copy import deepcopy
from email.utils import formatdate, parsedate_to_datetime
import os
from pathlib import Path
import re

import pytest

from tests import test_codelist_exchange as ex
from tests.test_codelist_meaning_review import review
from tests.test_csv_release_routes import recovery
from tests.test_execute_delegation import Engine
from tests.test_release_family_open_data import handler
from tests.test_gateway_1109 import stop, csv, ask
from tools import source_api_adapter as adapter


@pytest.mark.parametrize('seconds,expected', [(172800, 172800), (2678400, 2678400), (2678401, 2678400), (2764800, 2678400)])
@pytest.mark.parametrize('date', [False, True])
def test_source_wait(monkeypatch, seconds, expected, date):
    monkeypatch.setattr(adapter.time, 'time', lambda: 1000)
    hint = formatdate(1000 + seconds, usegmt=True) if date else str(seconds)
    assert adapter._retry_after({'Retry-After': [hint]}) == expected


def test_date_and_garbage(review, monkeypatch):
    init = Engine.__init__

    def parse(value):
        try:
            return int(parsedate_to_datetime(value).timestamp())
        except ValueError:
            return None

    def setup(self, *args, **kwargs):
        init(self, *args, **kwargs)
        ngx = self.lua.globals()[b'ngx']
        ngx[b'parse_http_time'] = lambda s: parse(s.decode())

    monkeypatch.setattr(Engine, '__init__', setup)
    date = formatdate(8200, usegmt=True).encode()
    q, _ = stop()
    sent = csv.delegated(review['row-model-propose'], csv.REVIEW, q['body']['Arguments'], source=None)
    for hint, expected in [(date, b'7200'), (b'bad', b'5')]:
        engine, _ = recovery(review, status=503, delay=hint)
        assert (engine.status, engine.lua.globals()[b'ngx'][b'header'][b'Retry-After']) == (503, expected)
        s = dict(status=503, headers={'Retry-After': hint.decode()}, body=None)
        status, _, headers, *_ = ex.invoke(review, 'PROBE_SNAPSHOT', response=s)
        assert (status, headers[b'Retry-After']) == (503, expected)
        assert ask(sent, sent.owner_hook, b'', 503, hint.decode())[::2] == (503, expected)
        env, run = handler()
        env.ngx.time, env.ngx.parse_http_time = lambda: 1000, parse
        env.response.status = 503
        env.response.headers['Retry-After'] = hint.decode()
        run()
        assert (env.ngx.status, env.ngx.header['Retry-After']) == (503, expected.decode())


def test_ingestion_probe_contract():
    from tools import release_family_codelist as exchange
    root = os.getenv('OUF_ONBOARDING_CHECKOUT')
    if not root:
        pytest.skip('Ingestion sources required')
    tree = Path(os.getenv('OUF_INGESTION_CHECKOUT', Path(root).parent / 'wt-1005'))
    source, = (tree / 'src/main').rglob('CodelistExchange.java')
    limit = re.search(r'"PROBE_SNAPSHOT"\)\)\.put\("responseBytes",\s*(\d+)', source.read_text('utf8'))[1]
    for package, manifest in [(exchange.PACKAGE, exchange.MANIFEST), (exchange.PACKAGE_V2, exchange.MANIFEST_V2),
                              (exchange.PACKAGE_V3, exchange.MANIFEST_V3)]:
        contract, _ = exchange.load_exchange(package, manifest)
        assert contract['routes']['PROBE_SNAPSHOT']['responseBytes'] == int(limit)


def test_cursor(review):
    name = 'PROBE_SNAPSHOT'
    q, s = (deepcopy(ex.CASES[name][k]) for k in ('request', 'response'))
    for msg in (q, s):
        msg['body']['pin']['cursor'] = 'A'*4096
    assert ex.invoke(review, name, request=q, response=s)[0] == 200
    assert ex.select(review, q)['labels']['ouf-owner-response-limit'] == '65536'
    for size, expected in [(65536, 200), (65537, 503)]:
        raw = ex.wire(s['body']).ljust(size)
        assert ex.invoke(review, name, request=q, response=s, owner_raw=raw)[0] == expected


def test_upload_time(review):
    owner = os.getenv('OUF_ONBOARDING_CHECKOUT')
    if not owner:
        pytest.skip('Onboarding sources required')
    source, = Path(owner, 'src/main').rglob('ExcelTables.java')
    millis = re.search(r'run\(request,bytes,([0-9_]+)\)', source.read_text('utf8'))[1]
    for name in ('trusted-human-managed-file-upload', 'trusted-human-managed-file-actions-post', 'mcp-managed-file-upload'):
        assert review[name]['upstream']['timeout']['read'] * 1000 >= int(millis)


@pytest.mark.parametrize('checkout,source,pattern,names', [
    (1063, 'ManagedFilePickerPage', r'setReadTimeout\((\d+)\)', 'trusted-human-managed-file-picker'),
    (1063, 'RowCsvReadings', r'Duration.ofSeconds\((\d+)\)',
     'row-model-create row-model-propose row-model-read row-model-csv-evidence codelist-open codelist-propose'),
    (937, 'OwnerResponseFilter', r'ObjectSearchReceiptFilter\.PATH,\s*(\d+)', 'execute-urban-object-search'),
    (937, 'OwnerResponseFilter', r'ObjectSearchReceiptFilter\.RELATED_PATH,\s*(\d+)', 'mcp-related-search'),
    (937, 'OwnerResponseFilter', r'RuntimeLakeApi\.PATH,\s*(\d+)', 'r4a-udp-runtime-lake-write'),
    (927, 'ProposalCommandService', r'timeout=(\d+)',
     'semantic-proposal-create semantic-proposal-validate semantic-proposal-review'),
    (927, 'CandidateAdoptionService', r'timeout=(\d+)', 'mcp-semantic-discovery-adopt row-model-adopt'),
    (1005, 'OnboardingReadinessService', r'ExchangeDeadline\.after\(java\.time\.Duration\.ofSeconds\((\d+)\)', 'trusted-human-ingestion-onboarding-readiness'),
])
def test_owner_work(review, checkout, source, pattern, names):
    root = os.getenv('OUF_ONBOARDING_CHECKOUT')
    if not root:
        pytest.skip('Owner sources required')
    module = {1063: 'ONBOARDING', 937: 'UDP', 927: 'SEMANTIC', 1005: 'INGESTION'}[checkout]
    tree = Path(os.getenv(f'OUF_{module}_CHECKOUT', Path(root).parent / f'wt-{checkout}'))
    path, = (tree/'src/main').rglob(source+'.java')
    seconds = max(map(int, re.findall(pattern, path.read_text('utf8'))))
    if source == 'ManagedFilePickerPage':
        seconds /= 1000
    for name in names.split():
        read = review[name]['upstream']['timeout']['read']
        assert read >= seconds, name
        if source == 'OwnerResponseFilter':
            assert read == seconds + 5, name


@pytest.mark.parametrize('code', ['ROW_STALE_VERSION', 'ONB_COMMAND_KEY_CONFLICT'])
def test_row_conflict(review, code):
    q, _ = stop()
    doc = dict(code=code, detail='private')
    s = dict(status=409, headers={'Content-Type': 'application/json'}, body=doc)
    expected = (409, ex.wire(dict(code=code)))
    assert ex.invoke(review, 'PROPOSE', request=q, response=s)[:2] == expected
    sent = csv.delegated(review['row-model-propose'], csv.REVIEW, q['body']['Arguments'], source=None)
    assert ask(sent, sent.owner_hook, doc, 409)[:2] == expected


def test_source_and_workflow_budgets(tmp_path):
    import json
    from tools.gateway_release_bundle import generate
    owner = os.getenv('OUF_ONBOARDING_CHECKOUT')
    if not owner:
        pytest.skip('Onboarding sources required')
    def limit(name, pattern):
        source, = Path(owner, 'src/main').rglob(name + '.java')
        return int(re.search(pattern, source.read_text('utf8'))[1])
    generate(tmp_path, '1'*40, '.github/workflows/ci.yml', '11', include_source_api_conversation=True)
    rows = json.loads((tmp_path / 'bundle.json').read_bytes())['resources']
    reads = {r['id']: r['body'].get('upstream', {}).get('timeout', {}).get('read') for r in rows}
    fetch = limit('SourceApiTransport', r'source-api.timeout:PT(\d+)S') + limit(
        'SourceApiRecovery', r'TURN=Duration.ofSeconds\((\d+)\)')
    assert reads['mcp-source-api-prepare'] >= 2 * fetch * limit('SourceApiService', r'SCHEMA_ATTEMPTS = (\d+)')
    assert reads['mcp-source-api-collections-read'] >= fetch
    assert reads['mcp-source-api-registration-prepare'] >= fetch
    assert reads['trusted-human-semantic-review'] >= limit('WorkflowThsApi', r'OWNER_TIMEOUT=Duration.ofSeconds\((\d+)\)')
