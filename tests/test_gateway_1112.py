"""Offline owner boundaries and generated APISIX handlers."""
from copy import deepcopy
from email.utils import formatdate, parsedate_to_datetime
import json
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
from tools import ths_inventory


@pytest.fixture(scope="module")
def budgets():
    recorded = ths_inventory.load()["budgets"]
    checkout = os.getenv("OUF_ONBOARDING_CHECKOUT")
    if checkout:
        owner = ths_inventory.sources(checkout, os.getenv("OUF_ONBOARDING_REVISION"))
        actual = ths_inventory.inventory(owner)["budgets"]
        assert actual == recorded
    return recorded


# The THS job verifies these offline values against each pinned checkout.
def owner_limit(module, name, pattern, recorded):
    checkout = os.getenv(f'OUF_{module}_CHECKOUT')
    if checkout:
        source, = Path(checkout, 'src/main').rglob(name + '.java')
        actual = max(map(int, re.findall(pattern, source.read_text('utf8'))))
        assert actual == recorded, name
    return recorded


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
    limit = 65536
    checkout = os.getenv('OUF_INGESTION_CHECKOUT')
    if checkout:
        # Ingestion enforces the shared contract with no local override.
        owner = json.loads((Path(checkout) / 'contracts/ouf.codelist-exchange.v1/routes.json').read_bytes())
        assert owner['routes']['PROBE_SNAPSHOT']['responseBytes'] == limit
    for package, manifest in [(exchange.PACKAGE, exchange.MANIFEST), (exchange.PACKAGE_V2, exchange.MANIFEST_V2),
                              (exchange.PACKAGE_V3, exchange.MANIFEST_V3)]:
        contract, _ = exchange.load_exchange(package, manifest)
        assert contract['routes']['PROBE_SNAPSHOT']['responseBytes'] == limit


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


def test_upload_time(review, budgets):
    millis = budgets['ExcelTables']
    for name in ('trusted-human-managed-file-upload', 'trusted-human-managed-file-actions-post', 'mcp-managed-file-upload'):
        assert review[name]['upstream']['timeout']['read'] * 1000 >= int(millis)


@pytest.mark.parametrize('module,source,pattern,limit,names', [
    ('ONBOARDING', 'ManagedFilePickerPage', None, None, 'trusted-human-managed-file-picker'),
    ('ONBOARDING', 'RowCsvReadings', None, None,
     'row-model-create row-model-propose row-model-read row-model-csv-evidence codelist-open codelist-propose'),
    ('UDP', 'OwnerResponseFilter', r'ObjectSearchReceiptFilter\.PATH,\s*(\d+)', 10, 'execute-urban-object-search'),
    ('UDP', 'OwnerResponseFilter', r'ObjectSearchReceiptFilter\.RELATED_PATH,\s*(\d+)', 10, 'mcp-related-search'),
    ('UDP', 'OwnerResponseFilter', r'RuntimeLakeApi\.PATH,\s*(\d+)', 30, 'r4a-udp-runtime-lake-write'),
    ('SEMANTIC', 'ProposalCommandService', r'timeout=(\d+)', 10,
     'semantic-proposal-create semantic-proposal-validate semantic-proposal-review'),
    ('SEMANTIC', 'CandidateAdoptionService', r'timeout=(\d+)', 10, 'mcp-semantic-discovery-adopt row-model-adopt'),
    ('INGESTION', 'OnboardingReadinessService', r'ExchangeDeadline\.after\(java\.time\.Duration\.ofSeconds\((\d+)\)',
     29, 'trusted-human-ingestion-onboarding-readiness'),
])
def test_owner_work(review, budgets, module, source, pattern, limit, names):
    seconds = budgets[source] if module == 'ONBOARDING' else owner_limit(module, source, pattern, limit)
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


def test_source_and_workflow_budgets(tmp_path, budgets):
    import json
    from tools.gateway_release_bundle import generate
    generate(tmp_path, '1'*40, '.github/workflows/ci.yml', '11', include_source_api_conversation=True)
    rows = json.loads((tmp_path / 'bundle.json').read_bytes())['resources']
    reads = {r['id']: r['body'].get('upstream', {}).get('timeout', {}).get('read') for r in rows}
    fetch = budgets['SourceApiTransport'] + budgets['SourceApiRecovery']
    assert reads['mcp-source-api-prepare'] >= 2 * fetch * budgets['SourceApiService']
    assert reads['mcp-source-api-collections-read'] >= fetch
    assert reads['mcp-source-api-registration-prepare'] >= fetch
    assert reads['trusted-human-semantic-review'] >= budgets['WorkflowThsApi']
