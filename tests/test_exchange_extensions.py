"""Exercise negotiated variants and the actual generated Gateway boundaries offline."""
import base64
import hashlib
import json
from copy import deepcopy
from email.utils import formatdate, parsedate_to_datetime

import pytest
from jsonschema import Draft7Validator, Draft202012Validator

from tests import test_codelist_exchange as exchange, test_codelist_dual as dual_cases
from tests import test_codelist_triple as v3, test_csv_execution_gateway as csv
from tests import test_gateway_1158 as related, test_managed_upload as upload, test_row_model_gateway as gw
from tests.test_codelist_exchange import routes
from tests.test_codelist_dual import dual
from tests.test_csv_chat_projection import continuation
from tests.test_gateway_1058 import readers
from tests.test_codelist_meaning_review import review
from tests.test_gateway_1109 import stop
from tests.test_gateway_1158 import package
from tools.owner_timeouts import OWNER_READ_SECONDS, SEMANTIC_READ_SECONDS, read_seconds
from tools.release_family_read_operations_mcp import RELATED, arguments
from tools.retry_after import retry_seconds
from tools.shared_contracts import CONTRACTS, REGISTRY, discrepancies

PACK = CONTRACTS / 'ouf.exchange-extensions.v1'


def load(name):
    return json.loads((PACK / name).read_bytes())


VECTORS = load('vectors.json')
SCHEMA = load('extensions.schema.json')
PROFILES = load('deadlines.json')['profiles']


def cases(name):
    for kind in ('valid', 'invalid'):
        assert VECTORS[name][kind]
        for value in VECTORS[name][kind]:
            yield value, kind == 'valid'


def test_pins_and_links():
    assert not list(discrepancies())
    links = load('extends.json')
    assert set().union(*map(set, links.values())) == set(VECTORS) | {'privatePin'}
    for base in links:
        assert base in REGISTRY[base.split('/')[0]]['sha256']
    Draft202012Validator.check_schema(SCHEMA)


@pytest.mark.parametrize('name', VECTORS)
def test_vectors(name):
    validate = Draft202012Validator({'$defs': SCHEMA['$defs'], '$ref': '#/$defs/' + name})
    for doc, valid in cases(name):
        assert validate.is_valid(doc) == valid, doc


def test_generated_deadlines(package):
    # Compare against the delivery, independently of the compiler lookup and its aliases.
    expected = {}
    for p in PROFILES:
        owner, read, caller = (p[k + 'Seconds'] for k in ('owner', 'gateway', 'caller'))
        assert owner is None or 0 < owner < read
        assert caller is None or read < caller
        assert p['routes']
        for route in p['routes']:
            assert route not in expected
            expected[route] = read
    reminders = {'row-model-ingestion-quarantines', 'row-model-udp-lot-quarantine-onboarding'}
    assert reminders <= {route for p in PROFILES if (p['ownerSeconds'], p['gatewaySeconds'], p['callerSeconds'])
                         == (10, 15, 20) for route in p['routes']}
    assert expected == OWNER_READ_SECONDS
    assert SEMANTIC_READ_SECONDS == expected['mcp-semantic-search']
    assert read_seconds('r4a-mcp-object-search', 1) == expected['execute-urban-object-search']
    related.test_declared_owner_reads(package)
    by_id = {row['id']: row['body'] for row in package}
    if 'codelist-verify' in by_id:
        ordinary, exchange_route = (by_id[k] for k in ('row-model-codelist', 'codelist-verify'))
        assert ordinary['uri'] == exchange_route['uri'] == exchange.ROUTES['VERIFY']['path']
        assert ordinary['methods'] == exchange_route['methods'] == ['POST']
        assert ordinary['upstream']['timeout']['read'] == exchange_route['upstream']['timeout']['read']
        assert by_id['codelist-ready-verify']['methods'] == ['HEAD']
    for row in package:
        if row['id'] in expected:
            assert row['body']['upstream']['timeout']['read'] == expected[row['id']]


@pytest.mark.parametrize('fixture,source', [('routes', exchange), ('dual', dual_cases), ('readers', v3)])
@pytest.mark.parametrize('op', ['READ', 'MANDATE'])
def test_terminal(request, fixture, source, op):
    generated = request.getfixturevalue(fixture)
    name = 'PROBE_' + op
    response = source.CASES[name]['response']
    # Each frozen version has its own request and therefore its own commitment.
    for sample, valid in cases('terminal' + op):
        doc = dict(sample, requestHash=response['body']['requestHash'], generation=response['body']['generation'])
        status, raw, headers, *_ = exchange.invoke(generated, name, cases=source.CASES,
                                                  response=dict(response, body=doc))
        if valid:
            assert (status, raw) == (200, exchange.wire(doc))
        else:
            assert status == 503 and headers[b'Retry-After'] == b'5' and b'private' not in raw
    bound = dict(VECTORS['terminal' + op]['valid'][0], requestHash=response['body']['requestHash'],
                 generation=response['body']['generation'])
    for change in (dict(generation='urn:other'), dict(requestHash='sha256:' + '0'*64), dict(fence=2)):
        assert exchange.invoke(generated, name, cases=source.CASES,
                               response=dict(response, body=dict(bound, **change)))[0] == 503


def test_private_pin(readers):
    vectors = load('private-pin.json')
    doc = vectors['valid']
    schema = load('private-pin.schema.json')
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    validator.validate(doc)
    original = v3.CASES['PIN_CSV_MIXED']
    query = dict(original['request']['query'], practiceRef=doc['pin']['practiceRef'],
                 profileId=doc['pin']['unitProfileRef']['profileId'])

    def send(answer):
        return exchange.invoke(readers, 'PIN_CSV_MIXED', cases=v3.CASES,
                               request=dict(original['request'], query=query),
                               token={'tenant_id': doc['pin']['tenant']},
                               response=dict(original['response'], body=answer))[:2]

    assert send(doc) == (200, exchange.wire(doc))
    for mutation in vectors['invalid']:
        bad = deepcopy(doc)
        node = bad
        *parents, field = mutation['path'].split('.')
        for key in parents:
            node = node[key]
        node[field] = mutation['set']
        status, raw = send(bad)
        assert status >= 400 and b'fileHash' not in raw, mutation


def test_evidence(readers):
    plugins = readers['row-model-csv-evidence']['plugins']
    validator = Draft7Validator(plugins['request-validation']['body_schema'])
    for query, valid in cases('evidenceRequest'):
        assert validator.is_valid(query) == valid, query
    transparent(plugins)
    for doc in VECTORS['evidencePage']['valid']:
        width, = {len(c) for c in doc['columns'].values()}
        end = doc['offset'] + width
        assert doc['notRecords'] == sorted(set(doc['notRecords']))
        assert all(doc['offset'] <= i < end for i in doc['notRecords'])
        assert doc['nextOffset'] in (None, end)


def test_held(readers):
    response = v3.CASES['SUMMARY']['response']
    summary = response['body']
    pin = v3.CASES['PIN_CHAT']['response']['body']
    body = dict(summary, **continuation(pin, 'PASS', summary['revision'], summary['version']),
                receiptRef=summary['verifiedReceiptRef'])
    for value, valid in cases('heldRelations'):
        rows = dict(status='NONE', hasExcluded=False, hasIdenticalCopies=False, reasons=[], questions=[],
                    hasMoreQuestions=False, heldRelations=value)
        doc = dict(body, rowOutcome=rows)
        code, raw, *_ = exchange.invoke(readers, 'SUMMARY', cases=v3.CASES, response=dict(response, body=doc))
        assert (code == 200) == valid, value
        if valid:
            assert json.loads(raw)['rowOutcome'] == rows


def test_continuation():
    validator = Draft7Validator(arguments(RELATED, csv=True))
    for value, valid in cases('continuation'):
        args = dict(related.ORDINARY, continuation=value)
        assert validator.is_valid(args) == valid
        assert not validator.is_valid(dict(related.PUBLICATION, continuation=value))
        if valid:
            # Exercise the signed body and replacement of a spoofed incoming header.
            related.test_related_signed_arguments(args)


def test_upload():
    for item, valid in cases('upload'):
        file_id, key = item['fileId'], item['key']
        expected = 'upload:' + file_id
        if len(expected) > 128:
            expected = 'upload:sha256:' + hashlib.sha256(file_id.encode()).hexdigest()
        assert (len(file_id) <= 133 and key == expected) == valid
        # The gateway signs opaque keys, including legacy ones. Only MCP chooses the digest.
        headers = {'X-OUF-File-ID': file_id, 'Idempotency-Key': key}
        if len(file_id) > 133 or len(key) > 128:
            with pytest.raises(upload.Denied):
                upload.execute(headers)
        else:
            sent = upload.execute(headers)
            raw = sent.headers[b'x-ouf-managed-file-receipt'].split(b'.')[0]
            receipt = json.loads(base64.urlsafe_b64decode(raw + b'==='))
            assert (receipt['fileId'], receipt['idempotencyKey']) == (file_id, key)


def transparent(plugins):
    # No Gateway decoder here. The owner is responsible for validating the response body.
    assert not {'body-transformer', 'proxy-cache'} & plugins.keys()
    assert not {'body', 'status_code'} & plugins.get('response-rewrite', {}).keys()
    for hook in ('serverless-pre-function', 'serverless-post-function'):
        rules = plugins.get(hook, {})
        assert rules.get('phase') != 'body_filter'
        assert "require('resty.http')" not in str(rules)


def test_proxy_boundaries(readers):
    for key in ('mcp-managed-file-review-read', 'execute-urban-acquisition-read',
                'execute-ouf-ingestion-acquisition-read'):
        transparent(readers[key]['plugins'])
    for doc, valid in cases('publicResponse'):
        raw = exchange.wire(doc['body'])
        result = csv.search(readers)(doc['status'], raw)
        assert result == (b'{"code":"UDP_READ_NOT_AUTHORIZED"}' if doc['status'] == 403
                          and doc['body']['code'] == 'UDP_READ_NOT_AUTHORIZED' else b'')


def test_quarantine(package):
    for row in package:
        if row['id'] != 'lot-bulk-group':
            continue
        transparent(row['body']['plugins'])
        root = CONTRACTS / 'ouf.lot-bulk.v1'
        group = json.loads((root / 'vectors/csv.json').read_bytes())['groups'][0]['body']
        schema = json.loads((root / 'responses.schema.json').read_bytes())
        base = Draft202012Validator({'$defs': schema['$defs'], '$ref': '#/$defs/group'})
        for doc in VECTORS['quarantine']['valid']:
            base.validate({k: v for k, v in doc.items() if k != 'rejectionPolicy'})
            assert doc['itemsHash'] == group['itemsHash']
            rows = {e['item']['handoffId']: e['row'] for e in group['elements']}
            for refusal in doc['rejected']:
                assert rows.pop(refusal['handoffId']) == refusal['row']
            assert len(rows) == doc['received']


def test_wait(routes, monkeypatch):
    init = upload.Engine.__init__

    def setup(self, *args, **kwargs):
        init(self, *args, **kwargs)
        ngx = self.lua.globals()[b'ngx']

        def parse_time(value):
            try:
                return int(parsedate_to_datetime(value.decode()).timestamp())
            except ValueError:
                return None

        ngx[b'parse_http_time'] = parse_time

    monkeypatch.setattr(upload.Engine, '__init__', setup)
    ceiling = SCHEMA['$defs']['retrySeconds']['maximum']
    for value, valid in cases('retrySeconds'):
        hints = [str(value)]
        if isinstance(value, int):
            hints.append(formatdate(1000 + value, usegmt=True))
        for hint in hints:
            expected = value if valid else ceiling if isinstance(value, int) and value > ceiling else 0
            assert retry_seconds(hint, 1000) == expected
            response = dict(status=503, headers={'Retry-After': hint}, body=None)
            status, _, headers, *_ = exchange.invoke(routes, 'PROBE_MANDATE', response=response)
            assert (status, headers[b'Retry-After']) == (503, str(expected or 5).encode())


def test_correction(readers, review):
    from tools.csv_chat import meaning_targets
    from tools.release_family_row_model import STOP_RESPONSE

    targets = Draft202012Validator(meaning_targets())
    for doc, valid in cases('targetStopped'):
        assert Draft202012Validator(STOP_RESPONSE).is_valid(doc) == valid
        q, response = stop(doc['targetStop'] if valid else 'INCOMPATIBLE')
        reply = dict(doc, requestId=q['body']['Arguments']['commandKey'])
        status, raw, *_ = exchange.invoke(review, 'PROPOSE', request=q, response=dict(response, body=reply))
        assert (status == 200) == valid
        if valid:
            assert json.loads(raw) == reply
    response = v3.CASES['SUMMARY']['response']
    body = response['body']
    for doc, valid in cases('meaningTargets'):
        assert targets.is_valid(doc) == valid
        change = dict(doc, originRevision=body['revision'], originBasisHash=body['basisHash'][7:]) if valid else doc
        answer = dict(response, body=dict(body, meaningTargets=change))
        status, *_ = exchange.invoke(readers, 'SUMMARY', cases=v3.CASES, response=answer)
        assert (status == 200) == valid


@pytest.mark.parametrize('enabled', [False, True])
def test_reference_review_pending(tmp_path, enabled):
    gw.generate(tmp_path, *v3.v2.ARGS, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, include_row_model_exchange=True, codelist_v3=True,
                csv_reader_proofs=True, references=enabled)
    settings = {'iam.workloadClients.onboarding': 'client-o'}
    if enabled:
        settings['gateway.rowModel.referenceReceiptKeyEnv'] = 'OWNER'
    doors = gw.resolve_routes(tmp_path, v3.v2.ARGS, v2=True, exchange=True, overrides=settings)
    response = v3.CASES['SUMMARY']['response']
    for pending, valid in ((None, True), (True, enabled), (False, enabled), ('true', False), (1, False),
                           ({'ruleId': 'x'}, False)):
        body = dict(response['body']) if pending is None else dict(response['body'], referenceReviewPending=pending)
        status, *_ = exchange.invoke(doors, 'SUMMARY', cases=v3.CASES, response=dict(response, body=body))
        assert (status == 200) == valid, pending


def test_transport_extensions(routes):
    from tools import large_files
    from tools.release_family_codelist import load_exchange

    for size, valid in cases('snapshotProbeBytes'):
        raw = exchange.wire(exchange.CASES['PROBE_SNAPSHOT']['response']['body'])
        raw = raw.ljust(size) if size else b''
        code, *_ = exchange.invoke(routes, 'PROBE_SNAPSHOT', owner_raw=raw)
        assert (code == 200) == valid
    _, defs = load_exchange()
    source = defs['nativeCsv']['properties']['extractionProfile']['properties']['runtime']
    runtime = large_files.widen(source, large_files.MOST_ROWS)
    declared = runtime['properties']['execution']['properties']['maxRows']
    assert large_files.MOST == SCHEMA['$defs']['csvMaxRows']['maximum']
    for count, valid in cases('csvMaxRows'):
        assert Draft202012Validator(declared).is_valid(count) == (valid and count <= large_files.MOST_ROWS)
