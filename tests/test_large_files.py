"""CSV files above 10000 rows (--csv-max-rows): counts, lists of rows and the bodies that carry them."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from copy import deepcopy
from pathlib import Path

import pytest

from tests import test_codelist_ordinary as ordinary
from tests import test_codelist_triple as triple
from tests import test_csv_execution_gateway as execution
from tests import test_csv_reader_proofs_v2 as proofs
from tests import test_search_batch_v2 as search
from tests.test_csv_source_binding import reader_server
from tests.test_execute_apisix_live import source_bundle_options
from tests.test_execute_delegation import Denied
from tests.test_published_data import bundle
from tests.test_row_model_qualification import ci_package
from tools import analysis_batch_protocol as protocol
from tools import large_files

ROWS = 100_000
MOST = large_files.MOST
OPTIONS = dict(include_analysis_batch_start=True, include_row_model=True, include_row_model_v2=True,
               include_row_model_exchange=True, codelist_v3=True, csv_reader_proofs=True, column_meaning=True)
MIB = 1024 * 1024


def resources(**options):
    return {r['id']: r['body'] for r in json.loads(bundle(**options)['bundle.json'])['resources']}


@pytest.fixture(scope='module')
def releases():
    return resources(**OPTIONS), resources(**OPTIONS, csv_max_rows=ROWS)


def resolved(tmp_path_factory, **options):
    path = tmp_path_factory.mktemp('large')
    options = {**OPTIONS, **options}
    exchange = options['include_row_model_exchange']
    proofs.gw.generate(path, *triple.v2.ARGS, **options)
    return proofs.gw.resolve_routes(path, triple.v2.ARGS, v2=True, exchange=exchange, overrides={
        'iam.workloadClients.onboarding': 'client-o'} if exchange else None)


@pytest.fixture(scope='module')
def large(tmp_path_factory):
    return resolved(tmp_path_factory, csv_max_rows=ROWS)


@pytest.fixture(scope='module')
def usual(tmp_path_factory):
    return resolved(tmp_path_factory)


@pytest.fixture(scope='module')
def ordinary_door(tmp_path_factory):
    """Without the exchange these reads keep their own response guard."""
    alone = dict(include_row_model_exchange=False, codelist_v3=False)
    return [resolved(tmp_path_factory, **alone, **options) for options in (dict(csv_max_rows=ROWS), {})]


def test_option():
    assert bundle(**OPTIONS) == bundle(**OPTIONS, csv_max_rows=10_000)
    assert bundle() == bundle(csv_max_rows=10_000)
    for wrong in (9_999, large_files.MOST_ROWS + 1, MOST, True, '100000', None, 1e5):
        with pytest.raises(ValueError, match='csv_max_rows'):
            bundle(**OPTIONS, csv_max_rows=wrong)
    with pytest.raises(ValueError, match='include-row-model-v2'):
        bundle(csv_max_rows=ROWS)


def test_the_most_rows_of_the_option_cross_every_check(tmp_path_factory):
    """What the package admits must also fit its bodies, with the rest of the candidate at its usual size."""
    help_text = subprocess.run([sys.executable, '-B', '-m', 'tools.gateway_release_bundle', '--help'], text=True,
                               capture_output=True, check=True).stdout
    most = int(re.search(r'most rows of a CSV file, up to (\d+)', ' '.join(help_text.split()))[1])
    routes = resolved(tmp_path_factory, csv_max_rows=most)
    asset = dict(rowHashes=['sha256:' + '0' * 64] * most, rowGroups=['g' * 23] * most)
    room = 2 * MIB
    assert most == large_files.MOST_ROWS >= ROWS
    for action, copies in (('ingestion-mapping-compatibility', 1), ('udp-mapping-compatibility', 1),
                           ('udp-onboarding-install', 2)):
        limit = routes['row-model-' + action]['plugins']['client-control']['max_body_size']
        assert copies * len(json.dumps(asset, separators=(',', ':'))) + room <= limit, (action, most)
    doc = candidate(most, group='g' * 23)
    for action in ordinary.CHECKS:
        route = routes['row-model-' + action]
        token = dict(ordinary.workload(), tenant_id=doc['evidence']['model']['tenant'],
                     azp=route['labels']['ouf-onboarding-workload'], scope=route['labels']['ouf-capability'])
        assert json.loads(proofs.gw.mediate(route, token, doc, {}).body) == doc
    with pytest.raises(ValueError, match='csv_max_rows'):
        bundle(**OPTIONS, csv_max_rows=most + 1)


def test_only_the_candidates_have_a_larger_body(releases):
    before, after = releases
    assert before.keys() == after.keys()

    def limits(route):
        plugins = route['plugins']
        return (plugins.get('client-control', {}).get('max_body_size'),
                plugins.get('request-validation', {}).get('max_req_body_size'), route.get('labels', {}).get('ouf-owner-response-limit'))

    changed = {key: limits(after[key])[0] for key in after
               if 'plugins' in after[key] and limits(before[key]) != limits(after[key])}
    assert changed == {'row-model-ingestion-mapping-compatibility': 16 * MIB, 'row-model-udp-mapping-compatibility': 16 * MIB,
                       'codelist-check-i': 16 * MIB, 'codelist-check-u': 16 * MIB, 'row-model-udp-onboarding-install': 32 * MIB}
    for key, route in after.items():
        if 'plugins' in route:
            assert {k: v for k, v in before[key].items() if k != 'plugins'} == {k: v for k, v in route.items() if k != 'plugins'}


def test_every_count_of_rows_is_covered(releases):
    """What still stops at 10000 is not a number of rows."""
    leftovers = set()

    def visit(node, name=''):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ('maximum', 'maxItems', 'const') and type(value) is int and value == 10_000:
                    leftovers.add(name)
                visit(value, name if key in ('items', 'oneOf', 'anyOf', 'allOf') else key)
        elif isinstance(node, list):
            for value in node:
                visit(value, name)
        elif isinstance(node, str):
            for start in ('[==[', "decode('", 'decode([['):
                for part in node.split(start)[1:]:
                    if part.startswith('{') or part.startswith('['):
                        visit(json.JSONDecoder().raw_decode(part)[0], name)

    visit(releases[1])
    assert not {name for name in leftovers if name.endswith('Count') or name.startswith('row') or name == 'maxRows'} - {'observationCount'}
    assert 'minValues' in leftovers and 'observationCount' in leftovers


def column(rows):
    """A whole-number column of a file with these rows."""
    date = next(v for v in proofs.DATES if v['completeReader'] == 'INTEGER_V1')
    result = deepcopy(date['transportColumn'])
    result.update(nullCount=0, blankCount=0, nonNullCount=rows)
    for name in proofs.READER_PROOFS[proofs.V2]:
        result[name].update({counter: 0 for counter in result[name]})
        result[name].update({'validCount' if name == 'INTEGER_V1' else 'invalidCount': rows})
    return result


def proof(rows):
    return dict(proofs.VECTOR['transport'], rowCount=rows, columns=[column(rows)])


SIZES = [(10_001, True), (ROWS, True), (MOST, True), (MOST + 1, False)]


@pytest.mark.parametrize('rows,admitted', SIZES)
def test_search_of_meanings(large, usual, rows, admitted):
    args = proofs.search_request(dict(transportColumn=column(rows), cells=range(rows)))
    raw = json.dumps(search.RESPONSE).encode()
    # The listener has no option: it reads a count that Onboarding decided.
    if admitted:
        protocol.table_arguments(search.SEARCH, args, None, {}, column_meaning=True)
    else:
        with pytest.raises(protocol.Denied):
            protocol.table_arguments(search.SEARCH, args, None, {}, column_meaning=True)
    for routes, accepted in ((large, admitted), (usual, False)):
        route = routes['mcp-semantic-search-batch']
        valid = search.Draft202012Validator(search.schema(route)).is_valid(search.dispatch_body(search.schema(route), args))
        assert valid == accepted
        if valid:
            search.invoke(route, args, raw, 200)


@pytest.mark.parametrize('rows,admitted', SIZES)
@pytest.mark.parametrize('action,caller,document', [
    ('pin', 'semantic', proofs.pin_document), ('source', 'mcp', proofs.source_document)])
def test_answers_of_onboarding(ordinary_door, action, caller, document, rows, admitted):
    for routes, accepted in zip(ordinary_door, (admitted, False)):
        serve, _ = reader_server(routes, action, caller)
        serve(proofs.exchange.wire(document(proof(rows))), 200 if accepted and caller == 'semantic' else 502)


@pytest.mark.parametrize('rows,admitted', SIZES)
@pytest.mark.parametrize('name', ['PIN_CSV_MIXED', 'SOURCE_CHAT_MIXED'])
def test_answers_on_the_exchange(large, usual, name, rows, admitted):
    original = triple.CASES[name]
    bound = {key: original['response']['body']['readerProofs'][key] for key in ('fileHash', 'profileHash', 'unitProfileRef')} if name == 'PIN_CSV_MIXED' else {}
    case = proofs.restated(original, proofs.V2, dict(proof(rows), **bound))
    if name == 'SOURCE_CHAT_MIXED':
        case['response']['body']['source']['observed'] = dict(rowCount=rows)
    for routes, accepted in ((large, admitted), (usual, False)):
        assert (proofs.ask((routes, triple.CASES), name, case)[0] == 200) == (accepted and name == 'PIN_CSV_MIXED')


@pytest.mark.parametrize('rows,admitted', SIZES)
def test_receipt_of_the_published_file(large, usual, rows, admitted):
    receipt = dict(publicationRef=execution.SCOPE['bundleRef'], lotId=execution.LOT['lotId'], sequenceNo=1,
                   visibleHash=execution.digest(['visible', execution.digest('outcome')]), count=rows, heldRows=0, state='VISIBLE')
    data = json.dumps(receipt).encode()
    for routes, accepted in ((large, admitted), (usual, False)):
        assert execution.search(routes)(200, data) == (data if accepted else b'')


def candidate(rows, source=ordinary.CHECK, *, vocabulary=True, group='tutte le righe'):
    doc = deepcopy(source)
    if not vocabulary:
        del doc['evidence']['extensions'], doc['publication']['extensions']
        for leaves in (doc['mapping']['include'], doc['evidence']['model']['plan']['leaves']):
            for leaf in leaves:
                leaf.pop('codelist', None)
    doc['asset'].update(rowHashes=[f'sha256:{row:064x}' for row in range(rows)], rowGroups=[group] * rows)
    doc['evidence']['model']['source']['observed']['rowCount'] = rows
    # Onboarding writes here the usual limit, or the rows of a larger file.
    doc['publication']['extractionProfile']['runtime']['execution']['maxRows'] = max(10_000, rows)
    # The reference of the bundle carries the digest of the publication.
    publication = doc['publication']
    before = publication.pop('checksum')
    publication['checksum'] = ordinary.digest(publication)
    doc = json.loads(json.dumps(doc).replace(before, publication['checksum']))
    del doc['mapping']['bundleHash']
    doc['evidence']['bundleHash'] = doc['mapping']['bundleHash'] = ordinary.digest(doc['mapping'])
    return doc


@pytest.mark.parametrize('vocabulary', [False, True])
@pytest.mark.parametrize('rows,admitted', [(10_001, True), (ROWS, True), (ROWS + 1, False)])
def test_candidates(large, usual, rows, admitted, vocabulary):
    doc = candidate(rows, vocabulary=vocabulary)
    tenant = doc['evidence']['model']['tenant']

    def outcome(call):
        try:
            return json.loads(call().body)
        except Denied as denied:
            return str(denied)

    install = dict(eventId=proofs.gw.uid(), candidate=doc, asset=doc['asset'],
                   **{k: doc['mapping']['scope'][k] for k in ('tenant', 'sourceId', 'bundleRef')})
    attested = [dict(ordinary.CASES['CHECK_' + name]['response']['body'], bundleHash=doc['mapping']['bundleHash'])
                for name in ('I', 'U')]
    attested[0]['attestationRef'] = 'ingestion:' + ordinary.digest(doc)[7:]
    for item in attested:
        item['extensions'] = doc['evidence'].get('extensions')
        if not vocabulary:
            del item['extensions']
    with_proofs = dict(doc, evidence=dict(doc['evidence'], attestations=attested))
    install['candidate'] = with_proofs
    for routes, accepted in ((large, admitted), (usual, False)):
        for action in ordinary.CHECKS:
            route = routes['row-model-' + action]
            token = dict(ordinary.workload(), tenant_id=tenant, azp=route['labels']['ouf-onboarding-workload'],
                         scope=route['labels']['ouf-capability'])
            answer = outcome(lambda: proofs.gw.mediate(route, token, doc, {}))
            assert answer == doc if accepted else answer in ('400', '413'), (action, str(answer)[:200])
        answer = outcome(lambda: ordinary.send(routes, 'udp-onboarding-install', body=install, token=dict(tenant_id=tenant),
                                               extra={'Idempotency-Key': install['eventId']}))
        assert answer == install if accepted else answer in ('400', '413'), str(answer)[:200]


@pytest.mark.parametrize('rows,admitted', [(10_001, True), (ROWS, True), (ROWS + 1, False)])
def test_candidates_on_the_exchange(large, usual, rows, admitted):
    doc = candidate(rows, triple.CASES['CHECK_I']['request']['body'])
    for name in ('CHECK_I', 'CHECK_U'):
        case = deepcopy(triple.CASES[name])
        case['request']['body'] = doc
        case['response']['body']['bundleHash'] = doc['mapping']['bundleHash']
        if name == 'CHECK_I':
            case['response']['body']['attestationRef'] = 'ingestion:' + ordinary.digest(doc)[7:]
        for routes, accepted in ((large, admitted), (usual, False)):
            status = proofs.ask((routes, triple.CASES), name, case)[0]
            assert (status == case['response']['status']) == accepted and (accepted or status in (400, 413)), status


def test_large_candidates_through_apisix(large, tmp_path):
    """The real regular expressions, body buffering and mTLS client with 100000 rows."""
    from tests import test_codelist_exchange_live as live
    if os.environ.get('OUF_APISIX_LIVE_TEST') != '1':
        pytest.skip('requires Docker APISIX image')
    bench = live.Bench(tmp_path, large)
    try:
        with bench.apisix() as logs:
            for rows, expected in ((ROWS, None), (ROWS + 1, 400)):
                doc = candidate(rows, triple.CASES['CHECK_I']['request']['body'])
                for name in ('CHECK_I', 'CHECK_U'):
                    response = triple.CASES[name]['response']
                    answer = dict(response['body'], bundleHash=doc['mapping']['bundleHash'])
                    if name == 'CHECK_I':
                        answer['attestationRef'] = 'ingestion:' + ordinary.digest(doc)[7:]
                    start = time.monotonic()
                    status, body, calls = bench.exchange(name, cases=triple.CASES, body=doc, answer=answer)
                    print(name, rows, status, round(time.monotonic() - start, 2), 's')
                    if expected:
                        assert (status, body, calls) == (expected, b'', [])
                    else:
                        assert (status, body) == (response['status'], proofs.exchange.wire(answer)), logs()[-2000:]
                        assert [call['body'] for call in calls] == [proofs.exchange.wire(doc)]
    finally:
        bench.close()


@pytest.mark.parametrize('value,options', [('', []), (str(ROWS), ['--csv-max-rows', str(ROWS)]), ('9999', None), (str(large_files.MOST_ROWS + 1), None), ('tante', None)])
def test_ci_variable(tmp_path, value, options):
    result = ci_package(tmp_path, '446', signed='true', v2='true', csv_max_rows=value)
    assert (result.returncode == 0) == (options is not None), result.stderr
    if options is not None:
        manifest = json.loads((tmp_path / 'gateway-release-options.json').read_bytes())
        assert manifest['options'] == ['--include-analysis-batch-start', '--include-row-model',
                                       '--include-row-model-v2', *options]
        # The live gate rebuilds the same routes from the bundle alone.
        released = json.loads((tmp_path / 'gateway-release-bundle/bundle.json').read_bytes())
        probe = source_bundle_options(released, conversation=False, schema_change=False)
        assert probe['csv_max_rows'] == (ROWS if options else 10_000)


def test_ci_concurrency(tmp_path):
    result = ci_package(tmp_path, '446', signed='true', v2='true', csv_max_rows=str(ROWS), csv_concurrency='1')
    assert result.returncode == 0, result.stderr
    released = json.loads((tmp_path / 'gateway-release-bundle/bundle.json').read_bytes())
    assert source_bundle_options(released, conversation=False, schema_change=False)['csv_concurrency'] == 1


def test_listener_image_has_every_module(tmp_path):
    """The image copies files by name. Run the validation with those files alone."""
    root = Path(__file__).resolve().parents[1]
    copies = (root / 'deploy/authority/Dockerfile').read_text().replace('\\\n', ' ').splitlines()
    ignored = (root / 'deploy/authority/Dockerfile.dockerignore').read_text().splitlines()
    for line in copies:
        if not line.startswith('COPY '):
            continue
        *sources, target = line.split()[1:]
        for source in sources:
            assert '!' + source in ignored
            for path in root.glob(source):
                (tmp_path / target).mkdir(parents=True, exist_ok=True)
                shutil.copy(path, tmp_path / target)
    code = ("import json,sys; from tools import analysis_batch_protocol as p, analysis_batch_service; "
            "p.table_arguments('semantic.search.batch', json.load(sys.stdin), None, {}, column_meaning=True)")
    args = proofs.search_request(dict(transportColumn=column(ROWS), cells=range(ROWS)))
    result = subprocess.run([sys.executable, '-B', '-c', code], cwd=tmp_path, input=json.dumps(args), text=True,
                            capture_output=True)
    assert result.returncode == 0, result.stderr
