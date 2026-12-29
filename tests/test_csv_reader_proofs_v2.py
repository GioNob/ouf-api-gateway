"""Italian dates: proofs v2 beside v1 on the ordinary and the exchange door, with the generated Lua."""
import json
import os
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest

from tests import test_codelist_exchange as exchange
from tests import test_codelist_triple as triple
from tests import test_csv_discovery_gateway as draft
from tests import test_row_model_gateway as gw
from tests import test_search_batch_v2 as search
from tests.test_csv_discovery_gateway import routes, typed_routes
from tests.test_csv_source_binding import PIN_PRACTICE, reader_server
from tests.test_execute_delegation import Denied
from tools import analysis_batch_protocol as protocol
from tests.csv_chat_vectors import project_documents
from tools.mcp_dispatch_contract import READER_PROOFS

ROOT = Path(__file__).resolve().parents[1]
V1, V2, V3 = (f'ouf.csv-reader-proofs.v{version}' for version in (1, 2, 3))
UNKNOWN = 'ouf.csv-reader-proofs.unknown'
PACKAGE = ROOT / 'contracts' / V2
VECTOR = json.loads((PACKAGE / '01.json').read_bytes())
DATES = json.loads((PACKAGE / 'vectors/date.json').read_bytes())['vectors']
SLASH, DASH = 'DATE_DMY_V1', 'DATE_DMY_DASH_V1'
ITALIAN = (SLASH, DASH)
H = draft.v2.H
each_date = pytest.mark.parametrize('date', DATES, ids=[str(v['id']) for v in DATES])


def broken_columns(column):
    """Every way to contradict a valid column, with the values the contract forbids."""
    def change(path, value):
        bad = deepcopy(column)
        node = bad
        *parents, key = path
        for part in parents:
            node = node[part]
        if value is None:
            del node[key]
        else:
            node[key] = value
        return bad

    for reader in READER_PROOFS[V2]:
        valid = column[reader]['validCount']
        yield change((reader, 'invalidCount'), column[reader]['invalidCount'] + 1)
        yield change((reader, 'min'), '1999-10-22')
        yield change((reader,), None)
        for counter in READER_PROOFS[V2][reader]['counters']:
            yield change((reader, counter), valid + 1)
            yield change((reader, counter), None)
    yield change(('DATE_ISO_V1', 'ambiguousCount'), 0)
    yield change(('DATE_DMY_V2',), column[SLASH])
    n = column['nonNullCount']
    if n:
        # Two readers cannot both read every value.
        bad = deepcopy(column)
        for reader in ITALIAN:
            bad[reader].update(validCount=n, invalidCount=0, ambiguousCount=0)
        yield bad


def test_vectors_and_table():
    assert len(DATES) == 28
    published = json.loads((PACKAGE / 'impronte.json').read_bytes())['files']
    for name, expected in published.items():
        assert 'sha256:' + sha256((PACKAGE / name).read_bytes()).hexdigest() == expected, name
    # The only table of the module says exactly what the transport schemas say.
    assert list(READER_PROOFS) == [V1, V2, V3]
    for contract, readers in READER_PROOFS.items():
        schema = json.loads((ROOT / 'contracts' / contract / 'transport.schema.json').read_bytes())
        fields = schema['properties']['columns']['items']['properties']
        declared = {name: set(rule['properties']) - {'validCount', 'invalidCount'}
                    for name, rule in fields.items() if rule.get('type') == 'object'}
        assert declared == {name: set(reader['counters']) for name, reader in readers.items()}
    assert READER_PROOFS[V2].items() >= READER_PROOFS[V1].items()
    assert {name: reader['type'] for name, reader in READER_PROOFS[V2].items()} == {
        'INTEGER_V1': 'INTEGER', 'DATE_ISO_V1': 'DATE', SLASH: 'DATE', DASH: 'DATE'}


# Ordinary door.

def test_create(routes, typed_routes):
    _, cap, old, _ = draft.PRIVATE_CSV_CASES[0]
    route = typed_routes['row-model-create']
    for contract in READER_PROOFS:
        args = dict(old, readerProofsContract=contract)
        assert json.loads(draft.delegated(route, cap, args, source=None).body)['Arguments'] == args
        with pytest.raises(Denied):
            draft.delegated(routes[1]['row-model-create'], cap, args, source=None)
        with pytest.raises(Denied, match='400'):
            draft.delegated(route, cap, args, source=None, request_hash=H(old)[7:])
    for contract in (UNKNOWN, V2 + '\n', '', [V2]):
        with pytest.raises(Denied, match='400'):
            draft.delegated(route, cap, dict(old, readerProofsContract=contract), source=None)


def proof_of(date):
    # A column on its own: one header, as many rows as cells.
    return dict(VECTOR['transport'], rowCount=len(date['cells']), columns=[date['transportColumn']])


def source_document(proof):
    source = deepcopy(VECTOR['source'])
    header = [f'c{i}' for i in range(len(proof['columns']))]
    source['projection'].update(header=header, columns={
        name: dict(type='string', description=name, nullable=column['nullCount'] > 0)
        for name, column in zip(header, proof['columns'])})
    source['unitProfileRef'] = proof['unitProfileRef']
    source['observed'].update(fileHash=proof['fileHash'], rowCount=proof['rowCount'], columns={
        name: dict(nullCount=column['nullCount'], distinctCount=1, frequenciesHash=H(name))
        for name, column in zip(header, proof['columns'])})
    return dict(contract=proof['contract'], source=source, readerProofs=proof)


def pin_document(proof):
    return dict(tenant=draft.TENANT, sourceId=VECTOR['source']['sourceId'], practiceRef=PIN_PRACTICE, assetId=gw.uid(),
                version=1, state='ACTIVE', eligibleFrom='2026-01-01T00:00:00Z', classifications=[], sharedLists=[],
                points=[], contracts=['ouf.row-model.v2', 'ouf.mapping-bundle.v1', 'ouf.lot-outcome.v1'],
                generation='1', catalog=draft.CSV['catalog'], readerProofs=proof,
                typedColumns=dict(contract=proof['contract'], proofHash=exchange.digest(proof)),
                **{key: proof[key] for key in ('profileHash', 'fileHash', 'unitProfileRef')})


def declared(doc, contract, *places):
    """The same document with another contract in the given places."""
    doc = deepcopy(doc)
    for place in places:
        node = doc
        for part in place:
            node = node[part]
        node['contract'] = contract
    return doc


MARKS = {'pin': ('typedColumns',), 'source': ()}


@pytest.mark.parametrize('action,caller,document', [
    ('pin', 'semantic', pin_document), ('source', 'mcp', source_document)])
def test_responses(typed_routes, action, caller, document):
    serve, _ = reader_server(typed_routes, action, caller)

    def answer(doc, expected):
        serve(exchange.wire(doc), expected)

    for date in DATES:
        doc = document(proof_of(date))
        if action == 'source':
            answer(doc, 502)
            answer(project_documents({'typedColumns': {}}, deepcopy(doc))[1], 200)
        else:
            answer(doc, 200)
        for bad in broken_columns(date['transportColumn']):
            answer(document(dict(doc['readerProofs'], columns=[bad])), 502)
    v1 = json.loads((ROOT / 'contracts' / V1 / '01.json').read_bytes())['transport']
    for proof, other in ((v1, V2), (VECTOR['transport'], V1)):
        doc = document(proof)
        answer(doc, 502 if action == 'source' else 200)
        mark, inside = MARKS[action], ('readerProofs',)
        for places in ((mark,), (inside,), (mark, inside)):
            answer(declared(doc, other, *places), 502)


def test_search_pin(typed_routes):
    search, _ = reader_server(typed_routes, 'pin', 'semantic', search=True)
    scoped, _ = reader_server(typed_routes, 'pin', 'semantic')
    doc = pin_document(VECTOR['transport'])
    search(exchange.wire(doc), 200)
    scoped(exchange.wire(dict(doc, practiceRef=gw.uid())), 502)
    del doc['readerProofs'], doc['typedColumns']
    search(exchange.wire(doc), 200)
    scoped(exchange.wire(doc), 502)
    doc['unitProfileRef'] = dict(doc['unitProfileRef'], profileVersion=2)
    search(exchange.wire(doc), 502)


def test_compact_pin(typed_routes):
    serve, _ = reader_server(typed_routes, 'pin', 'mcp')
    doc = pin_document(VECTOR['transport'])
    serve(exchange.wire(doc), 502)
    doc, _ = project_documents(doc, source_document(VECTOR['transport']))
    serve(exchange.wire(doc), 200)
    doc['typedColumns']['contract'] = UNKNOWN
    serve(exchange.wire(doc), 502)


def assessment(date, **changes):
    reader, column = date['completeReader'], date['transportColumn']
    args, context = draft.reader_case()
    args['target'].update(ordinal=0, transform=dict(id=reader, version=1, args=dict(proofHash=H(proof_of(date)))))
    profile = dict(context['targetProfile'], ordinal=0, dataType=READER_PROOFS[V2][reader]['type'],
                   nonNullCount=column['nonNullCount'], invalidCount=0, **changes)
    return args, dict(context, targetProfile=profile, targetContextDigest=H(profile)[7:])


def test_assess(routes, typed_routes):
    key, name = 'row-model-discovery-assess', 'ouf.' + draft.ASSESS
    peers = draft.Peers()
    peers.settings.csv_reader_proofs = True
    peers.start(routes)
    readable = [date for date in DATES if date['completeReader']]
    assert {date['completeReader'] for date in readable} == set(READER_PROOFS[V2])
    for date in readable:
        args, context = assessment(date)
        sent = draft.delegated(typed_routes[key], name, args, context=context)
        assert json.loads(sent.body)['Arguments'] == args
        with pytest.raises(Denied):
            draft.delegated(routes[1][key], name, args, context=context)
        peers.expected_args, peers.expected_context = args, context
        peers.dispatch(draft.ASSESS, args, tableContext=context)
        # The reader decides the type, on the interactive route and in the worker.
        other = 'DATE' if context['targetProfile']['dataType'] == 'INTEGER' else 'INTEGER'
        profile = dict(context['targetProfile'], dataType=other)
        wrong = dict(context, targetProfile=profile, targetContextDigest=H(profile)[7:])
        with pytest.raises(Denied, match='400'):
            draft.delegated(typed_routes[key], name, args, context=wrong)
        assert peers.dispatch(draft.ASSESS, args, 400, tableContext=wrong)['code'] == 'CSV_READER_CONTEXT_MISMATCH'


def search_request(date=None):
    args = deepcopy(search.REQUEST)
    if date:
        column = date['transportColumn']
        args['rowCount'] = len(date['cells'])
        summary = args['intents'][0]['summary']
        summary.update(nullCount=column['nullCount'], distinctCount=0, readers={
            key: column[key] for key in ('blankCount', 'nonNullCount', *READER_PROOFS[V2])})
        args['intents'][1]['summary'].update(nullCount=0, distinctCount=0)
    return args


enabled, route = search.enabled, search.route


def test_search(route):
    raw = json.dumps(search.RESPONSE).encode()

    for date in DATES:
        args = search_request(date)
        protocol.table_arguments(search.SEARCH, args, None, {}, column_meaning=True)
        search.invoke(route, args, raw, 200)
        for bad in broken_columns(date['transportColumn']):
            readers = {key: value for key, value in bad.items() if key not in ('ordinal', 'nullCount', 'columnHash')}
            broken = deepcopy(args)
            broken['intents'][0]['summary']['readers'] = readers
            with pytest.raises(protocol.Denied):
                protocol.table_arguments(search.SEARCH, broken, None, {}, column_meaning=True)
            if search.Draft202012Validator(search.schema(route)).is_valid(
                    search.dispatch_body(search.schema(route), broken)):
                search.invoke(route, broken, b'', 400)


def test_search_answers(route):
    def answered(reader):
        return search.changed(search.RESPONSE, search.HIT + 'reader', reader)

    without = deepcopy(search.REQUEST)
    del without['intents'][0]['summary']['readers']
    for args, readers in ((search_request(DATES[0]), READER_PROOFS[V2]), (search.REQUEST, READER_PROOFS[V1]),
                          (without, READER_PROOFS[V1])):
        for reader in ('IDENTITY', *READER_PROOFS[V2]):
            doc = answered(reader)
            raw = json.dumps(doc).encode()
            if reader == 'IDENTITY' or reader in readers:
                protocol.batch_response(args, raw, 262144)
                search.invoke(route, args, raw, 200)
            else:
                # An Italian reader never answers a v1 column.
                with pytest.raises(protocol.Denied):
                    protocol.batch_response(args, raw, 262144)
                search.invoke(route, args, raw, 502)


@pytest.mark.skipif(os.getenv('OUF_APISIX_LIVE_TEST') != '1', reason='requires APISIX image')
def test_apisix_validator(tmp_path, typed_routes, route):
    """The schemas of the ordinary door, judged by the validator that APISIX runs."""
    from tests.test_apisix_lua_schema_parity import evaluate
    from tools.release_family_row_model import reader_response_schema

    _, cap, old, _ = draft.PRIVATE_CSV_CASES[0]
    schemas = {action: search.apisix_dialect(reader_response_schema(action), csv_local_key=True)
               for action in ('pin', 'source')}
    schemas['search'] = search.schema(route)
    schemas['create'] = search.schema(typed_routes['row-model-create'])['properties']['Arguments']
    cases = [('create', dict(old, readerProofsContract=contract), contract in READER_PROOFS, contract)
             for contract in (*READER_PROOFS, UNKNOWN)]
    v1 = json.loads((ROOT / 'contracts' / V1 / '01.json').read_bytes())['transport']
    for action, document in (('pin', pin_document), ('source', source_document)):
        for proof in (v1, *map(proof_of, DATES)):
            doc = document(proof)
            if action == 'source':
                cases.append((action, deepcopy(doc), False, 'private'))
                doc = project_documents({'typedColumns': {}}, doc)[1]
            cases.append((action, doc, True, 'valid'))
        for proof, other in ((v1, V2), (VECTOR['transport'], V1)):
            for places in ((MARKS[action],), (('readerProofs',),), (MARKS[action], ('readerProofs',))):
                cases.append((action, declared(document(proof), other, *places), False, 'contract'))
    for date in DATES:
        args = search_request(date)
        cases.append(('search', search.dispatch_body(search.schema(route), args), True, date['id']))
        for reader in ITALIAN:
            bad = deepcopy(args)
            del bad['intents'][0]['summary']['readers'][reader]
            cases.append(('search', search.dispatch_body(search.schema(route), bad), False, 'only one'))
    for (kind, _, expected, note), (_, verdict, error) in zip(cases, evaluate(tmp_path, schemas, cases), strict=True):
        assert (verdict == '1') == expected, (kind, note, error)


# Exchange door.

PROFILES = {'v1': {}, 'v2': dict(codelist_v2=True), 'v3': dict(codelist_v3=True),
            'v3 with every option': dict(codelist_v3=True, csv_local_key=True, csv_meaning_review=True)}
MIXED = ('OPEN_MIXED', 'PIN_CHAT_MIXED', 'PIN_CSV_MIXED', 'SOURCE_CHAT_MIXED', 'PROPOSE_MIXED')


def exchange_release(path, **options):
    gw.generate(path, *triple.v2.ARGS, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, include_row_model_exchange=True, **options)
    return gw.resolve_routes(path, triple.v2.ARGS, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


@pytest.fixture(scope='module', params=PROFILES)
def door(request, tmp_path_factory):
    """The exchange routes and the vectors of the newest profile that they accept."""
    options = PROFILES[request.param]
    cases = {'v1': exchange.CASES, 'v2': triple.v2.CASES}.get(request.param, triple.CASES)
    return exchange_release(tmp_path_factory.mktemp('door'), csv_reader_proofs=True, **options), cases


def restated(case, contract=V2, proof=None):
    """A typed exchange with another proof. Hashes are recomputed as the owners do."""
    case = deepcopy(case)
    body = case['response']['body']
    if proof is None and 'source' in body:
        body['contract'] = body['readerProofs']['contract'] = contract
        return case
    if proof is None and 'readerProofs' in body:
        proof = deepcopy(body['readerProofs'])
        for column in proof['columns']:
            for reader in ITALIAN:
                column[reader] = dict(validCount=0, invalidCount=column['nonNullCount'], ambiguousCount=0)
            if contract == V3:
                column['partial'] = False
        if contract == V3:
            proof['partialRule'] = dict(minReadablePerMille=990, minValues=100)
        proof['contract'] = contract
    if proof:
        body['readerProofs'] = proof
    if 'typedColumns' in body:
        body['typedColumns']['contract'] = contract
        if proof:
            body['typedColumns']['proofHash'] = exchange.digest(proof)
    if 'source' in body and 'readerProofs' in body:
        body['contract'] = contract
        header = [f'c{i}' for i in range(len(proof['columns']))]
        body['source']['projection'].update(header=header, columns={
            name: dict(type='string', nullable=column['nullCount'] > 0)
            for name, column in zip(header, proof['columns'])})
        body['source']['observed'] = dict(rowCount=proof['rowCount'], columns={
            name: dict(nullCount=column['nullCount'], distinctCount=0)
            for name, column in zip(header, proof['columns'])})
        if 'rowCount' in proof and all('ordinal' in c for c in proof['columns']):
            _, case['response']['body'] = project_documents({'typedColumns': {}}, deepcopy(body))
    sent = (case['request']['body'] or {}).get('Arguments')
    if sent:
        if 'readerProofsContract' in sent:
            sent['readerProofsContract'] = contract
        for item in sent.get('basis', {}).get('evidence', []):
            if item['id'] == 'csv-typed-v1':
                item['ref'] = contract
        case['request']['body']['RequestHash'] = exchange.digest(sent)[7:]
    return case


def ask(door, name, case):
    routes, cases = door
    return exchange.invoke(routes, name, request=case['request'], response=case['response'], cases=cases)


@pytest.mark.parametrize('name', MIXED)
def test_exchange_versions(door, name):
    original = door[1][name]
    for case in (original, restated(original), restated(original, V3)):
        status, body, *_ = ask(door, name, case)
        assert (status, body) == (case['response']['status'], exchange.wire(case['response']['body']))
    status, body, *_ = ask(door, name, restated(original, UNKNOWN))
    assert exchange.rejected(status, body)


def test_exchange_proposal_keeps_its_revision(door):
    """The typed marker binds the revision in every version."""
    for contract in READER_PROOFS:
        case = restated(door[1]['PROPOSE_MIXED'], contract)
        sent = case['request']['body']
        del sent['Arguments']['expectedRevision']
        sent['RequestHash'] = exchange.digest(sent['Arguments'])[7:]
        status, _, _, calls, _ = ask(door, 'PROPOSE_MIXED', case)
        assert status >= 400 and not calls


@each_date
def test_exchange_dates(door, date):
    for name in ('PIN_CSV_MIXED', 'SOURCE_CHAT_MIXED'):
        original = door[1][name]
        proof = dict(original['response']['body']['readerProofs'], contract=V2, rowCount=len(date['cells']),
                     columns=[date['transportColumn']])
        case = restated(original, proof=proof)
        assert ask(door, name, case)[:2] == (200, exchange.wire(case['response']['body']))


@pytest.mark.parametrize('name', ['PIN_CSV_MIXED', 'SOURCE_CHAT_MIXED'])
def test_exchange_refusals(door, name):
    original = door[1][name]
    v1 = original['response']['body']['readerProofs']
    date = DATES[8]
    for column in broken_columns(date['transportColumn']) if name == 'PIN_CSV_MIXED' else []:
        case = restated(original, proof=dict(v1, contract=V2, rowCount=len(date['cells']), columns=[column]))
        status, body, *_ = ask(door, name, case)
        assert exchange.rejected(status, body), column
    mark = MARKS['pin' if name.startswith('PIN') else 'source']
    for case, other in ((original, V2), (restated(original), V1)):
        for places in ((mark,), (('readerProofs',),), (mark, ('readerProofs',))):
            if name == 'SOURCE_CHAT_MIXED' and len(places) == 2:
                continue  # Both declarations change together, no counts distinguish v1 and v2.
            bad = deepcopy(case)
            body = bad['response']['body'] = declared(case['response']['body'], other, *places)
            if 'typedColumns' in body:
                body['typedColumns']['proofHash'] = exchange.digest(body['readerProofs'])
            status, answer, *_ = ask(door, name, bad)
            assert exchange.rejected(status, answer), places


def test_search_pin_with_dates(door):
    """The search of the meanings reads the pin before the practice has a scope."""
    routes, cases = door
    if cases is exchange.CASES:
        pytest.skip('only from the second profile')
    case = restated(cases['PIN_CSV_MIXED'])
    case['request']['query'] = {k: case['request']['query'][k] for k in ('profileId', 'profileVersion')}
    assert ask(door, 'PIN_CSV_MIXED', case)[0] == 200


@pytest.mark.parametrize('name', MIXED)
def test_exchange_without_the_release_option(tmp_path, name):
    routes = exchange_release(tmp_path, codelist_v3=True)
    door = routes, triple.CASES
    assert ask(door, name, triple.CASES[name])[0] == triple.CASES[name]['response']['status']
    status, body, *_ = ask(door, name, restated(triple.CASES[name]))
    assert exchange.rejected(status, body)
