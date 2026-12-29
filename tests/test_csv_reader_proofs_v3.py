"""Columns with a few unreadable cells: proofs v3 on the ordinary and the exchange door, with the generated Lua."""
import json
import os
import random
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest

from tests import test_csv_discovery_gateway as draft
from tests import test_csv_reader_proofs_v2 as italian
from tests import test_search_batch_v2 as search
from tests.test_csv_discovery_gateway import routes, typed_routes
from tests.test_csv_reader_proofs_v2 import V1, V2, V3, door
from tests.test_csv_source_binding import reader_server
from tests.test_execute_delegation import Denied
from tools import analysis_batch_protocol as protocol
from tools.mcp_dispatch_contract import PARTIAL_PROOFS, READER_PROOFS

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / 'contracts' / V3
TRANSPORT = json.loads((PACKAGE / 'vectors/01-transport.json').read_bytes())
OLDER = json.loads((PACKAGE / 'vectors/v2-01.json').read_bytes())['transport']
SHARED = json.loads((PACKAGE / 'vectors/partial.json').read_bytes())
VECTORS = SHARED['vectors']
H = draft.v2.H
enabled, route = search.enabled, search.route


def proof_of(vector):
    # A column on its own: one header, as many rows as cells.
    return dict({key: SHARED[key] for key in ('contract', 'fileHash', 'profileHash', 'unitProfileRef')},
                rowCount=sum(times for _, times in vector['runs']), partialRule=vector['partialRule'],
                columns=[vector['transportColumn']])


def negatives():
    """The shared refusals of the transport. The Gateway judges the form, whoever counts the cells judges the rest."""
    for case in SHARED['negative']:
        if case['document'] == 'proofs':
            continue
        doc = deepcopy(OLDER if case['document'] == 'v2-transport' else TRANSPORT)
        for change in case['change']:
            *parents, key = change['path']
            node = doc
            for part in parents:
                node = node[part]
            if 'value' in change:
                node[key] = change['value']
            else:
                del node[key]
        yield case['id'], doc, case['rejectedBy'] == 'CELLS'


NEGATIVES = list(negatives())


def test_vectors_and_table():
    assert len(VECTORS) == 78 and len(SHARED['negative']) == 39
    assert {accepted for _, _, accepted in NEGATIVES} == {True, False}
    published = json.loads((PACKAGE / 'impronte.json').read_bytes())['files']
    for name, expected in published.items():
        assert 'sha256:' + sha256((PACKAGE / name).read_bytes()).hexdigest() == expected, name
    for vector in VECTORS:
        assert H(proof_of(vector)) == vector['proofHash'], vector['id']
    # Same readers as v2. The table marks the contracts whose columns declare `partial`.
    assert READER_PROOFS[V3] == READER_PROOFS[V2]
    for contract in READER_PROOFS:
        schema = json.loads((ROOT / 'contracts' / contract / 'transport.schema.json').read_bytes())
        column = schema['properties']['columns']['items']
        assert ('partial' in column['required']) == ('partialRule' in schema['required']) == (contract in PARTIAL_PROOFS)


# Ordinary door.

@pytest.mark.parametrize('action,caller,document', [
    ('pin', 'semantic', italian.pin_document), ('source', 'mcp', italian.source_document)])
def test_responses(typed_routes, action, caller, document):
    serve, _ = reader_server(typed_routes, action, caller)

    def answer(doc, expected):
        serve(italian.exchange.wire(doc), expected)

    for proof in (TRANSPORT, OLDER, *map(proof_of, VECTORS)):
        doc = document(proof)
        if action == 'source':
            answer(doc, 502)
            doc = italian.project_documents({'typedColumns': {}}, doc)[1]
        answer(doc, 200)
    for _, proof, accepted in NEGATIVES:
        answer(document(proof), 200 if accepted and action == 'pin' else 502)
    for bad in italian.broken_columns(TRANSPORT['columns'][2]):
        answer(document(dict(TRANSPORT, columns=[*TRANSPORT['columns'][:2], bad, *TRANSPORT['columns'][3:]])), 502)
    mark, inside = italian.MARKS[action], ('readerProofs',)
    for proof, others in ((TRANSPORT, (V1, V2)), (OLDER, (V1, V3))):
        for other in others:
            for places in ((mark,), (inside,), (mark, inside)):
                answer(italian.declared(document(proof), other, *places), 502)


def generated_proofs():
    rng = random.Random(775)
    for i in rng.sample(range(len(TRANSPORT['columns'])), 3):
        proof = deepcopy(TRANSPORT)
        del proof['columns'][i]['ordinal']
        yield proof


def test_generated_proofs(typed_routes):
    serve, _ = reader_server(typed_routes, 'source', 'mcp')
    for proof in generated_proofs():
        serve(italian.exchange.wire(italian.source_document(proof)), 502)


def test_compact_pin(typed_routes):
    serve, _ = reader_server(typed_routes, 'pin', 'mcp')
    doc = italian.pin_document(TRANSPORT)
    serve(italian.exchange.wire(doc), 502)
    doc, _ = italian.project_documents(doc, italian.source_document(TRANSPORT))
    serve(italian.exchange.wire(doc), 200)


def assessment(vector, invalid=None):
    reader, column = vector['reader'], vector['transportColumn']
    args, context = draft.reader_case()
    args['target'].update(ordinal=0, transform=dict(id=reader, version=1, args=dict(proofHash=vector['proofHash'])))
    profile = dict(context['targetProfile'], ordinal=0, dataType=READER_PROOFS[V3][reader]['type'],
                   nonNullCount=column['nonNullCount'],
                   invalidCount=column[reader]['invalidCount'] if invalid is None else invalid)
    return args, dict(context, targetProfile=profile, targetContextDigest=H(profile)[7:])


def test_assess(routes, typed_routes):
    key, name = 'row-model-discovery-assess', 'ouf.' + draft.ASSESS
    peers = draft.Peers()
    peers.settings.csv_reader_proofs = True
    peers.start(routes)
    readable = [vector for vector in VECTORS if vector['reader']]
    assert {vector['reader'] for vector in readable if vector['partial']} == set(READER_PROOFS[V3])
    for vector in readable:
        args, context = assessment(vector)
        assert (context['targetProfile']['invalidCount'] > 0) == vector['partial']
        sent = draft.delegated(typed_routes[key], name, args, context=context)
        assert json.loads(sent.body)['TableContext'] == context
        with pytest.raises(Denied):
            draft.delegated(routes[1][key], name, args, context=context)
        peers.expected_args, peers.expected_context = args, context
        peers.dispatch(draft.ASSESS, args, tableContext=context)
    sent, n = len(peers.sent), readable[0]['transportColumn']['nonNullCount']
    # At least one value must be readable. How many is the rule of the practice, which Semantic reads in the proof.
    for invalid in (n, n + 1, -1):
        args, context = assessment(readable[0], invalid)
        with pytest.raises(Denied, match='400'):
            draft.delegated(typed_routes[key], name, args, context=context)
        peers.dispatch(draft.ASSESS, args, 400, tableContext=context)
    assert len(peers.sent) == sent


def search_request(vector):
    args = deepcopy(search.REQUEST)
    column = vector['transportColumn']
    args['rowCount'] = sum(times for _, times in vector['runs'])
    args['intents'][0]['summary'].update(nullCount=column['nullCount'], distinctCount=0, readers={
        key: column[key] for key in ('blankCount', 'nonNullCount', 'partial', *READER_PROOFS[V3])})
    args['intents'][1]['summary'].update(nullCount=0, distinctCount=0)
    return args


def changed_readers(args, **changes):
    args = deepcopy(args)
    readers = args['intents'][0]['summary']['readers']
    for key, value in changes.items():
        if value is ...:
            readers.pop(key, None)
        else:
            readers[key] = value
    return args


def refused_searches():
    valid = search_request(VECTORS[0])
    for value in (None, 0, 1, 'true', {}, []):
        yield changed_readers(valid, partial=value)
    yield changed_readers(valid, partialRule=VECTORS[0]['partialRule'])
    # The readers of v1 never carry the field, nor does a summary without readers.
    v1 = changed_readers(search.REQUEST, partial=False)
    assert protocol.reader_contract(search.REQUEST['intents'][0]['summary']['readers']) == V1
    yield v1
    yield changed_readers(valid, **dict.fromkeys(italian.ITALIAN, ...))
    outside = deepcopy(valid)
    outside['intents'][0]['summary']['partial'] = True
    yield outside


def test_search(route):
    raw = json.dumps(search.RESPONSE).encode()
    for vector in VECTORS:
        args = search_request(vector)
        assert protocol.reader_contract(args['intents'][0]['summary']['readers']) == V3
        protocol.table_arguments(search.SEARCH, args, None, {}, column_meaning=True)
        search.invoke(route, args, raw, 200)
    # Without the field the same readers are those of v2.
    older = changed_readers(search_request(VECTORS[0]), partial=...)
    assert protocol.reader_contract(older['intents'][0]['summary']['readers']) == V2
    protocol.table_arguments(search.SEARCH, older, None, {}, column_meaning=True)
    search.invoke(route, older, raw, 200)
    validator = search.Draft202012Validator(search.schema(route))
    for bad in refused_searches():
        with pytest.raises(protocol.Denied):
            protocol.table_arguments(search.SEARCH, bad, None, {}, column_meaning=True)
        assert not validator.is_valid(search.dispatch_body(search.schema(route), bad))
    column = VECTORS[0]['transportColumn']
    for bad in italian.broken_columns(column):
        broken = search_request(dict(VECTORS[0], transportColumn=column))
        broken['intents'][0]['summary']['readers'] = {
            key: value for key, value in bad.items() if key not in ('ordinal', 'nullCount', 'columnHash')}
        with pytest.raises(protocol.Denied):
            protocol.table_arguments(search.SEARCH, broken, None, {}, column_meaning=True)
        if validator.is_valid(search.dispatch_body(search.schema(route), broken)):
            search.invoke(route, broken, b'', 400)


def test_search_answers(route):
    args = search_request(VECTORS[0])
    for reader in ('IDENTITY', *READER_PROOFS[V3]):
        raw = json.dumps(search.changed(search.RESPONSE, search.HIT + 'reader', reader)).encode()
        protocol.batch_response(args, raw, 262144)
        search.invoke(route, args, raw, 200)


def test_guard_tells_the_versions_apart():
    """The Lua table picks the contract by itself, without the schema in front of it."""
    from tests.test_execute_delegation import Engine, workload
    from tools.csv_lua import lua_source

    lua = Engine(workload()).lua
    source = lua_source('search_batch_v2.lua', csv=True, csv_reader_proofs=True)
    first = source.index('-- Proof contract -> reader')
    contract = lua.execute((source[first:source.index('local function counts(s)')] + 'return reader_contract').encode())

    def named(readers):
        table = lua.table_from({key.encode(): lua.table() if isinstance(value, dict) else value
                                for key, value in readers.items()})
        found = contract(table)
        return found and found.decode()

    v3 = search_request(VECTORS[0])['intents'][0]['summary']['readers']
    v2 = {key: value for key, value in v3.items() if key != 'partial'}
    v1 = {key: value for key, value in v2.items() if key not in italian.ITALIAN}
    for readers, expected in ((v1, V1), (v2, V2), (v3, V3), (dict(v3, partial=False), V3), (dict(v1, partial=True), None)):
        assert named(readers) == protocol.reader_contract(readers) == expected


@pytest.mark.skipif(os.getenv('OUF_APISIX_LIVE_TEST') != '1', reason='requires APISIX image')
def test_apisix_validator(tmp_path, typed_routes, route):
    """The schemas of the ordinary door, judged by the validator that APISIX runs."""
    from tests.test_apisix_lua_schema_parity import evaluate
    from tools.release_family_row_model import reader_response_schema

    schemas = {action: search.apisix_dialect(reader_response_schema(action), csv_local_key=True)
               for action in ('pin', 'source')}
    schemas['search'] = search.schema(route)
    cases = []
    for action, document in (('pin', italian.pin_document), ('source', italian.source_document)):
        cases.extend((action, document(proof), False, i) for i, proof in enumerate(generated_proofs()))
        for vector in VECTORS:
            doc = document(proof_of(vector))
            if action == 'source':
                cases.append((action, deepcopy(doc), False, 'private'))
                doc = italian.project_documents({'typedColumns': {}}, doc)[1]
            cases.append((action, doc, True, vector['id']))
        cases.extend((action, document(proof), accepted and action == 'pin', f'negative {number}')
                     for number, proof, accepted in NEGATIVES)
    cases.extend(('search', search.dispatch_body(schemas['search'], search_request(vector)), True, vector['id'])
                 for vector in VECTORS)
    cases.extend(('search', search.dispatch_body(schemas['search'], bad), False, 'refused') for bad in refused_searches())
    for (kind, _, expected, note), (_, verdict, error) in zip(cases, evaluate(tmp_path, schemas, cases), strict=True):
        assert (verdict == '1') == expected, (kind, note, error)


# Exchange door.

@pytest.mark.parametrize('name', ['PIN_CSV_MIXED', 'SOURCE_CHAT_MIXED'])
def test_exchange(door, name):
    original = door[1][name]
    bound = {key: original['response']['body']['readerProofs'][key]
             for key in ('fileHash', 'profileHash', 'unitProfileRef')} if name == 'PIN_CSV_MIXED' else {}
    for vector in VECTORS:
        case = italian.restated(original, V3, dict(proof_of(vector), **bound))
        assert italian.ask(door, name, case)[:2] == (200, italian.exchange.wire(case['response']['body'])), vector['id']
    for number, proof, accepted in NEGATIVES if name == 'PIN_CSV_MIXED' else []:
        case = italian.restated(original, proof['contract'], dict(proof, **bound))
        status, body, *_ = italian.ask(door, name, case)
        assert (status == 200 and body) if accepted else italian.exchange.rejected(status, body), number
    # The declared version and the proof are the same on this door too.
    mark = italian.MARKS['pin' if name.startswith('PIN') else 'source']
    for version, other in ((V3, V1), (V3, V2), (V2, V3)):
        for places in ((mark,), (('readerProofs',),), (mark, ('readerProofs',))):
            if name == 'SOURCE_CHAT_MIXED' and len(places) == 2:
                continue
            bad = italian.restated(original, version)
            body = bad['response']['body'] = italian.declared(bad['response']['body'], other, *places)
            if 'typedColumns' in body:
                body['typedColumns']['proofHash'] = italian.exchange.digest(body['readerProofs'])
            status, answer, *_ = italian.ask(door, name, bad)
            assert italian.exchange.rejected(status, answer), (version, other, places)


def test_search_pin(door):
    """The search of the meanings reads the pin before the practice has a scope."""
    routes, cases = door
    if cases is italian.exchange.CASES:
        pytest.skip('only from the second profile')
    case = italian.restated(cases['PIN_CSV_MIXED'], V3)
    case['request']['query'] = {k: case['request']['query'][k] for k in ('profileId', 'profileVersion')}
    assert italian.ask(door, 'PIN_CSV_MIXED', case)[0] == 200


@pytest.mark.parametrize('name', italian.MIXED)
def test_exchange_without_the_release_option(tmp_path, name):
    door = italian.exchange_release(tmp_path, codelist_v3=True), italian.triple.CASES
    status, body, *_ = italian.ask(door, name, italian.restated(italian.triple.CASES[name], V3))
    assert italian.exchange.rejected(status, body)
