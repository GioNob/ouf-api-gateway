"""Rebuild the public documents from the owner vectors, before running the installed Lua."""
import json
from copy import deepcopy

import pytest

from tests import test_codelist_exchange as exchange, test_codelist_triple as v3
from tests import test_csv_discovery_gateway as csv, test_search_batch_v2 as batch
from tests.test_codelist_triple import triple
from tests.test_row_model_v2_gateway import H
from tests.test_search_batch_v2 import route, enabled
from tests.csv_chat_vectors import projection
from tools import analysis_batch_protocol as protocol

OWNER = json.loads((v3.PACKAGE / 'vectors.json').read_bytes())


@pytest.mark.parametrize('suffix', ['', '_MIXED'])
def test_chat(triple, suffix):
    for kind, body in zip(('PIN_CHAT', 'SOURCE_CHAT'), projection(OWNER, suffix)):
        name = kind + suffix
        response = deepcopy(OWNER[name]['response'])

        def send(doc):
            return exchange.invoke(triple, name, cases=v3.CASES, response=dict(response, body=doc))[:2]

        assert send(body) == (200, exchange.wire(body))
        full = deepcopy(response['body'])
        assert send(full)[0] == 502
        if kind == 'SOURCE_CHAT':
            full.get('source', full)['observed']['fileHash'] = 'sha256:' + 'fedcba98'*8
            status, data = send(full)
            assert status == 502 and b'fedcba98' not in data
        elif suffix:
            assert body['typedColumns']['proofHash'] == H(projection(OWNER, suffix)[1]['readerProofs'])
        if kind == 'PIN_CHAT':
            for key in ('verification', 'columnCount', 'generation'):
                assert send({k: v for k, v in body.items() if k != key})[0] == 502
        for key in ('fileHash', 'sampleValues', 'rowCount', 'cursor'):
            status, data = send(dict(body, **{key: 'PRIVATE_SENTINEL'}))
            assert status == 502 and b'PRIVATE_SENTINEL' not in data
        altered = deepcopy(body)
        if kind == 'PIN_CHAT':
            altered['keyDecisions'][0]['ordinal'] = 1
        else:
            altered.get('source', altered)['projection']['delimiter'] = ','
        assert send(altered)[0] == 502


def test_table(enabled):
    binding = dict(analysisId=csv.ARGS['analysisId'], unitProfileRef=csv.UNIT, schemaHash=csv.PROFILE['schemaHash'])
    classes = deepcopy(csv.CLASSES)
    summary = classes['profileSummary']
    del summary['rowCount'], summary['columns'][0]['nonNullCount']
    protocol.table_arguments(csv.CLASS, classes, None, binding)
    summary['columns'][0]['nonNullCount'] = 0
    with pytest.raises(protocol.Denied):
        protocol.table_arguments(csv.CLASS, classes, None, binding)
    for args, context in [(csv.ARGS, deepcopy(csv.CONTEXT)), csv.reader_case()]:
        target = context['targetProfile']
        del target['invalidCount'], target['nonNullCount']
        context['targetContextDigest'] = H(target)[7:]
        protocol.table_arguments(csv.ASSESS, args, context, binding, csv_reader_proofs=True)
        csv.delegated(enabled['row-model-discovery-assess'], 'ouf.' + csv.ASSESS, args, context=context)
        target['invalidCount'] = 0
        context['targetContextDigest'] = H(target)[7:]
        with pytest.raises(protocol.Denied):
            protocol.table_arguments(csv.ASSESS, args, context, binding, csv_reader_proofs=True)


def test_batch(route):
    args = deepcopy(batch.REQUEST)
    del args['rowCount']
    hits = deepcopy(batch.RESPONSE)
    for intent, result in zip(args['intents'], hits['results']):
        reader = next((h['reader'] for h in result['hits'] if h['reader'] != 'IDENTITY'), 'IDENTITY')
        intent['summary'] = dict(dataType='STRING', readers=dict(reader=reader))
        if reader != 'IDENTITY':
            intent['summary']['readers']['partial'] = False
    args['includeTermDetails'] = True
    hit = hits['results'][0]['hits'][0]
    hit['unit'] = {'label': 'posti', 'iri': 'urn:unit:posti'}
    raw = json.dumps(hits).encode()
    protocol.table_arguments(batch.SEARCH, args, None, {}, column_meaning=True)
    protocol.batch_response(args, raw, 262144)
    from tests.test_execute_delegation import human, workload
    owner = human()
    pin = dict(issuer=owner['iss'], audience=owner['aud'], workload=workload()['azp'], subject=owner['sub'],
               tenant=owner['tenant_id'], iat=1000, exp=1030, practiceRef=csv.gw.uid(), profileHash=H(args),
               publicationSetId=args['publicationSetId'])
    def evidence(**changes):
        signed = protocol.sign_binding(b'56' * 32, 'ouf-csv-profile-binding-v1', dict(pin, **changes))
        return {b'x-ouf-csv-profile-binding': signed.encode(), b'x-ouf-csv-practice-ref': pin['practiceRef'].encode(),
                b'x-ouf-csv-profile-hash': pin['profileHash'].encode()}

    batch.invoke(route, args, raw, 503, connected=False)
    batch.invoke(route, args, raw, 503, connected=False, profile=evidence(iat=970, exp=1000))
    for key in ('tenant', 'subject', 'practiceRef', 'profileHash', 'publicationSetId', 'workload'):
        batch.invoke(route, args, raw, 403, profile=evidence(**{key: 'other'}))
    bad = evidence()
    bad[b'x-ouf-csv-profile-binding'] += b'x'
    batch.invoke(route, args, raw, 403, profile=bad)
    batch.invoke(route, args, raw, 200, profile=evidence())
    with_vocabulary = deepcopy(hits)
    term = with_vocabulary['results'][0]['hits'][0]
    del term['unit']
    term['vocabularyRef'] = 'urn:example:scheme'
    detailed = json.dumps(with_vocabulary).encode()
    protocol.batch_response(args, detailed, 262144)
    batch.invoke(route, args, detailed, 200, profile=evidence())
    batch.invoke(route, args, b'{"detail":"PRIVATE_SENTINEL"}', 422, status=422, profile=evidence())
    unexpected = deepcopy(hits)
    unexpected['results'][0]['hits'][0]['reader'] = ('INTEGER_V1'
        if args['intents'][0]['summary']['readers']['reader'] != 'INTEGER_V1' else 'DATE_ISO_V1')
    other = json.dumps(unexpected).encode()
    with pytest.raises(protocol.Denied):
        protocol.batch_response(args, other, 262144)
    batch.invoke(route, args, other, 502, profile=evidence())
    del args['includeTermDetails']
    with pytest.raises(protocol.Denied):
        protocol.batch_response(args, raw, 262144)
    batch.invoke(route, args, raw, 502, profile=evidence())
    args['intents'][0]['summary']['nullCount'] = 0
    with pytest.raises(protocol.Denied):
        protocol.table_arguments(batch.SEARCH, args, None, {}, column_meaning=True)


def continuation(pin, state, revision, version):
    """CsvContinuation.of(...).result(state) and SourceApiConversation.call."""
    step = dict(contract='ouf.next-step.v1', action='CALL_TOOL', tool='source.onboarding.read',
                arguments=dict(sourceId=pin['sourceId'], onboardingVersionId=pin['practiceRef']),
                reasonCode='CSV_READ_PRACTICE',
                userMessage='Rileggi questa pratica e verifica la revisione prima di continuare.')
    return dict(practiceRef=pin['practiceRef'], onboardingVersionId=pin['practiceRef'], sourceId=pin['sourceId'],
                profileHash=pin['profileHash'], state=state, version=version, revision=revision,
                terminal=False, challengeStatus='NONE', next=step, resume=step)


def test_continuation_and_sentinels(triple):
    cases = v3.CASES
    pin = cases['PIN_CHAT']['response']['body']
    summary = cases['SUMMARY']['response']['body']
    draft = continuation(pin, 'DRAFT', 0, 1)
    verified = dict(summary, **continuation(pin, 'PASS', summary['revision'], summary['version']),
                    receiptRef=summary['verifiedReceiptRef'])
    for name, body in [('OPEN', draft), ('SUMMARY', verified)]:
        def send(doc):
            return exchange.invoke(triple, name, cases=cases,
                                   response=dict(cases[name]['response'], body=doc))[:2]
        assert send(body) == (200, exchange.wire(body))
        for key in ('fileHash', 'observed', 'values', 'rowCount', 'sampleValues', 'nextCursor', 'preview'):
            status, data = send(dict(body, **{key: 'PRIVATE_SENTINEL'}))
            assert status >= 400 and b'PRIVATE_SENTINEL' not in data
        other = deepcopy(body)
        other['resume']['arguments']['sourceId'] = 'another'
        assert send(other)[0] >= 400
    status, problem = v3.refused(triple, 'PROPOSE', v3.blocked('CSV_READER_PROOF_INVALID', 'PRIVATE_SENTINEL'))
    assert status == 422 and problem['next']['userMessage'].startswith('Le prove di lettura')
    assert 'PRIVATE_SENTINEL' not in str(problem)
    raw = deepcopy(OWNER['SUMMARY']['response'])
    raw['body']['codelistSummaries'][0]['meaning'] = 'PRIVATE_SENTINEL'
    status, data = exchange.invoke(triple, 'SUMMARY', cases=cases, response=raw)[:2]
    assert status == 502 and b'PRIVATE_SENTINEL' not in data
    for name in v3.MEDIATED:
        status, data = v3.refused(triple, name, v3.blocked('KEY_INCOMPLETE', 'PRIVATE_SENTINEL',
                                                          fileHash='PRIVATE_SENTINEL', rows=[987654321]))
        assert status == 422 and 'PRIVATE_SENTINEL' not in str(data) and '987654321' not in str(data)


def test_links_without_a_destination(triple):
    cases = v3.CASES
    summary = cases['SUMMARY']['response']['body']
    body = dict(summary, **continuation(cases['PIN_CHAT']['response']['body'], 'PASS', summary['revision'],
                                        summary['version']), receiptRef=summary['verifiedReceiptRef'])
    rows = dict(status='NONE', hasExcluded=False, hasIdenticalCopies=False, reasons=[], questions=[],
                hasMoreQuestions=False, keyOrdinals=[0])
    for value, accepted in ((0, True), (3, True), (-1, False), (1.5, False), ('A', False), (['A'], False)):
        doc = dict(body, rowOutcome=dict(rows, heldRelations=value))
        status, data = exchange.invoke(triple, 'SUMMARY', cases=cases,
                                       response=dict(cases['SUMMARY']['response'], body=doc))[:2]
        assert ((status, data) == (200, exchange.wire(doc))) is accepted, value


def test_governed_definition():
    from jsonschema import Draft7Validator
    from tests.test_semantic_proposals import request
    from tests.test_dispatch_schema_contract import dispatch_profiles
    route = next(r for r in dispatch_profiles()[1] if r['id'] == 'semantic-proposal-create')
    check = Draft7Validator(batch.schema(route))
    doc = request('ouf.semantic.propose')
    args = doc['Arguments']
    numeric = dict(datatype='http://www.w3.org/2001/XMLSchema#integer', unit=dict(label='posti'))
    scheme = dict(vocabularyRef='urn:example:scheme')
    for kind, definition in [('PROPERTY', numeric), ('PROPERTY', scheme),
                             ('CONCEPT', dict(scheme, notation='X'*256))]:
        args.update(artifactType=kind, definition=definition)
        check.validate(doc)
    for kind, definition in [('PROPERTY', dict(numeric, **scheme)), ('PROPERTY', dict(numeric, unit={})),
                             ('PROPERTY', dict(numeric, unit=dict(label='x', extra=True))),
                             ('PROPERTY', dict(numeric, unit=dict(label='x', iri='relative'))),
                             ('PROPERTY', dict(numeric, datatype='urn:text')),
                             ('PROPERTY', dict(scheme, rangeRefs=['urn:other'])),
                             ('PROPERTY', dict(scheme, notation='X')), ('CLASS', numeric),
                             ('CONCEPT', dict(scheme, notation='X'*257)), ('CONCEPT', dict(scheme, notation=' '))]:
        args.update(artifactType=kind, definition=definition)
        assert not check.is_valid(doc), (kind, definition)


def test_ordinary_practice(enabled):
    from tests.test_csv_version import ask
    from tests.csv_chat_vectors import project_documents
    cases = v3.CASES
    pin = cases['PIN_CHAT']['response']['body']
    summary = cases['SUMMARY']['response']['body']
    verified = dict(summary, **continuation(pin, 'PASS', summary['revision'], summary['version']),
                    receiptRef=summary['verifiedReceiptRef'])
    args = cases['SUMMARY']['request']['body']['Arguments']
    engine = csv.delegated(enabled['row-model-read'], csv.CSV_READ, args)
    assert ask(engine, engine.owner_hook, verified)[:2] == (200, exchange.wire(verified))
    private = dict(verified, observed={'sampleValues': ['PRIVATE_SENTINEL']})
    for status in (200, 409, 503):
        code, raw, _ = ask(engine, engine.owner_hook, private, status)
        assert code == (502 if status == 200 else status) and b'PRIVATE_SENTINEL' not in raw
    code, raw, _ = ask(engine, engine.owner_hook, dict(private, code='CSV_READER_PROOF_INVALID'), 422)
    assert code == 422 and json.loads(raw)['reason'].startswith('Le prove di lettura')
    assert b'PRIVATE_SENTINEL' not in raw
    command = deepcopy(csv.PROPOSAL)
    src = command['basis']['source']
    project_documents({}, src)
    engine = csv.delegated(enabled['row-model-propose'], csv.REVIEW, command)
    pin = dict(pin, practiceRef=command['practiceRef'], sourceId=src['sourceId'], profileHash=H(src))
    proposal = continuation(pin, 'VERIFYING', 1, command['expectedVersion'] + 1)
    assert ask(engine, engine.owner_hook, proposal)[:2] == (200, exchange.wire(proposal))

    for index in (0, 4):
        action, cap, args, _ = csv.PRIVATE_CSV_CASES[index]
        engine = csv.delegated(enabled['row-model-' + action], cap, args, source=None)
        doc = (continuation(pin, 'DRAFT', 0, 1) if action == 'create' else
               dict(proposal, status='SUCCEEDED', requestHash=args['requestHash']))
        assert ask(engine, engine.owner_hook, doc)[:2] == (200, exchange.wire(doc))
        code, raw, _ = ask(engine, engine.owner_hook, dict(doc, fileHash='PRIVATE_SENTINEL'))
        assert code == 502 and b'PRIVATE_SENTINEL' not in raw


@pytest.mark.parametrize('framing', [None, {b'Transfer-Encoding': b'chunked'}])
def test_ordinary_returned_rows(enabled, framing):
    from tests.test_csv_version import ask
    from tests.csv_chat_vectors import project_documents
    command = deepcopy(csv.PROPOSAL)
    src = command['basis']['source']
    project_documents({}, src)
    engine = csv.delegated(enabled['row-model-propose'], csv.REVIEW, command)
    held = deepcopy(v3.REFUSALS['nessuna-riga']['body'])
    practice = command['practiceRef']
    held.update(version=command['expectedVersion'], revision=command['basis']['revision'] - 1,
                practiceRef=practice, onboardingVersionId=practice, sourceId=src['sourceId'], profileHash=H(src),
                reviewUrl='https://' + v3.THS_HOST + '/trusted-human/onboarding/?practice=' + practice)
    held['resume']['arguments'] = dict(sourceId=src['sourceId'], onboardingVersionId=practice)
    expected = v3.crossing(dict(status=422, body=held))[1]
    assert ask(engine, engine.owner_hook, held, 422, framing=framing)[:2] == (422, exchange.wire(expected))
    for changes in (dict(practiceRef=csv.gw.uid()), dict(reviewUrl='https://other.invalid'), dict(rows=['private'])):
        assert ask(engine, engine.owner_hook, dict(held, **changes), 422)[:2] == (
            422, exchange.wire({'code': held['code']}))
    assert ask(engine, engine.owner_hook, v3.REFUSALS['negato']['body'], 403)[:2] == (403, b'{"code":"ROW_DENIED"}')
    assert ask(engine, engine.owner_hook, {}, 403, '137')[::2] == (503, b'137')


def test_column_delivery_drift(monkeypatch):
    from pathlib import Path
    from tools.mcp_dispatch_contract import column_contract, SEARCH_BATCH_CONTRACT
    path = SEARCH_BATCH_CONTRACT.with_name('semantic-search-batch-v2.json')
    read = Path.read_bytes
    monkeypatch.setattr(Path, 'read_bytes', lambda p: read(p) + (b' ' if p == path else b''))
    with pytest.raises(ValueError, match='column contract drift'):
        column_contract()
