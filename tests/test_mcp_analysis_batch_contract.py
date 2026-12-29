"""Contract cases for the pinned D-103 analysis declarations."""
import pytest
from jsonschema import Draft202012Validator, FormatChecker

from tests.dispatch_schema_parity import predecessor_contracts
from tools.mcp_dispatch_contract import capability_contracts

ANALYSIS = 'a' * 64
BATCH = '11111111-1111-4111-8111-111111111111'
KEY = '22222222-2222-4222-8222-222222222222'
CURSOR = 'c' * 32


def validator(capability, kind='inputSchema'):
    schema = capability_contracts()['ouf.source.analysis.' + capability][kind]
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


@pytest.mark.parametrize('fields,allowed', [
    ({'view': 'STATUS'}, True),
    ({'view': 'BATCH'}, True),
    ({'view': 'SUMMARY'}, True),
    ({'view': 'SUMMARY', 'limit': 8}, True),
    ({'view': 'SUMMARY', 'cursor': CURSOR}, True),
    ({'view': 'CANDIDATES', 'batchId': BATCH, 'ordinal': 0, 'cursor': CURSOR}, True),
    ({'view': 'CANDIDATES', 'batchId': BATCH, 'ordinal': 1023, 'cursor': 'c' * 1024}, True),
    ({'view': 'CANDIDATES', 'ordinal': 0, 'cursor': CURSOR}, False),
    ({'view': 'CANDIDATES', 'batchId': BATCH, 'cursor': CURSOR}, False),
    ({'view': 'CANDIDATES', 'batchId': BATCH, 'ordinal': 0}, False),
    ({'view': 'CANDIDATES', 'batchId': BATCH, 'ordinal': 1024, 'cursor': CURSOR}, False),
    ({'view': 'BATCH', 'offset': 0}, False),
    ({'view': 'STATUS', 'limit': 1}, False),
    ({'view': 'SUMMARY', 'cursor': CURSOR, 'limit': 8}, False),
    ({'view': 'SUMMARY', 'batchId': BATCH}, False),
    ({'view': 'SUMMARY', 'cursor': 'a.b='}, True),
    ({'view': 'CANDIDATES', 'batchId': BATCH, 'ordinal': 0, 'cursor': 'x'}, True),
    ({'view': 'SUMMARY', 'cursor': ''}, False),
    ({'view': 'SUMMARY', 'cursor': 'c' * 1025}, False),
    ({'view': 'SUMMARY', 'cursor': 'c' * 32 + '\n'}, False),
    ({'view': 'UNKNOWN'}, False),
    ({'cursor': CURSOR}, False),
])
def test_read_views(fields, allowed):
    assert validator('read').is_valid(dict(fields, analysisId=ANALYSIS)) == allowed


@pytest.mark.parametrize('capability,arguments', [
    ('read', {'analysisId': ANALYSIS}),
    ('read', {'analysisId': ANALYSIS, 'offset': 0}),
    ('read', {'analysisId': ANALYSIS, 'limit': 1}),
    ('read', {'analysisId': ANALYSIS, 'offset': 16384, 'limit': 128}),
    ('plan', {'assetId': BATCH, 'profileId': KEY, 'expectedRevision': 0, 'commandKey': KEY,
              'work': [{'tool': 'semantic.search', 'arguments': {'q': 'indirizzo'}, 'columns': [0]}]}),
    ('step', {'analysisId': ANALYSIS, 'taskId': ANALYSIS, 'commandKey': KEY}),
])
def test_legacy_plan_step_and_read_payloads(capability, arguments):
    schema = predecessor_contracts()['ouf.source.analysis.' + capability]['inputSchema']
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(arguments)
    validator(capability).validate(arguments)


def test_decide_inputs_and_receipt():
    native = {
        'artifactType': 'PROPERTY', 'semanticId': 'urn:test:address', 'namespace': 'urn:test:',
        'localName': 'address', 'ownerRef': 'owner', 'authorityRef': 'authority',
        'semanticVersion': '1.0.0', 'labels': {'it': 'Indirizzo'}, 'definition': {}, 'commandKey': KEY,
    }
    actions = [
        {'ordinal': 0, 'action': 'ADOPT', 'requestId': KEY, 'candidateId': BATCH},
        {'ordinal': 1, 'action': 'REFORMULATE', 'intent': 'via di accesso'},
        {'ordinal': 2, 'action': 'EXCLUDE', 'reason': 'Fuori dal mapping'},
        {'ordinal': 3, 'action': 'PROPOSE', 'proposal': native},
        {'ordinal': 4, 'action': 'PROPOSE', 'revisionId': BATCH},
    ]
    command = {'analysisId': ANALYSIS, 'batchId': BATCH, 'expectedRevision': 0,
               'commandKey': KEY, 'decisions': actions}
    decide = validator('decide')
    decide.validate(command)
    decide.validate(dict(command, decisions=actions[:1], expectedRevision=2**53 - 1))
    datatype = dict(native, artifactType='DATATYPE', definition={'components': [
        {'name': 'street', 'type': 'string', 'cardinality': 'ONE', 'required': True},
    ]})
    decide.validate(dict(command, decisions=[dict(actions[3], proposal=datatype)]))
    exclusions = [dict(actions[2], ordinal=ordinal) for ordinal in range(9)]
    decide.validate(dict(command, decisions=exclusions[:8]))
    for invalid in [
        dict(command, expectedRevision=2**53),
        dict(command, commandKey=KEY.replace('-4222-', '-1222-')),
        dict(command, decisions=[]),
        dict(command, decisions=exclusions),
        dict(command, decisions=[actions[0], actions[0]]),
        dict(command, decisions=[{'ordinal': 0, 'action': 'ADOPT', 'requestId': KEY}]),
        dict(command, decisions=[dict(actions[2], reason=' ')]),
        dict(command, decisions=[dict(actions[3], revisionId=BATCH)]),
        dict(command, decisions=[dict(actions[3], proposal=dict(native, artifactType='DATATYPE'))]),
    ]:
        assert not decide.is_valid(invalid), invalid

    receipt = {'analysisId': ANALYSIS, 'batchId': BATCH, 'revision': 1, 'next': {}, 'decisions': [
        {'ordinal': 0, 'action': 'ADOPT', 'status': 'RECORDED'},
        {'ordinal': 1, 'action': 'REFORMULATE', 'status': 'REJECTED', 'reasonCode': 'REFORMULATION_TERM_TOO_LONG'},
    ]}
    output = validator('decide', 'outputSchema')
    output.validate(receipt)
    assert not output.is_valid(dict(receipt, decisions=[dict(receipt['decisions'][0], status='PUBLISHED')]))


def test_batch_read_result_views():
    read = validator('read', 'outputSchema')
    base = {'mode': 'BATCH_V1', 'analysisId': ANALYSIS, 'next': {}}
    candidate = {'candidateId': KEY, 'term': 'urn:test:via', 'label': 'Via', 'score': 0.85}
    item = {'ordinal': 0, 'name': 'indirizzo', 'dataType': 'string', 'examples': ['via Roma'],
            'attempt': 1, 'remainingAttempts': 7, 'intent': 'indirizzo', 'requestId': KEY,
            'candidateCount': 1, 'candidates': [candidate], 'allowed': ['ADOPT']}
    offered = dict(base, view='BATCH', batchId=BATCH, expectedRevision=1, items=[item])
    read.validate(offered)
    assert not read.is_valid(dict(offered, items=[item] * 9))
    read.validate(dict(base, view='CANDIDATES', batchId=BATCH, ordinal=0, attempt=1, requestId=KEY,
                       candidateCount=1, candidates=[candidate], nextCursor=CURSOR))

    counts = {'total': 1, 'pending': 0, 'matchedPublished': 0, 'candidatesReady': 0,
              'noCandidates': 1, 'blocked': 0}
    result = {'ordinal': 0, 'changedSeq': '1', 'state': 'EXCLUDED', 'action': 'EXCLUDE', 'reason': 'Non pertinente'}
    summary = dict(base, view='SUMMARY', phase='COMPLETE', changeSeq='1', revision=1, counts=counts, items=[result])
    read.validate(summary)
    assert not read.is_valid(dict(summary, items=[result] * 9))


def test_legacy_summary_result():
    validator('read', 'outputSchema').validate({
        'contract': 'ouf.analysis.summary.v2', 'analysisId': ANALYSIS, 'state': 'COMPLETE', 'changeSeq': '1',
        'counts': {'total': 1, 'matchedPublished': 0, 'candidatesReady': 0, 'blocked': 0,
                   'noCandidates': 1, 'pending': 0},
        'items': [{'ordinal': 0, 'changedSeq': '1', 'state': 'NO_CANDIDATES', 'requestId': KEY,
                   'candidateCount': 0, 'observedAt': '2030-01-01T10:00:00Z'}],
        'next': {},
    })
