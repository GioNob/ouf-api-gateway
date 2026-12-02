import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from tools.gateway_release_bundle import generate
from tools.release_family_source_api import (
    DELTA_ID, NOTICE_ID, NOTICE_READ_CAPABILITY, NOTICE_READ_ID, NOTICE_READ_PATH,
)


CONTRACTS = Path(__file__).resolve().parents[1] / 'contracts'
INCIDENT = 'ingestion:tenant-a:source-a:issue-a'
NOTICE_ID_VALUE = 'notice-a'
NOW = '2026-11-29T00:00:00Z'
EVENTS = {
    'OPEN': {'collection': 'edicole', 'expectedSchemaRef': 'schema:approved',
             'observedSchemaRef': 'api-schema:scope-a/' + 'a' * 64,
             'observedSchema': {'collection': 'edicole', 'schemaVersion': 'v2', 'fieldsSha256': 'b' * 64, 'fields': []},
             'frozenCheckpointRef': 'api-position:scope-a/0', 'observationPolls': 1, 'differences': []},
    'UPDATE': {'observationPolls': 4},
    'RESOLVED': {'reason': 'REVISION_ACTIVATED', 'observationPolls': 4},
}


def event(state):
    return {'incidentKey': INCIDENT, 'state': state, 'observedAt': NOW, **EVENTS[state]}


def predecessor_event(state):
    detail = {**event('OPEN'), **event(state), 'publicationRef': 'bundle:approved', 'collection': 'edicole',
              'previousFingerprint': 'c' * 64, 'observedFingerprint': 'b' * 64, 'classification': 'UNKNOWN'}
    detail['observedSchema'] = {k: v for k, v in detail['observedSchema'].items() if k != 'collection'}
    return {**{k: detail[k] for k in ('observedSchemaRef', 'previousFingerprint', 'observedFingerprint', 'classification')},
            'detail': detail}


def schema(name):
    value = json.loads((CONTRACTS / (name + '.json')).read_bytes())
    Draft202012Validator.check_schema(value)
    return Draft202012Validator(value)


@pytest.mark.parametrize('state', EVENTS)
def test_schema_notice_wire_by_state(state):
    assert schema('ouf.schema-notice.v1').is_valid(event(state))


@pytest.mark.parametrize('state,field', [
    ('OPEN', 'observedSchemaRef'), ('OPEN', 'frozenCheckpointRef'), ('OPEN', 'differences'),
    ('UPDATE', 'observationPolls'), ('RESOLVED', 'reason'),
])
def test_schema_notice_requires_evidence_for_each_state(state, field):
    payload = event(state)
    del payload[field]
    assert not schema('ouf.schema-notice.v1').is_valid(payload)


@pytest.mark.parametrize('state,changes', [
    ('OPEN', {'observedSchema': {'schemaVersion': 'v2', 'fieldsSha256': 'invalid'}}),
    ('OPEN', {'differences': {}}),
    ('UPDATE', {'observationPolls': -1}),
    ('UPDATE', {'observationPolls': 1.5}),
    ('UPDATE', {'positionState': 'POSITION_LOST', 'observationPolls': '4'}),
    ('UPDATE', {'reason': 'REVISION_ACTIVATED'}),
    ('RESOLVED', {'reason': 'POSITION_LOST'}),
])
def test_schema_notice_rejects_malformed_evidence(state, changes):
    assert not schema('ouf.schema-notice.v1').is_valid({**event(state), **changes})


def test_schema_notice_can_carry_unattributed_schema_and_position_loss():
    validator = schema('ouf.schema-notice.v1')
    assert validator.is_valid({**event('OPEN'), 'observedSchema': {'schemaVersion': 'v2', 'fieldsSha256': None}})
    for state in ('POSITION_LOST', 'EPOCH_CHANGED'):
        assert validator.is_valid({**event('UPDATE'), 'positionState': state})


def test_receipt_contract_uses_only_owner_notice_id():
    validator = schema('ouf.schema-notice-receipt.v1')
    assert validator.is_valid({'noticeId': NOTICE_ID_VALUE})
    assert not validator.is_valid({'incidentKey': INCIDENT})
    assert not validator.is_valid({'noticeId': ''})


def test_v4_bundle_reuses_selectors_and_requires_explicit_enablement(tmp_path):
    def routes(name, **options):
        folder = tmp_path / name
        generate(folder, '1' * 40, '.github/workflows/ci.yml', '1', **options)
        return {row['id']: row['body'] for row in json.loads((folder / 'bundle.json').read_bytes())['resources']
                if row['kind'] == 'routes'}

    previous = routes('75b', include_source_api_conversation=True)
    candidate = routes('76c', include_schema_change=True)
    assert candidate.keys() - previous.keys() == {NOTICE_READ_ID, 'source-api-schema-notices-read'}
    assert {rid for rid in previous if previous[rid] != candidate[rid]} == {NOTICE_ID, 'mcp-source-revision-prepare'}
    for field in ('uri', 'methods', 'host', 'vars', 'priority'):
        assert candidate[NOTICE_ID][field] == previous[NOTICE_ID][field]
    assert candidate[NOTICE_ID]['upstream']['retries'] == 0
    assert candidate[DELTA_ID] == previous[DELTA_ID]
    assert candidate['trusted-human-onboarding-review'] == previous['trusted-human-onboarding-review']
    handoff_id = 'r4a-udp-runtime-handoff-write'
    assert candidate[handoff_id] == previous[handoff_id]
    reader = candidate[NOTICE_READ_ID]['plugins']['request-validation']['body_schema']['properties']
    assert candidate[NOTICE_READ_ID]['uri'] == '/internal/capabilities/v1/execute/' + NOTICE_READ_CAPABILITY
    assert reader['CapabilityID']['const'] == NOTICE_READ_CAPABILITY
    assert reader['Owner']['const'] == 'onboarding'
    assert reader['OperationClass']['const'] == 'READ'
    assert candidate['source-api-schema-notices-read']['uri'] == NOTICE_READ_PATH
    assert candidate['source-api-schema-notices-read']['methods'] == ['GET']

    revision = candidate['mcp-source-revision-prepare']['plugins']['request-validation']['body_schema']
    validator = Draft202012Validator(revision)
    fixture = CONTRACTS.parent / 'tests/fixtures/value-types/source.onboarding.revision.prepare.json'
    legacy = json.loads(fixture.read_bytes())
    assert validator.is_valid(legacy)
    file_revision_fields = ('assetRef', 'newColumns', 'compositions')
    args = {key: value for key, value in legacy['Arguments'].items() if key not in file_revision_fields}
    args.update(sourceId='source-a', incidentKey=INCIDENT, observedSchemaRef=EVENTS['OPEN']['observedSchemaRef'],
                unitProfileRef={'profileId': args['parentVersionId'], 'profileVersion': 1,
                                'unitRef': 'collection:0', 'schemaHash': 'a' * 64})
    assert validator.is_valid({**legacy, 'Arguments': args})
    for field in ('incidentKey', 'observedSchemaRef', 'unitProfileRef'):
        assert not validator.is_valid({**legacy, 'Arguments': {k: v for k, v in args.items() if k != field}})
    for field in file_revision_fields:
        assert not validator.is_valid({**legacy, 'Arguments': {**args, field: legacy['Arguments'][field]}})
