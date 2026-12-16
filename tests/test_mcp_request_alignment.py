"""Request contracts at the compiled Gateway boundary, without a sibling checkout."""
import json

import pytest
from jsonschema import Draft7Validator

from tests.mcp_request_alignment import differences, fields, routes
from tools.gateway_release_bundle import release_resources
from tools.mcp_dispatch_contract import DISCOVERY_SCOPE, capability_contracts
from tools.release_family_row_model import private_get_signer


@pytest.fixture(scope='module')
def validators():
    return {name: Draft7Validator(schema) for name, _, schema, _ in routes() if name in (
        'mcp-semantic-discovery-request', 'mcp-ingestion-status', 'execute-urban-object-search',
    )}


def test_discovery_limits_and_unknown_fields(validators):
    check = validators['mcp-semantic-discovery-request'].is_valid
    base = dict(intent='Comune', requestedArtifactType='CLASS', preferredLanguages=['it'], idempotencyKey='k' * 16)
    assert check(base)
    assert check(dict(base, description='x' * 500, rowClass='x' * 512, sampleValues=['x' * 128] * 8))
    for bad in (dict(description='x' * 501), dict(rowClass=''), dict(rowClass='x' * 513),
                dict(sampleValues=['x'] * 9), dict(sampleValues=['x' * 129]), dict(sampleValues=[42]),
                dict(analysisId='a' * 64), dict(unknown=True)):
        assert not check(dict(base, **bad)), bad


def test_time_zero_only_by_publication_id(validators):
    check = validators['mcp-ingestion-status'].is_valid
    token = '12345678-1234-4234-8234-123456789abc'
    args = dict(sourceId='cinema', publicationId=token)
    assert check({}) and check(dict(sourceId='cinema', limit=10)) and check(args)
    for bad in (dict(publicationId=token), dict(args, limit=1), dict(args, publicationId=token.upper()),
                dict(args, publicationId='00000000-0000-0000-0000-000000000000'),
                dict(args, publicationId='bad')):
        assert not check(bad)
    for key in ('pollDeadline', 'canonicalType', 'practiceRef', 'runId', 'publicationRef'):
        assert not check({'sourceId': 'cinema', key: 'value'})


def test_udp_publication_pair_does_not_enable_csv(validators):
    check = validators['execute-urban-object-search'].is_valid
    publication = 'source:v1:sha256:' + 'a' * 64
    args = dict(type='Cinema', publicationRef=publication, practiceRef='practice-1')
    assert check(args) and check(dict(type='Cinema'))
    for bad in (dict(type='Cinema', publicationRef=publication), dict(type='Cinema', practiceRef='practice-1'),
                dict(args, publicationRef='bad'), dict(args, practiceRef='a' * 129),
                dict(args, canonicalType='Cinema'), dict(args, limit=1)):
        assert not check(bad)


def test_diff_names_route_and_nested_field_in_both_directions():
    route = 'mcp-semantic-discovery-request/' + DISCOVERY_SCOPE
    gateway = capability_contracts()[DISCOVERY_SCOPE]['inputSchema']
    changed = json.loads(json.dumps(gateway))
    changed['properties']['extra'] = {'$ref': '#/$defs/object'}
    changed['$defs'] = {'object': {'oneOf': [{'properties': {'nested': {'type': 'string'}}}]}}
    del changed['properties']['description']
    changed['properties']['sampleValues']['items']['maxLength'] += 1
    assert list(differences(route, fields(changed), fields(gateway))) == [
        route + ' Arguments.description Gateway only',
        route + ' Arguments.extra MCP only',
        route + ' Arguments.extra.oneOf[#1] MCP only',
        route + ' Arguments.extra.oneOf[#1].nested MCP only',
        route + ' Arguments.sampleValues[] maxLength 129 -> 128',
    ]


@pytest.mark.parametrize('view,selector,side', [
    ('COLUMNS', 'limit', 'Gateway'),
    ('ASSETS', 'limit', 'MCP'),
    ('COLUMNS', 'distinctValuesCursor', 'MCP'),
])
def test_preview_offset_is_specific_to_one_view(view, selector, side):
    cap = 'ouf.managed-source.preview'
    route = 'mcp-managed-file-preview/' + cap
    gateway = capability_contracts()[cap]['inputSchema']
    changed = json.loads(json.dumps(gateway))
    args = {'view': view, 'offset': 1}
    branch, = (b['properties'] for b in changed['oneOf']
               if b['properties'].get('view') == {'const': view} and selector in b['properties'])
    if view == 'COLUMNS':
        args.update(assetId='11111111-1111-4111-8111-111111111111', profileId='22222222-2222-4222-8222-222222222222')
    if selector == 'distinctValuesCursor':
        args['distinctValuesCursor'] = 'next'
    if side == 'Gateway':
        del branch['offset']
    else:
        branch['offset'] = changed['properties']['offset']
    assert Draft7Validator(gateway).is_valid(args) == (side == 'Gateway')
    assert Draft7Validator(changed).is_valid(args) == (side == 'MCP')
    change, = differences(route, fields(changed), fields(gateway))
    assert change.startswith(route + ' Arguments') and view in change and change.endswith(f'.offset {side} only')


def test_preview_offset_constraint_stays_with_its_branch():
    cap = 'ouf.managed-source.preview'
    gateway = capability_contracts()[cap]['inputSchema']
    changed = json.loads(json.dumps(gateway))
    for branch in changed['oneOf']:
        if branch['properties'].get('view') == {'const': 'COLUMNS'} and 'offset' in branch['properties']:
            branch['properties']['offset']['maximum'] = 63  # already present in UNITS
    change, = differences('mcp-managed-file-preview/' + cap, fields(changed), fields(gateway))
    assert 'COLUMNS' in change and change.endswith('.offset maximum 63 -> 1023')


@pytest.fixture(scope='module')
def get_signer():
    ordinary, = (item['body'] for item in release_resources() if item['id'] == 'mcp-semantic-get')
    signer, = ordinary['plugins']['serverless-post-function']['functions']
    return signer


def test_private_get_signer_only_changes_scope_and_purpose(get_signer):
    purpose = "purpose='semantic-read-owner'"
    assert get_signer.count(purpose) == 1
    assert private_get_signer(get_signer) == get_signer.replace(
        "get={'ouf.semantic.consultation.read','READ','ouf.semantic.read'}",
        "get={'ouf.semantic.consultation.read','READ'}").replace(purpose, "purpose='semantic-row-model-read-owner'")


@pytest.mark.parametrize('replacement', [
    "purpose='other'", "purpose='semantic-read-owner',purpose='semantic-read-owner'",
])
def test_private_get_rejects_receipt_template_drift(get_signer, replacement):
    with pytest.raises(ValueError, match='unexpected Semantic get signer'):
        private_get_signer(get_signer.replace("purpose='semantic-read-owner'", replacement))
