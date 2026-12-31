"""Offline checks across generated owner boundaries."""
import base64
import hashlib
import hmac
import json
from copy import deepcopy

import pytest
from jsonschema import Draft7Validator

from tests.test_execute_delegation import Engine, INSTALL, KEY, envelope, human, proof, workload
from tools.apisix_request_schema import verify_dispatch_arguments
from tools.gateway_release_bundle import ROOT, canonical, generate
from tools.owner_timeouts import OWNER_READ_SECONDS
from tools.release_family_read_operations_mcp import RELATED


CSV = dict(include_row_model=True, include_row_model_v2=True)
EXCHANGE = dict(CSV, include_row_model_exchange=True)
FULL = dict(EXCHANGE, include_schema_change=True, include_handoff_outcome_read=True,
            publishedData=True, open_data=True, codelist_v2=True, codelist_v3=True, lot_bulk=True,
            csv_version=True, table_review=True, certificate_settings=True, csv_reader_proofs=True, references=True,
            column_meaning=True, csv_meaning_review=True, codelist_doubts=True, include_analysis_batch_start=True,
            verified_meaning_terms=True, csv_external_discovery_v2=True)


@pytest.fixture(scope='module', params=[
    {}, dict(include_source_api=True, include_row_model=True), CSV, EXCHANGE,
    dict(EXCHANGE, codelist_v2=True, include_source_api_conversation=True), FULL,
], ids=['base', 'rows', 'csv', 'exchange', 'dual', 'full'])
def package(request, tmp_path_factory):
    directory = tmp_path_factory.mktemp('release')
    generate(directory, '1'*40, '.github/workflows/ci.yml', '1', **request.param)
    resources = json.loads((directory / 'bundle.json').read_bytes())['resources']
    if request.param == FULL:
        assert OWNER_READ_SECONDS.keys() <= {row['id'] for row in resources}
    return resources


def test_declared_owner_reads(package):
    for row in package:
        upstream = row['body'].get('upstream')
        if not upstream:
            continue
        host = upstream['nodes'][0]['host']['$installation'].removeprefix('services.bindings.')
        name = row['id']
        # Skip only the known infrastructure routes. A new clone must be classified.
        if host == 'ouf-source-api-adapter' and name in {
                'mcp-source-api-bindings-read', 'source-api-control-confirm', 'source-api-control-quota',
                'source-api-control-resolve', 'source-api-fetch'}:
            continue
        if host in ('ouf-gateway-control-plane', 'mcp-operational-aggregate') and name in {
                'execute-ouf.gateway.operations.incidents', 'execute-ouf.gateway.operations.summary',
                'execute-ouf.operations.incidents', 'execute-ouf.operations.summary'}:
            continue
        if host == 'ouf-mcp-server' and name in {
                'mcp-generic-execution', 'public-mcp-endpoint', 'ths-table-review-confirm',
                'ths-table-review-patch', 'ths-table-review-read', 'ths-table-review-submit'}:
            continue
        assert name in OWNER_READ_SECONDS
        assert upstream['timeout']['read'] == OWNER_READ_SECONDS[name] > 0
        # An installation value must not escape through a nested route clone.
        assert 'gateway.sourceApi.readTimeoutSeconds' not in json.dumps(upstream)


def test_operation_budgets(package):
    reads = {r['id']: r['body'].get('upstream', {}).get('timeout', {}).get('read') for r in package}
    for seconds, names in [
        (15, 'row-model-meaning-current row-model-discovery-proof semantic-human-proposal-adopt row-model-discovery-assess mcp-semantic-discovery-request mcp-semantic-discovery-status '
             'mcp-semantic-discovery-candidates mcp-semantic-search mcp-semantic-search-batch '
             'mcp-source-revision-prepare mcp-source-revision-read mcp-semantic-discovery-adopt row-model-adopt '
             'semantic-proposal-create semantic-proposal-validate semantic-proposal-read semantic-proposal-review '
             'mcp-managed-file-create mcp-managed-file-profile mcp-managed-file-preview '
             'execute-urban-object-search mcp-related-search mcp-codelist-doubts-count'),
        (20, 'ths-open-data-preview ths-published-data-read'),
        (25, 'execute-urban-acquisition-read execute-ouf-ingestion-acquisition-read'),
        (30, 'lot-bulk-original lot-bulk-manifest lot-bulk-group lot-bulk-original-custody'),
        (35, 'mcp-managed-file-upload mcp-managed-file-review-read mcp-managed-file-review-prepare '
             'row-model-pin row-model-source row-model-csv-evidence row-model-propose row-model-reconcile '
             'codelist-project codelist-summary r4a-udp-runtime-lake-write'),
        (50, 'row-model-assess'),
    ]:
        for name in set(names.split()) & reads.keys():
            assert reads[name] == seconds, name


ORDINARY = json.loads((ROOT / 'tests/fixtures/mcp-related-search-dispatch.json').read_bytes())['Arguments']
PUBLICATION = dict(sourceId='sample', canonicalType='MOD', practiceRef=ORDINARY['anchorObjectId'],
                   publicationRef='sample:1:sha256:' + 'a'*64)


@pytest.mark.parametrize('args', [ORDINARY, dict(ORDINARY, continuation='A_9-' * 64), PUBLICATION])
def test_related_signed_arguments(args):
    from tools.release_family_read_operations_mcp import arguments, mediation
    validator = Draft7Validator(arguments(RELATED, csv=True))
    validator.validate(args)
    for bad in [dict(PUBLICATION, practiceRef='invalid'), dict(PUBLICATION, canonicalType='x'*129),
                dict(PUBLICATION, publicationRef='bad'), dict(PUBLICATION, sourceId='x\n'),
                dict(PUBLICATION, continuation='abc'), dict(PUBLICATION, limit=1), {**ORDINARY, **PUBLICATION},
                *[{k: v for k, v in PUBLICATION.items() if k != key} for key in PUBLICATION],
                *[dict(ORDINARY, continuation=c) for c in ('', 'x'*257, 'x.y', 'a\n', None, 1)]]:
        assert not validator.is_valid(bad)
    doc = dict(envelope(), CapabilityID=RELATED, GatewayBindingRef='capability://' + RELATED, Owner='udp',
               OperationClass='SEARCH', Arguments=args, RequestHash=hashlib.sha256(canonical(args)).hexdigest())
    headers = {'X-OUF-Delegation': proof(dict(human(), scope=RELATED)), 'X-Correlation-ID': doc['CorrelationID'],
               'Idempotency-Key': doc['IdempotencyKey'], 'X-Tool-Attempt-ID': doc['AttemptID'],
               'X-OUF-Continuation': 'forged', 'X-OUF-Extra': 'spoof'}
    engine = Engine(workload(), headers, doc)
    engine.lua.globals()[b'os'][b'getenv'] = {b'UDP_KEY': b'cd'*32, b'TEST_KEY': KEY.encode()}.get
    route = {'labels': {'ouf-audience': INSTALL['gatewayAudience'], 'ouf-mcp-workload': INSTALL['mcpServiceIdentity'],
                        'ouf-owner-key-env': 'UDP_KEY', 'ouf-delegation-key-env': 'TEST_KEY'},
             'plugins': {'openid-connect': {'claim_validator': {'issuer': {'valid_issuers': [INSTALL['issuerUrl']]}}}}}
    ctx = engine.modules[b'cjson.safe'][b'decode'](canonical({'matched_route': {'value': route}}))
    path = '/api/udp/v1/objects/related-search'
    _, _, lua = mediation(RELATED, 'udp', path, RELATED, csv=True)
    engine.lua.execute(lua.encode())(None, ctx)
    assert engine.headers.get(b'x-ouf-continuation') == (args['continuation'].encode() if 'continuation' in args else None)
    assert b'x-ouf-extra' not in engine.headers and b'x-ouf-delegation' not in engine.headers
    payload, signature = engine.headers[b'x-ouf-udp-search-receipt'].split(b'.')
    assert base64.urlsafe_b64decode(signature+b'===') == hmac.digest(b'cd'*32, b'ouf-udp-search-owner-v1.'+payload, 'sha256')
    receipt = json.loads(base64.urlsafe_b64decode(payload+b'==='))
    assert receipt['scope'] == receipt['capability'] == RELATED
    assert receipt['requestHash'] == doc['RequestHash']
    assert receipt['bodyHash'] == hashlib.sha256(engine.body).hexdigest()
    assert json.loads(engine.body) == args


def test_generated_related_contract(package):
    row = deepcopy(next(r for r in package if r['id'] == 'mcp-related-search'))
    args = row['body']['plugins']['request-validation']['body_schema']['properties']['Arguments']
    Draft7Validator(args).validate(dict(ORDINARY, continuation='next'))
    profile = [row] + [r for r in package if r['id'] == 'row-model-reconcile']
    references = any(r['id'] == 'row-model-udp-onboarding-references' for r in package)
    verify_dispatch_arguments(profile, references=references)
    if len(profile) > 1:
        Draft7Validator(args).validate(PUBLICATION)
        args['oneOf'][1]['additionalProperties'] = True
        with pytest.raises(ValueError, match='dispatch contract'):
            verify_dispatch_arguments(profile, references=references)
        args['oneOf'][1]['additionalProperties'] = False
        args = args['oneOf'][0]
    else:
        assert not Draft7Validator(args).is_valid(PUBLICATION)
    del args['properties']['continuation']['maxLength']
    with pytest.raises(ValueError, match='dispatch contract'):
        verify_dispatch_arguments(profile, references=references)
