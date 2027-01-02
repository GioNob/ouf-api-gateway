"""Contract coverage for the compiled declarations and APISIX execute profiles."""
import hashlib
import json

from jsonschema import Draft7Validator, FormatChecker

from tests.test_release_family_semantic_mcp import dispatch_case as semantic_mcp_case
from tests.release_bundle_fixture import SEMANTIC_MCP_IDS
from tests.test_execute_delegation import envelope
from tests.test_file_loop_coherence import retained_installation
from tests.test_onboarding_review import request as review_request
from tools.apisix_request_schema import inline_dispatch_schema
from tools.materialize_managed_upload import URI as UPLOAD_URI
from tools.materialize_onboarding_review import materialize as onboarding_review
from tools.materialize_operational_execute import CAPABILITIES as OPERATIONAL_CAPABILITIES
from tools.materialize_semantic_discovery import materialize as semantic_discovery
from tools.materialize_semantic_proposals import add_to_existing as semantic_proposals
from tools.materialize_source_revision import materialize as source_revision
from tools.mcp_dispatch_contract import (
    EXECUTE_PATH, INVALID_TOOL_ARGUMENTS, MANIFEST, NEXT_RESULT_HEADROOM_BYTES,
    PICKER_ROUTES, bound_capability, dispatch_input_schema, capability_contracts, envelope_refs, picker_contract,
)

HANDOFF_URI = EXECUTE_PATH + '/managed.file/handoff'
REVIEW_READ_URI = EXECUTE_PATH + '/managed.file/review-read'
PREVIEW_URI = EXECUTE_PATH + '/managed.file/preview'
SEMANTIC_READ_URI = EXECUTE_PATH + '/semantic/read'
MANIFEST_SHA256 = '9973171034251963ad5314c3565653fdbe9f6a533abf869499b28d15f1286aee'
THS_LINK_DISPATCH_CASES = {
    'mcp-ingestion-run-recovery-link': (
        '/api/internal/v1/onboarding/ths-links/ingestion-run-recovery',
        [{'sourceId': 'teatri', 'runId': '11111111-1111-4111-8111-111111111111', 'expectedVersion': 7}],
        [{'sourceId': 'teatri', 'runId': '11111111-1111-4111-8111-111111111111',
          'expectedVersion': -1}],
    ),
    'mcp-semantic-review-link': (
        '/api/internal/v1/onboarding/ths-links/semantic-review',
        [{'challengeId': '11111111-1111-4111-8111-111111111111'}],
        [{'challengeId': 7}],
    ),
}


def dispatch_profiles():
    runtime, existing = retained_installation()
    doc = onboarding_review(existing, runtime, 'DELEGATION_KEY', 'OWNER_KEY')
    doc = source_revision(doc, runtime, 'DELEGATION_KEY', 'OWNER_KEY')
    doc = semantic_proposals(doc, runtime, 'DELEGATION_KEY', 'OWNER_KEY')
    doc = semantic_discovery(
        doc, runtime['x-ouf-installation'], 'DELEGATION_KEY', 'OWNER_KEY',
        {'scheme': 'http', 'nodes': {'ouf-semantic-registry:8080': 1}},
        {name: 'mcp-semantic-discovery-' + name for name in ('request', 'status', 'candidates')},
    )
    return runtime, [route for route in doc['routes'] if is_dispatch(route)]


def is_dispatch(route):
    path = route.get('uri', '')
    return path == EXECUTE_PATH or path.startswith(EXECUTE_PATH + '/')


def dispatch_body(schema, arguments):
    body = envelope()
    fields = schema['properties']
    for field in ('CapabilityID', 'GatewayBindingRef', 'Owner', 'OperationClass'):
        field_schema = fields[field]
        body[field] = field_schema['const'] if 'const' in field_schema else field_schema['enum'][0]
    body['Arguments'] = arguments
    if body['CapabilityID'] == 'ouf.operations.explain':
        body['MaxResultBytes'] = 131072
    if body['CapabilityID'] == 'ouf.managed-source.file.handoff-issue' and isinstance(arguments, dict):
        body['IdempotencyKey'] = arguments.get('commandKey', body['IdempotencyKey'])
    return body


def test_manifest_is_exact_snapshot():
    """The two D-103 MCP analysis rows are pinned from owner commit 85a61d5."""
    assert hashlib.sha256(MANIFEST.read_bytes()).hexdigest() == MANIFEST_SHA256


def test_dispatch_profiles_match_pinned_manifest():
    runtime, profiles = dispatch_profiles()
    assert len({route['uri'] for route in profiles}) == len(profiles)
    contracts = capability_contracts()
    materialized = set()
    declared = set()
    internal_producers = OPERATIONAL_CAPABILITIES.keys() - contracts.keys()
    for route in profiles + [route for route in runtime['routes'] if is_dispatch(route)]:
        uri = route['uri']
        if uri == UPLOAD_URI:
            assert 'request-validation' not in route['plugins']
            continue
        if 'x-ouf-mediation' in route:
            # The compiler's generic execute binding is materialized as system.status.
            assert uri == EXECUTE_PATH
            continue
        compiled = 'x-ouf-capability' in route
        if compiled and route['x-ouf-capability']['capabilityId'] in internal_producers:
            continue

        validation = route['plugins']['request-validation']
        assert validation['rejected_msg'] == INVALID_TOOL_ARGUMENTS, uri
        schema = validation['body_schema']
        assert schema == inline_dispatch_schema(schema), uri
        validator = Draft7Validator(schema, format_checker=FormatChecker())
        validator.check_schema(schema)
        assert not validator.is_valid(dispatch_body(schema, ['private-source-value'])), uri
        capability = bound_capability(schema)
        fields = schema['properties']
        if route['id'] in PICKER_ROUTES:
            cap, field, _ = PICKER_ROUTES[route['id']]
            assert capability == cap
            contract = picker_contract(route['id'])
        elif capability in internal_producers:
            continue
        else:
            contract = contracts[capability]
            field = 'inputSchema'
        projected = envelope_refs(dispatch_input_schema(capability, contract[field]))
        expected = inline_dispatch_schema({'properties': {'Arguments': projected}})
        assert fields['Arguments'] == expected['properties']['Arguments'], (uri, capability)
        budget = max(contract.get('operationalLimits', {}).get('maxResultBytes', 0),
                     contract['baseCostEnvelope']['hardMaxResultBytes'])
        if route['id'] == 'mcp-semantic-get':
            assert fields['MaxResultBytes']['maximum'] == contract['operationalLimits']['maxResultBytes']
        else:
            assert fields['MaxResultBytes']['maximum'] >= budget + NEXT_RESULT_HEADROOM_BYTES, uri
        (declared if compiled else materialized).add(capability)

    # The legacy materializer set omits these bindings. The release test covers discovery/adopt.
    assert declared - materialized == {
        'urban.object.related_search', 'ouf.ingestion.status', 'ouf.ingestion.history',
        'urban.acquisition.read', 'ouf.ingestion.acquisition.read',
        'ouf.operations.explain', 'ouf.onboarding.revision.read', 'ouf.semantic.discovery.adopt', 'ouf.semantic.search.batch',
    }


def test_review_read_forms_in_manifest_and_inline():
    _, profiles = dispatch_profiles()
    route, = (route for route in profiles if route['uri'] == REVIEW_READ_URI)
    body_schema = route['plugins']['request-validation']['body_schema']
    manifest_schema = capability_contracts()['ouf.managed-source.onboarding.read']['inputSchema']
    gateway = Draft7Validator(body_schema, format_checker=FormatChecker())
    tool = Draft7Validator(manifest_schema, format_checker=FormatChecker())
    body = review_request('review-read')
    exact = body['Arguments']
    latest = {'sourceId': exact['sourceId'], 'view': 'LATEST'}
    for args, allowed in [
        (exact, True), (latest, True), (dict(exact, view='LATEST'), False),
        ({'sourceId': exact['sourceId']}, False), (dict(latest, view='LATEST_APPROVED'), False),
        (dict(latest, approvedBy='agent'), False), (dict(exact, onboardingVersionId='bad'), False),
        (dict(exact, ifObservationVersion='sha256:' + 'f' * 64), True),
        (dict(latest, ifObservationVersion='sha256:' + 'f' * 64), True),
        (dict(latest, ifObservationVersion='private-source-value'), False),
    ]:
        assert gateway.is_valid(dict(body, Arguments=args)) == tool.is_valid(args) == allowed


def semantic_review_batch_cases():
    """59j wire arguments shared by the contract, Lua and HTTP gates."""
    key = {'commandKey': 'idem'}
    context = {'reviewContextRef': 'a' * 64}
    batch = {'reviewBatchId': '11111111-1111-4111-8111-111111111111'}
    revision = {'revisionId': '22222222-2222-4222-8222-222222222222'}
    item = dict(revision, expectedRowVersion=0, validationRunId='33333333-3333-4333-8333-333333333333')
    single = key | item
    add = dict(key | context, batchAction='ADD', item=item)
    remove = dict(key | context, batchAction='REMOVE', item=revision)
    submit = dict(key | context | batch, batchAction='SUBMIT')
    approval = [single, add, remove, submit, dict(submit, batchAction='RESUBMIT')]
    selectors = [key, context, batch]
    read = selectors + [dict(s, expectedVersion='b' * 64) for s in selectors]
    return {
        'ouf.semantic.approval.request': (approval, [
            dict(submit, batchAction='UNKNOWN'), dict(add, item=dict(revision, expectedRowVersion=0)),
            add | revision, submit | revision, {k: v for k, v in submit.items() if k != 'reviewBatchId'},
            dict(remove, item=dict(revision, expectedRowVersion=0)), dict(add, batchAction='SUBMIT'),
            dict(submit, reviewBatchId='bad'), dict(add, item=dict(item, validationRunId='bad')),
            dict(add, reviewContextRef='a' * 64 + '\n'), dict(single, commandKey='idem\n'),
            dict(add, item=dict(item, revisionId=item['revisionId'] + '\n')),
            dict(single, revisionId='bad'), dict(add, reviewContextRef='g' * 64),
            dict(add, reviewContextRef='a' * 63), dict(submit, expectedVersion='b' * 64),
            *[dict(a, analysisId='c' * 64) for a in approval],
        ]),
        'ouf.semantic.proposal.read': (read + [
            dict(key, includeState=True), dict(batch, itemsOffset=0), dict(batch, itemsOffset=4095),
            dict(batch, expectedVersion='b' * 64, itemsOffset=10),
        ], [
            dict(key, expectedVersion='b' * 64 + '\n'), {'commandKey': 'idem\n'},
            {'reviewBatchId': batch['reviewBatchId'] + '\n'},
            key | context, batch | context, batch | key, dict(batch, includeState=True),
            dict(key, expectedVersion='private-source-value'), dict(batch, reviewBatchId='bad'),
            *[{'reviewContextRef': ref} for ref in ('g' * 64, 'a' * 63, 'a' * 65, 'a' * 64 + '\n')],
            *[dict(batch, itemsOffset=value) for value in (-1, 4096, 1.5, '0')],
            dict(key, itemsOffset=0), dict(context, itemsOffset=0),
            *[dict(s, analysisId='c' * 64) for s in selectors],
        ]),
    }


def semantic_candidate_cases():
    legacy = {'requestId': '11111111-1111-4111-8111-111111111111'}
    page = dict(legacy, projection='COMPACT', limit=64, cursor='A' * 88, includeState=True)
    return (
        [legacy, dict(legacy, includeState=True), dict(legacy, projection='COMPACT'),
         dict(legacy, cursor=page['cursor']), dict(legacy, limit=1), page, dict(page, cursor='next.page=')],
        [dict(legacy, includeState='true'), {'includeState': True}, {'projection': 'COMPACT'},
         dict(page, analysisId='a' * 64), dict(page, limit=0), dict(page, limit=65),
         dict(page, limit=1.5), dict(page, projection='FULL'), dict(page, cursor='A' * 257),
         dict(page, cursor='A' * 87 + '\n')],
    )


def wave2_dispatch_cases(routes=()):
    exact = review_request('review-read')['Arguments']
    latest = {'sourceId': exact['sourceId'], 'view': 'LATEST'}
    checksum = 'a' * 64
    condition = {'ifObservationVersion': 'sha256:' + checksum}
    asset = '11111111-1111-4111-8111-111111111111'
    other = '22222222-2222-4222-8222-222222222222'
    cases = {
        EXECUTE_PATH + '/semantic/discovery/candidates': (
            '/api/internal/v1/semantic/discovery/candidates', *semantic_candidate_cases(),
        ),
        HANDOFF_URI: (
            '/api/internal/v1/onboarding/managed-file-mcp/handoff',
            [{'handoffId': asset}], [{}, {'handoffId': 'private-source-value'}, {'commandKey': asset}],
        ),
        HANDOFF_URI + '-issue': (
            '/api/internal/v1/onboarding/managed-file-mcp/handoff-issue',
            [{'commandKey': asset}], [{}, {'commandKey': 'private-source-value'}, {'handoffId': asset}],
        ),
        PREVIEW_URI: (
            '/api/internal/v1/onboarding/managed-file-mcp/preview',
            [{'assetId': asset, 'profileId': other}, {'assetId': asset, 'jobId': other},
             {'view': 'UNITS', 'profileId': asset, 'offset': 1, 'limit': 2},
             {'view': 'UNIT', 'profileId': asset, 'unitRef': 'sheet:0', 'offset': 2, 'limit': 3},
             {'view': 'UNIT', 'profileId': asset, 'unitRef': 'sheet:0', 'distinctValuesCursor': 'page2'}],
            [{'assetId': asset, 'profileId': other, 'jobId': other}],
        ),
        REVIEW_READ_URI: (
            '/api/internal/v1/onboarding/managed-file-mcp/review-read',
            [exact, latest, dict(exact, **condition), dict(latest, **condition)],
            [dict(exact, view='LATEST'), {'sourceId': exact['sourceId']},
             dict(latest, view='private-source-value'), dict(exact, onboardingVersionId='private-source-value'),
             dict(latest, ifObservationVersion='private-source-value')],
        ),
        SEMANTIC_READ_URI: (
            '/api/semantic/v1/proposal-commands/read',
            *semantic_review_batch_cases()['ouf.semantic.proposal.read'],
        ),
    }
    contracts = capability_contracts()
    for uri, cap, argument in [
        (PREVIEW_URI, 'ouf.managed-source.preview', 'distinctValuesCursor'),
        (SEMANTIC_READ_URI, 'ouf.semantic.proposal.read', 'includeState'),
    ]:
        if argument not in contracts[cap]['inputSchema']['properties']:
            _, accepted, rejected = cases[uri]
            rejected.append(dict(accepted[0], **{argument: 'private-source-value'}))
    for route in routes:
        if route['id'] == 'semantic-proposal-review':
            cases[route['uri']] = ('/api/semantic/v1/proposal-commands/review',
                                   *semantic_review_batch_cases()['ouf.semantic.approval.request'])
        elif route['id'] in SEMANTIC_MCP_IDS:
            cases[route['uri']] = semantic_mcp_case(route['id'])
        if route['id'] in THS_LINK_DISPATCH_CASES:
            cases[route['uri']] = THS_LINK_DISPATCH_CASES[route['id']]
        if route['id'] == 'mcp-semantic-search':
            cases[route['uri']] = ('/api/internal/v1/semantic/consultation/search',
                                   [{'q': 'quantità', 'type': 'DATATYPE'}],
                                   [{'q': 'quantità', 'analysisId': checksum}, {'q': 'x', 'type': 'UNKNOWN'}])
        if route['id'] == 'mcp-semantic-search-batch':
            intent = {'intentId': 'i0', 'intent': 'quantità', 'context': {},
                      'preferredLanguages': ['it', 'en'], 'requestedArtifactType': 'DATATYPE'}
            batch = {'contract': 'ouf.semantic.published-batch.v1', 'limitPerIntent': 3, 'intents': [intent]}
            pin = '11111111-1111-4111-8111-111111111111'
            accepted = [batch]
            rejected = [dict(batch, limitPerIntent=9), dict(batch, intents=[dict(intent, context=None)]),
                        dict(batch, publicationSetId=pin + '0'), dict(batch, publicationSetId=None),
                        dict(batch, intents=[dict(intent, publicationSetId=pin)])]
            (accepted if any(r['id'] == 'row-model-reconcile' for r in routes) else rejected).append(
                dict(batch, publicationSetId=pin))
            cases[route['uri']] = ('/api/internal/v1/semantic/consultation/search-batch', accepted, rejected)
    return cases


def test_wave2_dispatch_cases_match_the_pinned_manifest():
    _, profiles = dispatch_profiles()
    routes = {route['uri']: route for route in profiles}
    for uri, (owner, accepted, rejected) in wave2_dispatch_cases(profiles).items():
        route = routes[uri]
        assert route['plugins']['proxy-rewrite']['uri'] == owner
        validation = route['plugins']['request-validation']
        assert validation['rejected_msg'] == INVALID_TOOL_ARGUMENTS
        schema = validation['body_schema']
        gateway = Draft7Validator(schema, format_checker=FormatChecker())
        source = (picker_contract(route['id'])[PICKER_ROUTES[route['id']][1]] if route['id'] in PICKER_ROUTES
                  else capability_contracts()[bound_capability(schema)]['inputSchema'])
        tool = Draft7Validator(dispatch_input_schema(bound_capability(schema), source), format_checker=FormatChecker())
        for allowed, arguments_list in [(True, accepted), (False, rejected)]:
            for arguments in arguments_list:
                assert gateway.is_valid(dispatch_body(schema, arguments)) == tool.is_valid(arguments) == allowed
