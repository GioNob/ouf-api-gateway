"""Real APISIX/OIDC/Lua gate. Opt-in locally; mandatory in GitHub Actions.

Synthetic issuer and owner use HTTP only inside the isolated CI job. Production
materialization keeps HTTPS discovery with certificate verification enabled.
"""
import base64
import copy
import contextlib
from dataclasses import replace
import hashlib
import hmac
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
import yaml

from tools.materialize_object_search import materialize
from tests.test_dispatch_schema_contract import (
    THS_LINK_DISPATCH_CASES, dispatch_body, dispatch_profiles, is_dispatch,
    wave2_dispatch_cases,
)
from tests.test_execute_delegation import runtime, envelope
from tests.test_release_family_handoff_outcomes import NOT_FOUND, RATE_PROFILE, check_handoff_outcome_http
from tests.test_release_family_onboarding_mcp import check_onboarding_http, reply_onboarding_owner
from tests.test_release_family_semantic_mcp import check_denied_dispatch, check_owner_receipt
from tests.release_bundle_fixture import (ONBOARDING_IDS, READ_OPERATIONS_IDS, SEMANTIC_MCP_IDS, R2B_ROUTE_IDS,
                                          RELEASE_ROUTE_IDS, SEARCH_IDS, THS_OWNER_IDS, THS_RECOVERY_IDS, TABLE_REVIEW_IDS,
                                          ci_profile, load_release_routes, row_model_profile, source_api_profile)
from tests.public_mcp_fixture import LEGACY_METADATA_PROBE, check_public_mcp_http
from tools.release_family_public_mcp import oauth_profile_values
from tests.test_release_family_ths_owner_api import HTTP_CASES, check_owner_http
from tests.test_csv_release_routes import ACCESS_COMMAND, ACCESS_OWNER, ACCESS_PAGE, ACCESS_SCOPE
from tests.test_schema_change_routes import EVENTS, NOTICE_ID_VALUE, event, predecessor_event
from tools.release_family_handoff_outcomes import PATH_PREFIX as HANDOFF_PREFIX, ROUTE_ID as HANDOFF_OUTCOME_ID
from tools.analysis_batch_protocol import INSTALLATION_V2, INSTALLATION_V3, verify_start
from tools.csv_lua import lua_source
from tools import large_files
from tools.release_family_public_mcp import BATCH_START_KEY, ENDPOINT_ID, PUBLIC_IDS
from tools.release_family_row_model import MANAGED_REVIEW, PRIVATE_EXECUTE, V2_ROUTES
from tools.release_family_source_api import (
    ADAPTER, CONTROL_PATHS, DELTA_ID, FETCH_ID, FETCH_PATH, NOTICE_ID, NOTICE_HUMAN_READ_ID,
    NOTICE_READ_CAPABILITY, NOTICE_READ_ID, NOTICE_READ_OWNER_PATH, NOTICE_READ_PATH, REVISION_ID, dispatch_declarations,
    upstream_tls_configuration,
)
from tools.gateway_release_bundle import generate, release_resources
from tools.materialize_onboarding_review import RECOVERY_PAGE_ID, RUN_ROUTES
from tools.mcp_dispatch_contract import INVALID_TOOL_ARGUMENTS, PICKER_ROUTES, bound_capability, capability_contracts, picker_contract
from tools import source_api_adapter as source_api
from tools.release_family_codelist_doubts import (
    COUNT_ID as DOUBTS_COUNT_ID, OWNER as DOUBTS_OWNER, PAGE as DOUBTS_PAGE, resources as codelist_doubt_resources,
)
from tools.release_family_lot_bulk import CUSTODY, IDS as LOT_BULK_IDS


DOUBT_IDS = {item['id'] for item in codelist_doubt_resources(release_resources())}
R2B_GET = '/api/semantic/v1/references:resolve'
R2B_CASES = {
    '/api/internal/v1/lake/objects': ('POST', 'datalake.write'),
    '/api/internal/v1/handoffs': ('POST', 'udp.candidate.write'),
    R2B_GET: ('GET', 'ouf.semantic.read'),
    R2B_GET + '-batch': ('POST', 'ouf.semantic.read'),
}
REGISTRATION_ENDPOINT = 'https://catalogue.example.invalid'
REGISTRATION_REF = 'gateway://sources/conversation-lab'
BATCH_START_HEADER = 'X-OUF-Analysis-Batch-Start'
TABLE_REVIEW = '/api/internal/v1/mcp/table-review/'


def source_bundle_options(bundle, *, conversation, schema_change):
    """Keep the original batch signer and row-model schemas when adding probe routes."""
    routes = {row['id']: row['body'] for row in bundle['resources']}
    hooks = routes[ENDPOINT_ID]['plugins']['serverless-post-function']['functions']
    signed_rows = any('local ROW_MODEL = true' in code for code in hooks)
    v2 = 'row-model-reconcile' in routes
    version = 'row-model-csv-version-start' in routes
    v3_signer = lua_source('issue_analysis_batch_start.lua', csv=signed_rows and v2, batch_v3=True, csv_version=version)
    contract = INSTALLATION_V3 if any(v3_signer in code for code in hooks) else INSTALLATION_V2
    assess = routes['row-model-assess']['plugins']['request-validation']['body_schema'] if v2 else {}
    check = routes['row-model-ingestion-mapping-compatibility']['plugins']['request-validation']['body_schema'] if v2 else {}
    concurrency = large_files.DEFAULT_CONCURRENCY
    asset = check['properties']['asset']['properties'] if v2 else {}
    rows = (asset['rows']['maximum'] if version else asset['rowHashes']['maxItems']) if v2 else 10_000
    if rows > 10_000:
        admission = routes['row-model-ingestion-mapping-compatibility']['plugins']['serverless-pre-function']['functions'][0]
        if admission == large_files.admission(1, exchange=False):
            concurrency = 1
    public = routes.get('public-open-data')
    extra = dict(open_data=True, open_data_prefix=public['uri'].removesuffix('/*'),
                 open_data_file_stem=public['labels']['ouf-file-stem']) if public else {}
    if 'public-open-data-object-refusal' in routes:
        extra['open_data_object_url'] = True
    if 'ths-table-review-read' in routes:
        extra['table_review'] = True
    if 'certificate-settings' in json.dumps(routes.get('trusted-human-onboarding-review', {})):
        extra['certificate_settings'] = True
    if 'codelist-open' in routes:
        labels = routes['codelist-open']['labels']
        extra.update(codelist_v3='ouf-contract-v2-sha256' in labels,
                     codelist_v2='ouf-contract-v1-sha256' in labels)
    if v2:
        readers = 'row-model-assess-ready' in routes
        typed = 'readerProofsContract' in json.dumps(routes['row-model-create'])
        extra.update(csv_reader_proofs=typed, csv_reader_drain=readers and not typed)
    if version:
        slots = routes['row-model-csv-version-start']['plugins']['serverless-pre-function']['functions']
        if large_files.admission(1, False, pool='ouf.csv.comparisons') in slots:
            concurrency = 1
    return dict(**extra, include_source_api=True, include_source_api_conversation=conversation, csv_concurrency=concurrency,
                include_handoff_outcome_read=True, include_schema_change=schema_change,
                include_analysis_batch_start=any(p['name'] == BATCH_START_KEY for p in bundle['placeholders']),
                analysis_batch_contract=contract, include_row_model=signed_rows, include_row_model_v2=v2,
                include_row_model_exchange='row-model-udp-onboarding-withdrawals' in routes,
                references='row-model-udp-onboarding-references' in routes,
                csv_external_discovery_v2='ouf-discovery-v2' in routes['mcp-semantic-discovery-request']['labels'],
                verified_meaning_terms='ouf-verify-port' in routes['mcp-semantic-discovery-request']['labels'],
                csv_meaning_review=v2 and 'meaningOffers' in json.dumps(routes['row-model-propose']),
                column_meaning='ouf-schema-semantic-search-batch-v2' in routes['mcp-semantic-search-batch']['labels'],
                publishedData='ths-published-data-read' in routes, codelist_doubts=DOUBTS_COUNT_ID in routes,
                lot_bulk='lot-bulk-group' in routes,
                csv_version=version, csv_max_rows=rows,
                csv_local_key='"LOCAL_KEY"' in json.dumps(assess))


def check_table_review_http(request, token, client, calls):
    root = TABLE_REVIEW + str(uuid4())
    for action in ('read', 'patch', 'submit', 'confirm'):
        scope = 'ouf.source.analysis.table-review.' + action
        read = action == 'read'
        path = root + ('?limit=8&maxBytes=8192&cursor=next_1' if read else '/' + action)
        body = None if read else b'{"commandKey":"same","expectedRevision":1}'.ljust(32768)
        method = 'GET' if read else 'POST'
        bearer = token(azp=client, scope=scope)
        status, _ = request(method, path, body, bearer, 'forged')
        assert status == 200
        assert calls.pop() == (method, path, body or b'', client, scope, True)
        assert request(method, path, body, token(azp=client))[0] == 403
        assert request(method, path, body, token(scope=scope))[0] == 403
        assert request(method, path, body, token('AI_AGENT', azp=client, scope=scope))[0] == 403
        if not read:
            assert request(method, path, body + b' ', bearer)[0] == 413
        assert not calls
        status, _, headers = request(method, path, body, bearer, with_headers=True,
                                     extra_headers={'X-Test-Disconnect': '1'})
        assert status == 502 and headers['Retry-After'] == '5'
        assert len(calls) == 1
        calls.clear()


def check_doubts_http(request, token):
    """The values need the person's own bearer and both scopes to decide. The page receives neither identity header."""
    contract, list_id = 'ouf.codelist-doubts.v1', str(uuid4())
    read = dict(contract=contract, listId=list_id, page=1)
    approve = dict(read, commandKey=str(uuid4()), choices=[dict(doubtId=str(uuid4()), iri=None)] * 50)
    scopes = 'codelist.doubt.read codelist.doubt.decide'
    forged = {'X-OUF-Principal-ID': 'forged'}
    for operation, body in (('read', read), ('approve', approve)):
        path = DOUBTS_OWNER + operation
        status, raw = request('POST', path, body, token(scope=scopes), extra_headers=forged)
        assert status == 200, (operation, status)
        reply = json.loads(raw)
        assert json.loads(reply['wire']) == body and 'authorization' in reply['headers']
        assert 'x-ouf-principal-id' not in reply['headers']
        assert request('POST', path, body)[0] == 401
        assert request('POST', path, body, token('SERVICE', scope=scopes))[0] == 403
        assert request('POST', path, body, token(scope='mcp.connect codelist.doubt.count'))[0] == 403
        assert request('POST', path, dict(body, all=True), token(scope=scopes))[0] == 400
    assert request('POST', DOUBTS_OWNER + 'approve', approve, token(scope='codelist.doubt.read'))[0] == 403
    status, raw = request('POST', DOUBTS_PAGE + 'api/approve', approve, token(scope=scopes), extra_headers=forged)
    assert status == 200 and not {'authorization', 'x-ouf-principal-id'} & json.loads(raw)['headers'].keys()
    assert request('POST', DOUBTS_PAGE + 'api/page', {}, token(scope=scopes))[0] == 404


def check_batch_start_http(request, token, installation, key, *, contract=INSTALLATION_V2,
                           row_model=False, row_model_v2=False):
    settings = SimpleNamespace(installation=installation['installationId'], issuer=installation['issuerUrl'],
                               audience=installation['gatewayAudience'], workload=installation['mcpServiceIdentity'],
                               start_key=key.encode('ascii'), contract=contract, row_model_enabled=row_model,
                               row_model_v2_enabled=row_model_v2)
    auth_time = int(time.time()) - 1
    human = token(auth_time=auth_time, scope='mcp.connect ouf.managed-source.preview')
    forged = {BATCH_START_HEADER: 'fixture-forged'}
    profile, asset = str(uuid4()), str(uuid4())
    schema = hashlib.sha256(b'fixture profile').hexdigest()
    cases = [(None, False), ('collection:0', False), ('table:0', False), ('sheet:3', False),
             ('table:0', True), ('sheet:3', True)]
    if row_model:
        cases.insert(0, ('collection:0', True))
    for unit, compact in cases:
        plan = dict(mode='BATCH_V1', commandKey=str(uuid4()))
        if compact and unit == 'collection:0':
            plan.update(discoveryKind='API_SCHEMA', discoveryVersion=1)
        elif compact:
            plan.update(tableDiscoveryVersion=1, assetId=asset)
        elif unit != 'collection:0':
            plan.update(assetId=asset, profileId=profile, schemaHash=schema)
        if unit:
            plan['unitProfileRef'] = dict(unitRef=unit, profileId=profile, profileVersion=2, schemaHash='sha256:' + schema)
        args = dict(plan, descriptions={'0': 'Fixture'}, rowClass='urn:fixture:Row') if unit in ('table:0', 'sheet:3') else plan
        rpc = dict(jsonrpc='2.0', id=1, method='tools/call', params=dict(name='source.analysis.plan', arguments=args))
        status, raw = request('POST', '/mcp', rpc, human, extra_headers=forged)
        assert status == 200
        reply = json.loads(raw)
        assert reply['request'] == rpc
        start = verify_start(reply['batchStart'], settings, time.time_ns() // 1_000_000)
        assert start['plan'] == plan and start['authTime'] == auth_time

    assert request('POST', '/mcp', rpc, extra_headers=forged)[0] == 401
    assert request('POST', '/mcp', rpc, token('SERVICE', scope='mcp.connect', auth_time=auth_time))[0] == 403
    args['schemaHash'] = '0' * 64
    assert request('POST', '/mcp', rpc, human)[0] == 400
    args['mode'] = 'INTERACTIVE'
    status, raw = request('POST', '/mcp', rpc, human, extra_headers=forged)
    assert status == 200 and 'batchStart' not in json.loads(raw)


def start_source_api_fixture(folder, owners, profile, bindings_key=None):
    from tests.test_source_api_adapter import Env, KEY
    from tests.source_api_vertical_fixture import make_pki

    path = Path(folder, 'source-api')
    path.mkdir()
    env = Env(path)
    owners.callback(env.vertical.close)
    admission = source_api.Admission(profile['installationId'], profile['gateway.issuerUrl'],
        profile['gateway.requiredAudience'], profile['gateway.sourceApi.fetchScope'],
        {role: profile['iam.workloadClients.' + role.lower()] for role in source_api.ROLES})
    config = replace(env.config, admission=admission,
                     mcp_workload=profile['iam.workloadClients.mcpServer'] if bindings_key else None,
                     bindings_receipt_key=bindings_key,
                     registration_endpoints={REGISTRATION_REF: REGISTRATION_ENDPOINT} if bindings_key else {})
    env.write_publications(installation=admission.installation)
    pki = path / 'adapter-pki'
    pki.mkdir()
    ca, certificate, key = make_pki(pki, profile['services.bindings.' + ADAPTER])
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificate, key)
    server = owners.enter_context(source_api.BoundedTLSServer(('127.0.0.1', 0), config, tls, 4,
        resolver=env.network.resolver, connection_factory=env.network.connection_factory, limiter=env.limiter))
    profile['services.ports.' + ADAPTER] = server.server_port
    receipts = path / 'receipts'
    handler = server.RequestHandlerClass

    class CaptureReceipt(handler):
        def do_POST(self):
            with receipts.open('a', encoding='ascii') as stream:
                stream.write(self.headers.get(source_api.HEADER, '') + '\n')
            super().do_POST()

    server.RequestHandlerClass = CaptureReceipt
    threading.Thread(target=server.serve_forever, daemon=True).start()
    owners.callback(server.shutdown)
    return (ca, env, admission, receipts, KEY), tls


def check_source_api_http(request, token, stack, profile):
    from tests.source_api_vertical_fixture import default_reply

    _, env, admission, receipts, key = stack
    scope = admission.scope
    ingest = admission.workloads['INGESTION']
    onboard = admission.workloads['ONBOARDING']
    body = env.body({'resource': 'COLLECTIONS'}) + b'\n '
    for bearer in (token('HUMAN', azp=ingest, scope=scope), token('SERVICE', scope=scope),
                   token('SERVICE', azp=ingest, scope='other.scope'),
                   token('SERVICE', azp=ingest, client_id=onboard, scope=scope),
                   token('SERVICE', azp=ingest, aud='other-audience', scope=scope)):
        assert request('POST', FETCH_PATH, body, bearer)[0] in (401, 403)
    assert not receipts.exists() and not env.vertical.requests
    assert request('POST', FETCH_PATH + '?extra=1', body, token('SERVICE', azp=ingest, scope=scope))[0] == 400
    assert not receipts.exists()

    cases = [
        ('ONBOARDING', body.ljust(source_api.MAX_REQUEST_BYTES), '/collections'),
        ('ONBOARDING', env.body({'resource': 'SCHEMA', 'collection': 'edicole'}), '/collections/edicole/schema'),
        ('INGESTION', env.body({'resource': 'ITEMS', 'collection': 'edicole', 'mode': 'CURSOR',
                                'cursor': 'page+1/='}), '/collections/edicole/items?mode=CURSOR&cursor=page%2B1%2F%3D'),
    ]
    env.write_publications(installation=admission.installation)
    for index, (role, exact, path) in enumerate(cases):
        status, payload, headers = request('POST', FETCH_PATH, exact,
            token('SERVICE', azp=admission.workloads[role], scope=scope), with_headers=True,
            extra_headers={source_api.HEADER: 'forged', 'Cookie': 'untrusted', 'X-OUF-Tenant-ID': 'foreign'})
        expected = default_reply(path)
        assert status == 200 and payload == expected.body
        assert headers['X-Ouf-Source-Schema-Version'] == dict(expected.headers)['X-Schema-Version']
        assert int(headers['X-RateLimit-Remaining']) == profile['gateway.rateLimits.sourceApiFetch.count'] - index - 1
        assert env.vertical.requests[-1]['path'] == path
        assert dict(env.vertical.requests[-1]['headers'])['authorization'] == 'Bearer ' + env.credential_token
        signed = receipts.read_text(encoding='ascii').splitlines()[-1]
        encoded = signed.split('.')[0]
        claims = json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
        assert signed == source_api.sign_receipt(key, claims)
        assert source_api.verify_receipt(admission, key, signed, 'POST', FETCH_PATH, exact) == ('tenant-a', role)
        with pytest.raises(source_api.AdmissionDenied):
            source_api.verify_receipt(admission, key, signed, 'POST', FETCH_PATH, exact + b' ')

    for exact, bearer, expected in (
        (cases[-1][1], token('SERVICE', azp=onboard, scope=scope), 403),
        (body, token('SERVICE', azp=ingest, scope=scope, tenant_id='foreign'), 403),
        (env.body({'resource': 'SCHEMA', 'collection': '../admin'}), token('SERVICE', azp=ingest, scope=scope), 400),
    ):
        assert request('POST', FETCH_PATH, exact, bearer)[0] == expected
    assert len(env.vertical.requests) == len(cases)

    # The transport emits one request per admitted call. The edge rejects the rest.
    bearer = token('SERVICE', azp=ingest, scope=scope)
    quota = profile['gateway.rateLimits.sourceApiFetch.count']
    for _ in range(quota - len(cases) - 3):
        assert request('POST', FETCH_PATH, body, bearer)[0] == 200
    assert request('POST', FETCH_PATH, body, bearer)[0] == 429
    assert len(env.vertical.requests) == quota - 3


def check_source_api_conversation_http(routes, request, post, token, stack, profile, owner_calls):
    from tests.test_source_api_adapter import REF, private, registry

    _, vertical, admission, _, _ = stack
    control = {operation: path for path, operation in CONTROL_PATHS.items()}
    staged = registry()
    binding = next(entry for entry in staged['bindings'] if entry['bindingRef'] == REF)
    staged['bindings'].append(dict(binding, bindingRef=REGISTRATION_REF, credentialRef='secret://custody-slot'))
    vertical.write_registry(staged)
    owner = token('SERVICE', azp=admission.workloads['ONBOARDING'], scope=admission.scope)
    status, raw = request('POST', control['resolve'], {'endpoint': REGISTRATION_ENDPOINT}, owner)
    assert status == 200
    refs = json.loads(raw)
    assert refs == {'bindingRef': REGISTRATION_REF, 'credentialRef': 'secret://custody-slot'}
    assert request('POST', control['confirm'], refs, owner)[0] == 403
    private(vertical.tmp / 'secrets' / 'custody-slot', vertical.credential_token + '\n')
    assert request('POST', control['confirm'], refs, owner)[0] == 200
    windows = [request('POST', control['quota'], {'bindingRef': REGISTRATION_REF, 'collection': name}, owner)
               for name in ('edicole', 'cantieri')]
    assert windows[0][0] == 200 and windows[0] == windows[1]
    assert vertical.credential_token.encode() not in windows[0][1]

    endpoints = {route['id']: route for route in routes}
    registration = endpoints['mcp-source-api-registration-prepare']
    route = registration['uri']
    schema = registration['plugins']['request-validation']['body_schema']
    cap = 'ouf.source.api.registration.prepare'
    status, raw = post('/mcp', {}, token(scope='mcp.connect ' + cap))
    assert status == 200
    proof = json.loads(raw)['proof']
    key = '11111111-1111-4111-8111-111111111111'
    supplied = dispatch_body(schema, {'endpoint': REGISTRATION_ENDPOINT, 'commandKey': key})
    bearer = token('SERVICE')
    before = len(owner_calls)
    for args in ({'password': vertical.credential_token}, {'endpoint': vertical.credential_token}):
        status, raw = post(route, {**supplied, 'Arguments': {**supplied['Arguments'], **args}}, bearer, proof)
        assert status == 422 and json.loads(raw)['code'] == 'ONB_API_PLAINTEXT_FORBIDDEN'
        assert vertical.credential_token.encode() not in raw
    assert len(owner_calls) == before
    assert post(route, supplied, bearer, proof)[0] == 200
    owner_path, wire, headers = owner_calls[-1]
    assert owner_path.endswith('/registration/prepare') and json.loads(wire) == supplied
    assert not {'authorization', 'x-ouf-delegation'} & headers.keys()
    encoded, _ = headers['x-ouf-source-api-receipt'].split('.')
    claims = json.loads(base64.urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
    assert claims['bodyHash'] == hashlib.sha256(wire).hexdigest() and claims['path'] == owner_path
    assert vertical.credential_token.encode() not in wire

    path_args = {
        'collections-read': {'bindingRef': REF, 'practiceRef': 'practice-a'},
        'collections-select': {'practiceRef': 'practice-a', 'bindingRef': REF,
                               'collections': ['edicole', 'cantieri'], 'expectedVersion': 1, 'commandKey': key},
        'prepare': {'bindingRef': REF, 'collection': 'edicole', 'sourceId': 'source-a', 'name': 'Edicole',
                    'owner': 'owner-a', 'commandKey': key},
        'read': {'view': 'OPEN'},
        'cadence-set': {'practiceRef': 'practice-a', 'collection': 'edicole', 'sourceId': 'source-a',
                        'onboardingVersionId': 'version-a', 'expectedVersion': 2, 'pollInterval': 'PT1H',
                        'commandKey': key},
    }
    for suffix, arguments in path_args.items():
        definition = endpoints['mcp-source-api-' + suffix]
        schema = definition['plugins']['request-validation']['body_schema']
        body = dispatch_body(schema, arguments)
        status, raw = post('/mcp', {}, token(scope='mcp.connect ' + body['CapabilityID']))
        assert status == 200
        proof = json.loads(raw)['proof']
        if suffix == 'prepare':
            before = len(owner_calls)
            for field in ('name', 'owner'):
                rejected = {**body, 'Arguments': {**arguments, field: vertical.credential_token}}
                status, raw = post(definition['uri'], rejected, bearer, proof)
                assert status == 422 and json.loads(raw)['code'] == 'ONB_API_PLAINTEXT_FORBIDDEN'
                assert vertical.credential_token.encode() not in raw
            assert len(owner_calls) == before
        assert post(definition['uri'], body, bearer, proof)[0] == 200
        assert json.loads(owner_calls[-1][1]) == body

    listing = endpoints['mcp-source-api-bindings-read']
    scope = 'mcp.connect ' + source_api.BINDINGS_CAPABILITY
    status, raw = post('/mcp', {}, token(scope=scope))
    assert status == 200
    proof = json.loads(raw)['proof']
    status, raw = post(listing['uri'], dispatch_body(listing['plugins']['request-validation']['body_schema'], {}),
                       bearer, proof)
    assert status == 200 and {REF, REGISTRATION_REF} <= {item['bindingRef'] for item in json.loads(raw)['bindings']}
    assert b'credentialRef' not in raw and vertical.credential_token.encode() not in raw

    delta = endpoints[DELTA_ID]
    status, raw = post('/mcp', {}, token(scope='mcp.connect ouf.ingestion.delta.read ingestion.operations.read'))
    assert status == 200
    proof = json.loads(raw)['proof']
    args = {'sourceId': 'source-a'}
    body = dispatch_body(delta['plugins']['request-validation']['body_schema'], args)
    assert post(delta['uri'], body, bearer, proof)[0] == 200
    owner_path, wire, headers = owner_calls[-1]
    assert owner_path == '/api/internal/v1/ingestion/operations/delta' and json.loads(wire) == args
    assert 'authorization' not in headers and 'x-ouf-ingestion-read-receipt' in headers

    notice_path = '/api/onboarding/v1/sources/source-a/schema-surveillance'
    if NOTICE_READ_ID in endpoints:
        check_schema_change_http(endpoints, request, post, token, profile, owner_calls, notice_path)
        return
    notice = {'incidentKey': 'ingestion:tenant-a:source-a:observation', 'state': 'OPEN',
              'expectedSchemaRef': 'schema:approved', 'frozenCheckpointRef': 'api-position:scope-a/0',
              'observedAt': '2026-01-01T00:00:00Z', 'differences': [], 'observationPolls': 1,
              'observedSchema': {'schemaVersion': 'a' * 64, 'fieldsSha256': 'b' * 64, 'fields': []}}
    scope = profile['gateway.sourceApi.schemaNoticeScope']
    producer = token('SERVICE', azp=admission.workloads['INGESTION'], scope=scope)
    before = len(owner_calls)
    assert request('POST', notice_path, notice, owner)[0] in (401, 403)
    assert request('POST', notice_path, {**notice, 'incidentKey': 'ingestion:other:source-a:observation'},
                   producer)[0] == 400
    assert request('POST', notice_path, {**notice, 'observedSchema': {'schemaVersion': 'v1', 'fieldsSha256': 'bad'}},
                   producer)[0] == 400
    assert len(owner_calls) == before
    observation = hashlib.sha256(json.dumps(['a' * 64, 'b' * 64], separators=(',', ':')).encode()).hexdigest()
    for state in ('OPEN', 'UPDATE', 'RESOLVED'):
        event = {**notice, 'state': state}
        report = {'detail': event, 'observedSchemaRef': 'api-schema:scope-a/' + observation,
                  'observedFingerprint': 'b' * 64, 'classification': 'UNKNOWN'}
        for payload in ((event,) if state == 'OPEN' else (event, report)):
            status, raw = request('POST', notice_path, payload, producer)
            assert status == 200 and json.loads(raw)['detail']['incidentKey'] == notice['incidentKey']
            assert json.loads(owner_calls[-1][1]) == report
            assert owner_calls[-1][2]['x-ouf-tenant-id'] == 'tenant-a'
            assert 'authorization' not in owner_calls[-1][2]
    unverified = {**notice, 'observedSchema': {'schemaVersion': 'v2', 'fieldsSha256': None}}
    assert request('POST', notice_path, unverified, producer)[0] == 200
    observation = hashlib.sha256(b'["v2",null]').hexdigest()
    assert json.loads(owner_calls[-1][1]) == {
        'detail': unverified, 'observedSchemaRef': 'api-schema:scope-a/' + observation,
        'observedFingerprint': 'unverified:' + observation, 'classification': 'UNKNOWN',
    }


def check_schema_change_http(routes, request, post, token, profile, owner_calls, notice_path):
    scope = profile['gateway.sourceApi.schemaNoticeScope']
    workload = profile['iam.workloadClients.ingestion']
    authorized = scope + ' ' + scope + ':tenant-a:source-a'
    producer = token('SERVICE', azp=workload, scope=authorized)
    for state in EVENTS:
        payload = event(state)
        before = len(owner_calls)
        for unauthorized in (
            token('SERVICE', azp=profile['iam.workloadClients.onboarding'], scope=authorized),
            token('SERVICE', azp=workload, scope=scope),
            token('SERVICE', azp=workload, scope=scope + ' ' + scope + ':tenant-a:source-b'),
            token('SERVICE', azp=workload, scope=authorized, tenant_id='tenant-b'),
            token(scope=authorized),
        ):
            assert request('POST', notice_path, payload, unauthorized)[0] in (401, 403), state
        assert request('POST', notice_path, {**payload, 'incidentKey': 'ingestion:tenant-a:source-b:issue-a'},
                       producer)[0] == 400, state
        assert len(owner_calls) == before, state
        for _ in range(2):
            status, raw = request('POST', notice_path, payload, producer)
            assert status == 200 and json.loads(raw) == {'noticeId': NOTICE_ID_VALUE}, state
            path, wire, headers = owner_calls[-1]
            assert path == notice_path and json.loads(wire) == payload, state
            assert headers['x-ouf-tenant-id'] == 'tenant-a' and 'authorization' not in headers, state
            assert headers['x-correlation-id'] == 'corr', state
        predecessor = predecessor_event(state)
        status, raw = request('POST', notice_path, predecessor, producer)
        assert status == 200 and json.loads(raw) == {'noticeId': NOTICE_ID_VALUE}, state
        assert json.loads(owner_calls[-1][1]) == predecessor['detail'], state
    legacy_resolution = predecessor_event('RESOLVED')
    del legacy_resolution['detail']['reason']
    before = len(owner_calls)
    status, raw = request('POST', notice_path, legacy_resolution, producer)
    assert status == 400 and json.loads(raw) == {'code': 'SOURCE_REQUEST_INVALID'}
    assert len(owner_calls) == before
    for position_state, wire_state in (('POSITION_LOST', 'POSITION_LOST'), ('SOURCE_EPOCH_CHANGED', 'EPOCH_CHANGED')):
        legacy_loss = predecessor_event('UPDATE')
        legacy_loss['detail']['positionState'] = position_state
        assert request('POST', notice_path, legacy_loss, producer)[0] == 200
        assert json.loads(owner_calls[-1][1])['positionState'] == wire_state

    before = len(owner_calls)
    assert request('POST', notice_path, event('UPDATE') | {'observationPolls': -1}, producer)[0] == 400
    assert request('POST', notice_path, event('OPEN') | {'differences': {}}, producer)[0] == 400
    legacy = predecessor_event('OPEN')
    legacy['detail']['observedSchema']['fields'] = {}
    assert request('POST', notice_path, legacy, producer)[0] == 400
    assert request('POST', notice_path, event('RESOLVED') | {'reason': 'POSITION_LOST'}, producer)[0] == 400
    assert len(owner_calls) == before
    human = token(scope=NOTICE_READ_CAPABILITY)
    assert request('GET', NOTICE_READ_PATH, bearer=producer)[0] in (401, 403)
    status, raw = request('GET', NOTICE_READ_PATH + '?state=OPEN', bearer=human)
    assert status == 200 and json.loads(raw)['notices'] == [{'noticeId': NOTICE_ID_VALUE}]
    assert not any(key.startswith('x-ouf-') for key in owner_calls[-1][2])
    status, raw = request('GET', NOTICE_READ_PATH, bearer=token(scope=NOTICE_READ_CAPABILITY, sub='revoked'))
    assert status == 200 and json.loads(raw) == {'notices': [], 'next': None, 'hasMore': False}
    reader = routes[NOTICE_READ_ID]
    before = len(owner_calls)
    body = dispatch_body(reader['plugins']['request-validation']['body_schema'], {'state': 'OPEN', 'limit': 2})
    mcp_bearer = token('SERVICE')
    status, raw = post('/mcp', {}, token(scope='mcp.connect'))
    assert status == 200
    assert post(reader['uri'], body, mcp_bearer, json.loads(raw)['proof'])[0] == 403
    assert len(owner_calls) == before
    status, raw = post('/mcp', {}, token(scope='mcp.connect ' + NOTICE_READ_CAPABILITY))
    assert status == 200
    status, raw = post(reader['uri'], body, mcp_bearer, json.loads(raw)['proof'])
    assert status == 200 and json.loads(raw)['notices'] == [{'noticeId': NOTICE_ID_VALUE}]
    path, wire, headers = owner_calls[-1]
    assert path == NOTICE_READ_OWNER_PATH and json.loads(wire) == body
    assert 'x-ouf-source-api-receipt' in headers and 'authorization' not in headers
    receipt, _ = headers['x-ouf-source-api-receipt'].split('.')
    claims = json.loads(base64.urlsafe_b64decode(receipt + '=' * (-len(receipt) % 4)))
    assert claims['capability'] == NOTICE_READ_CAPABILITY and claims['tenant'] == 'tenant-a'
    assert claims['bodyHash'] == hashlib.sha256(wire).hexdigest()


def check_r2b_mixed_window(request, token, installation, *, exchange=False):
    """GW-51D-LIVE. Observe ordering and quotas on the installed APISIX routes."""
    ingestion = installation['ingestionServiceIdentity']
    udp = installation['udpServiceIdentity']
    reference = {'semanticId': 'urn:ci:term', 'revisionId': '11111111-1111-4111-8111-111111111111',
                 'publicationSetId': '22222222-2222-4222-8222-222222222222'}
    for path, (method, scope) in R2B_CASES.items():
        target = path + '?' + urllib.parse.urlencode(reference) if method == 'GET' else path
        body = None if method == 'GET' else {}
        if path.endswith('-batch'):
            body = {'references': [reference]}

        def call(service=ingestion, actor='SERVICE', granted=scope, payload=body):
            bearer = token(actor, azp=service, scope=granted)
            return request(method, target, payload, bearer, with_headers=True)

        assert request(method, target, body)[0] == 401
        if exchange and path == '/api/internal/v1/lake/objects':
            # The private RAW binding now requires mTLS even for the correct workload.
            bearer = token('SERVICE', azp=ingestion, scope=scope, source_id='source-a')
            assert request(method, target, {'sourceId': 'source-a', 'idempotencyKey': 'idem'}, bearer)[0] == 403
            continue
        wrong_aud = token('SERVICE', azp=ingestion, scope=scope, aud='other-resource')
        assert request(method, target, body, wrong_aud)[0] in (401, 403)
        assert call(granted='other.scope')[0] == 403
        # A signed token with the correct scope reaches limit-count before the
        # access-phase workload guard. A rejected service consumes one credit.
        first, _, initial_quota = call()
        assert first == 200
        assert call(service='unlisted-client')[0] == 403
        second, _, quota = call()
        assert second == 200
        assert int(quota['X-RateLimit-Remaining']) == int(initial_quota['X-RateLimit-Remaining']) - 2
        assert call(actor='HUMAN')[0] == 403
        if path.startswith(R2B_GET):
            assert call(udp)[0] == 200
        else:
            assert call(udp)[0] == 403
        if path.endswith('-batch'):
            exact = json.dumps(body).encode().ljust(262144)
            assert call(payload=exact)[0] == 200
            status, raw, _ = call(payload=exact + b' ')
            assert status == 413 and json.loads(raw)['code'] == 'SEM_REFERENCE_BATCH_TOO_LARGE'
        status, raw, quota = call()
        assert status == 200, (path, status)
        owner = json.loads(raw)
        assert owner['path'] == target and owner['bearerPresent']
        assert owner['headers'] == {
            'x-ouf-gateway-verified': 'true', 'x-ouf-service-principal': ingestion,
            'x-ouf-actor-type': 'SERVICE', 'x-ouf-principal-id': 'service',
            'x-ouf-tenant-id': 'tenant-a', 'x-ouf-authentication-context-ref': '1',
            'x-ouf-token-issuer': installation['issuerUrl'], 'x-ouf-token-audience': installation['gatewayAudience'],
            'x-ouf-granted-scopes': scope,
        }
        assert int(quota['X-RateLimit-Limit']) == 12
        for _ in range(int(quota['X-RateLimit-Remaining'])):
            assert call()[0] == 200
        # GET and batch each have their own bucket, shared by both workloads
        # behind the same proxy. A fresh signed JWT does not reset that bucket.
        status, _, quota = call(udp if path.startswith(R2B_GET) else ingestion)
        assert status == 429
        assert int(quota['X-RateLimit-Limit']) == 12
        assert int(quota['X-RateLimit-Remaining']) == 0
        # APISIX 3.18 reports the reset in fractional seconds, for example 59.97.
        assert 0 <= float(quota['X-RateLimit-Reset']) <= 60


def check_iam_availability(request, token, iam, installation):
    """The fixture clock advances only the key snapshot, never JWT validation."""
    service = token('SERVICE', azp=installation['ingestionServiceIdentity'], scope='ouf.semantic.read')
    human = token()
    clock = 100

    def check(bearer, expected, internal=False):
        method, path, body = ('GET', R2B_GET, None) if internal else ('POST', '/mcp', {})
        status, _, headers = request(method, path, body, bearer, with_headers=True,
                                     extra_headers={'X-Fixture-Now': str(clock)})
        assert status in (expected if isinstance(expected, tuple) else (expected,)), (path, status)
        if status == 401:
            assert headers.get('WWW-Authenticate', '').startswith('Bearer')
        if expected == 503:
            assert headers.get('Retry-After') == '5' and 'WWW-Authenticate' not in headers

    iam.failed = '/discovery'
    check(None, 401)
    check(human, 503)
    iam.failed = '/jwks'
    check(service, 503, True)
    iam.failed = None
    check(service, 200, True)
    check(human, 200)
    iam.failed = '/jwks'
    check(token(exp=1), 401)
    check(token(iss='wrong'), 401)
    check(token(aud='wrong'), (401, 403))
    head, payload, signature = human.split('.')
    check('.'.join([head, payload, ('B' if signature[0] == 'A' else 'A') + signature[1:]]), 401)
    check(token(scope='wrong'), 403)
    count = iam.calls
    for i in range(20):
        check(token(kid='unknown-' + str(i)), 503)
    assert iam.calls == count + 2
    clock = 999
    check(human, 200)
    clock = 1000
    check(human, 503)
    check(service, 503, True)
    iam.failed = None
    check(human, 200)
    check(token(kid='missing'), 401)
    iam.kid = 'rotated'
    clock += 900
    check(human, 401)
    rotated = token(kid='rotated')
    check(rotated, 200)
    # Republish different RSA material under the same kid. Even the exact
    # previously verified token must now fail signature verification.
    from cryptography.hazmat.primitives.asymmetric import rsa
    from jwt.algorithms import RSAAlgorithm
    replacement = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    iam.jwk = json.loads(RSAAlgorithm.to_jwk(replacement.public_key()))
    clock += 900
    check(rotated, 401)


def wait_for_protected_routes(post, probes, timeout=60):
    """Wait for each required route to enforce OIDC before testing dispatch."""
    deadline = time.monotonic() + timeout
    pending = dict(probes)
    observed = {}
    while pending:
        for path, body in list(pending.items()):
            try:
                status, _ = post(path, body)
            except (TimeoutError, urllib.error.URLError) as error:
                if isinstance(error, urllib.error.URLError) and not isinstance(
                    error.reason, (ConnectionRefusedError, TimeoutError)
                ):
                    raise
                observed[path] = 'listener unavailable'
                continue
            observed[path] = status
            if status == 401:
                del pending[path]
            elif status != 404:
                raise AssertionError(f'expected protected APISIX route {path}, got HTTP {status}')
        if pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                missing = {path: observed[path] for path in pending}
                raise AssertionError(f'APISIX routes not ready: {missing}')
            time.sleep(min(0.5, remaining))


def test_apisix_readiness_requires_the_execute_route(monkeypatch):
    monkeypatch.setattr(time, 'sleep', lambda _: None)
    execute = '/internal/capabilities/v1/execute/semantic/create'
    outcomes = {'/mcp': iter([401]), execute: iter([404, 401])}
    calls = []

    def post(path, body):
        calls.append(path)
        return next(outcomes[path]), b''

    wait_for_protected_routes(post, {'/mcp': {}, execute: {'Arguments': {}}})
    assert calls == ['/mcp', execute, execute]


def test_apisix_readiness_reports_the_missing_route():
    execute = '/internal/capabilities/v1/execute/semantic/create'
    with pytest.raises(AssertionError, match='semantic/create.*404'):
        wait_for_protected_routes(lambda *_: (404, b''), {execute: {}}, timeout=0)


def assert_no_route_errors(container):
    logs = subprocess.check_output(['docker', 'logs', container], stderr=subprocess.STDOUT, timeout=30)
    # Some image configurations retain a regular file instead of a stderr symlink.
    logs += subprocess.check_output(['docker', 'exec', container, 'sh', '-c',
                                     'if test -f /usr/local/apisix/logs/error.log; then cat /usr/local/apisix/logs/error.log; fi'], timeout=30)
    if b'failed to check' in logs.lower():
        pytest.fail('APISIX rejected a configuration while loading the route bundle')


@pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX integration gate')
def test_real_apisix_loads_entire_csv_bundle(tmp_path, tmp_path_factory):
    from tests.test_row_model_gateway import release_routes

    routes = release_routes(tmp_path_factory, True, v2=True, exchange=True, published_data=True, open_data=True)
    config = {
        'apisix': {'node_listen': 9080, 'enable_admin': False, 'dns_resolver': ['127.0.0.1']},
        'plugins': sorted({key for r in routes.values() for key in r['plugins']}),
        'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
        'nginx_config': {'worker_processes': 1, 'envs': ['OIDC_SECRET']},
    }
    (tmp_path / 'config.yaml').write_text(yaml.safe_dump(config), encoding='utf8')
    data = yaml.safe_dump({'routes': list(routes.values())})
    (tmp_path / 'apisix.yaml').write_text(data + '\n#END\n', encoding='utf8')
    mounts = [part for file in ('config.yaml', 'apisix.yaml')
              for part in ('-v', f'{tmp_path / file}:/usr/local/apisix/conf/{file}:ro')]
    container = subprocess.check_output(
        ['docker', 'run', '--network=none', '-d', '-e', 'OIDC_SECRET=fixture-only',
         *mounts, 'apache/apisix:3.18.0-debian'], timeout=180, text=True).strip()
    # No trust marker in this isolated container. A matched route stops at
    # the first rewrite gate, before OIDC, without contacting any owner.
    probes = ['row-model-' + name for name in ('assess', 'attest', 'propose', 'lot-grant', 'lot-candidate', 'lot-run')]
    probes.extend(['row-model-udp-onboarding-visibility', 'row-model-udp-onboarding-visibility-lookup'])
    probes.extend(['row-model-udp-onboarding-open-data', 'row-model-udp-onboarding-open-data-lookup',
                   'row-model-families'])
    probes.extend(['onboarding-managed-file-read', 'r4a-udp-runtime-lake-write'])
    targets = [routes[key]['methods'][0] + ' ' + routes[key]['uri'] for key in probes]
    script = r"""
for _, uri in ipairs(require('cjson').decode([=[%s]=])) do
    local s = ngx.socket.tcp()
    s:settimeout(1000)
    assert(s:connect('127.0.0.1', 9080))
    assert(s:send(uri .. ' HTTP/1.1\r\nHost: private-host\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'))
    local status = assert(s:receive('*l'))
    s:close()
    assert(status:match('^HTTP/1.1 503 '), uri .. ' ' .. status)
end
print('ROUTES_READY')
""" % json.dumps(targets)
    try:
        for _ in range(30):
            probe = subprocess.run(['docker', 'exec', container, '/usr/local/openresty/bin/resty', '-e', script],
                                   capture_output=True, timeout=10)
            if probe.returncode == 0 and b'ROUTES_READY' in probe.stdout:
                break
            time.sleep(1)
        assert_no_route_errors(container)
        assert probe.returncode == 0 and b'ROUTES_READY' in probe.stdout, probe.stderr[-512:]
    finally:
        subprocess.run(['docker', 'rm', '-f', container], check=True, timeout=30, capture_output=True)


@pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX integration gate')
def test_real_apisix_oidc_delegation_and_execute():
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    jwk=json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()));jwk.update(kid='fixture',use='sig',alg='RS256')
    from tests.test_csv_meaning_review import PAGE, OWNER, VECTORS
    from tests.test_permission_role_contract import csv_policy
    admin_path = '/api/trusted-human/v1/authorization/permission-proposals'
    proposal_id = '11111111-2222-4333-8444-555555555555'
    card = '/trusted-human/authorization/api/proposals/' + proposal_id
    logout = '/trusted-human/authorization/logout'
    feedback = dict(entry=32, comment='<untrusted> & "review"')
    receipt_body = dict(proposalId=proposal_id, revision=1, state='REJECTED',
                        reviewOutcome='CHANGES_REQUESTED', feedback=feedback, constraintWarnings=[],
                        expiresAt='2027-01-01T10:15:00Z', approvalPath='https://example.invalid' + card)
    wait_headers = {'Retry-After': '15', 'X-OUF-Permission-Wait': 'true', 'X-OUF-Startup': 'waiting',
                    'X-OUF-Review-Actor': 'human-a', 'ETag': '"1"'}
    published_root = '/trusted-human/published-data/'
    published_ids = {'trusted-human-published-data', 'trusted-human-published-data-post', 'ths-published-data-read'}
    review_path = PAGE.removesuffix('/meanings')
    review_doc = dict(contract='ouf.csv-meaning-review.v1', confirmed=0, settled=False, conflicts=[],
                      total=len(VECTORS['meaningOffers']['columns']), columns=[])
    for column in VECTORS['meaningOffers']['columns']:
        options = [dict(optionId=o['optionId'], label=o['label'], definition=o['definition'], path=o['path'],
                        reasons=o['reasons'], reader=o['leaf']['reader'], vocabulary=None, openable=False)
                   for o in column['options']]
        review_doc['columns'].append(dict(column, title='Field', choice=None, options=options))
    csv_calls = []
    related_calls = []
    access_routes = {'trusted-human-onboarding-review', 'trusted-human-onboarding-approvals-post'}
    access_calls = []
    rt=runtime();installation=rt['x-ouf-installation'];issuer=installation['issuerUrl'];aud=installation['gatewayAudience'];workload=installation['mcpServiceIdentity']
    calls=[]
    terms_path = '/api/trusted-human/v1/semantic-published-terms'
    wave2_dispatch = wave2_dispatch_cases()
    # GW-59J-PAGE: exercise the response boundary with an exactly 100 KiB JSON page.
    page = {'itemsOffset': 0, 'items': [
        {'semanticId': f'https://example.org/{i}?' + '&' * 990,
         'reviewFeedback': {'decision': 'REJECTED', 'comment': '&' * 500}} for i in range(10)
    ]}
    # Go JSON escapes ampersands on the wire. Pad the JSON whitespace to the upper boundary.
    page_bytes = json.dumps(page).replace('&', r'\u0026').encode()
    assert 64 * 1024 < len(page_bytes) <= 100 * 1024
    page_bytes = page_bytes.ljust(100 * 1024)
    search_receipts = {}
    from tests.test_search_batch_v2 import REQUEST as column_request, RESPONSE as column_response
    column_answers = iter([column_response, dict(column_response, results=[])])
    proposal_receipts = {}
    recovery_page = '/trusted-human/ingestion-run-recovery/'
    recovery_run = '/api/trusted-human/v1/ingestion/runs/11111111-1111-4111-8111-111111111111'
    human_runs = {
        recovery_run: ('GET', 'ingestion.run.read'),
        recovery_run + '/resume': ('POST', 'ingestion.run.resume'),
        recovery_run + '/abort': ('POST', 'ingestion.run.abort'),
    }
    human_run_calls = []
    terms_calls = []
    dispatch_paths = {
        "semantic.propose": ("semantic/create", "/api/semantic/v1/proposal-commands/create"),
        "source.onboarding.create": ("managed.file/create", "/api/internal/v1/onboarding/managed-file-mcp/create"),
        "source.onboarding.revision.prepare": ("source.revision/prepare", "/api/internal/v1/onboarding/source-revision-mcp/prepare"),
    }
    dispatch_calls = []
    source_calls = []
    handoff_calls = []
    handoff_replies = {}
    dispatch_bodies = {}
    upload_calls = []
    xlsx_media_type = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    exercise_iam = os.environ.get('OUF_OIDC_AVAILABILITY_TEST') == '1'
    iam = SimpleNamespace(failed=None, calls=0, kid='fixture', jwk=jwk)

    table_calls = []

    class Fixture(BaseHTTPRequestHandler):
        def table_review(self, body):
            proof = self.headers.get('X-OUF-Delegation')
            verified = bool(proof and proof != 'forged' and self.headers.get('X-OUF-Gateway-Verified') == 'true'
                            and self.headers.get('X-OUF-Actor-Type') == 'HUMAN'
                            and not self.headers.get('Authorization') and not self.headers.get('X-OUF-Unknown'))
            table_calls.append((self.command, self.path, body, self.headers.get('X-OUF-Service-Principal'),
                                self.headers.get('X-OUF-Granted-Scopes'), verified))
            if self.headers.get('X-Test-Disconnect'):
                self.close_connection = True
                return
            self.reply({})

        def do_GET(self):
            if self.path.startswith(TABLE_REVIEW):
                return self.table_review(b'')
            if self.path == admin_path + '/' + proposal_id:
                return self.reply(receipt_body)
            if self.path == card:
                review = dict(entryCount=32, proposedHash='one', entries=csv_policy(32)['entries'])
                return self.reply(dict(card=review, csrfHeader='X-CSRF-TOKEN', csrfToken='demo'),
                                  headers={'X-OUF-Review-Actor': 'human-a', 'ETag': '"1"'})
            if reply_onboarding_owner(self, b''): return
            if self.path in ('/discovery', '/jwks'):
                iam.calls += 1
                if self.path == iam.failed:
                    self.send_response(503)
                    self.send_header('Retry-After', 'broken')
                    self.end_headers()
                    return
            if self.path=='/discovery':
                self.reply({'issuer':issuer,'jwks_uri':f'http://127.0.0.1:{server.server_port}/jwks','token_endpoint':issuer+'/token','authorization_endpoint':issuer+'/auth','id_token_signing_alg_values_supported':['RS256']})
            elif self.path.startswith(published_root):
                self.reply({'path': self.path})
            elif self.path == review_path:
                self.reply(dict(meaningReview=review_doc))
            elif self.path=='/jwks': self.reply({'keys':[dict(iam.jwk, kid=iam.kid)]})
            elif self.path.split('?')[0] == NOTICE_READ_PATH:
                source_calls.append((self.path, b'', {key.lower(): value for key, value in self.headers.items()}))
                bearer = self.headers['Authorization'].split()[1]
                actor = jwt.decode(bearer, key.public_key(), algorithms=['RS256'], audience=aud)
                visible = actor['tenant_id'] == 'tenant-a' and actor['sub'] == 'human-a'
                self.reply({'notices': [{'noticeId': NOTICE_ID_VALUE}] if visible else [],
                            'next': None, 'hasMore': False})
            elif self.path.split('?')[0] in R2B_CASES: self.r2b()
            elif self.path.startswith(HANDOFF_PREFIX):
                path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
                tenant = self.headers.get('X-OUF-Tenant-ID')
                bearer_hash = hashlib.sha256(self.headers.get('Authorization', '').encode()).digest()
                handoff_calls.append((path, tenant, self.headers.get('X-OUF-Service-Principal'),
                                      bearer_hash))
                default = 404, NOT_FOUND
                status, body = handoff_replies.get(path, default) if tenant == 'tenant-a' else default
                self.reply(body, status)
            elif self.path.startswith(terms_path):
                terms_calls.append(self.path)
                self.reply({'target': self.path})
            elif self.path in human_runs:
                self.human_run()
            elif (self.command, self.path) in HTTP_CASES:
                self.reply([self.command, self.path, '', bool(self.headers.get('Authorization'))])
            elif self.path == recovery_page:
                self.reply({'sessionRequired': True, 'authorization': self.headers.get('Authorization')}, 401)
            else:self.send_error(404)
        def do_POST(self):
            body=self.rfile.read(int(self.headers.get('Content-Length','0')))
            if self.path.startswith(TABLE_REVIEW):
                return self.table_review(body)
            if self.path == admin_path:
                if not self.headers.get('Authorization') or self.headers.get('Idempotency-Key') != 'idem':
                    return self.reply({}, 422)
                if self.headers.get('X-Test-Wait'):
                    return self.reply({}, 503, headers=wait_headers)
                return self.reply(body)
            if self.path in (logout, card + '/reject', card + '/confirm'):
                if (self.headers.get('Cookie') != 'session=demo' or self.headers.get('X-CSRF-TOKEN') != 'demo'
                        or self.headers.get('Authorization') or self.headers.get('X-OUF-Unknown')):
                    return self.reply({}, 403)
                if self.path == logout:
                    return self.reply(b'', 204)
                if self.headers.get('If-Match') != '"1"':
                    return self.reply({}, 412)
                return self.reply(body)
            if self.path.startswith(published_root):
                if (self.headers.get('Cookie') != 'session=demo' or self.headers.get('X-XSRF-TOKEN') != 'demo'
                        or self.headers.get('Authorization') or self.headers.get('X-OUF-Unknown')):
                    return self.reply({}, 403)
                return self.reply(body)
            if self.path in (PAGE, OWNER):
                if self.path == PAGE:
                    if (self.headers.get('Cookie') != 'session=demo' or self.headers.get('X-CSRF-TOKEN') != 'demo'
                            or self.headers.get('Authorization')):
                        return self.reply({}, 403)
                    return self.reply(dict(state='SAVED', version=13, confirmed=2, total=6,
                                           conflicts=VECTORS['conflicts']))
                if json.loads(body)['complete']:
                    return self.reply(dict(code='CSV_MEANING_CONFLICT', conflicts=VECTORS['conflicts']), 422)
                return self.reply(dict(code='IDEMPOTENCY_KEY_REUSE'), 409)
            if self.path == ACCESS_PAGE and self.headers.get('Cookie') == 'session=review':
                return self.reply(dict(code='CSV_MEANING_REVIEW_REQUIRED'), 409)
            if self.path in (ACCESS_PAGE, ACCESS_OWNER):
                access_calls.append((self.path, body, self.headers.get('Cookie'), self.headers.get('X-CSRF-TOKEN'),
                                     bool(self.headers.get('Authorization')),
                                     self.headers.get('X-OUF-CSV-Personal-Checked')))
                return self.reply({'state': 'VERIFYING', 'revision': 2, 'version': 5}, 202)
            if reply_onboarding_owner(self, body): return
            if self.path.startswith('/api/internal/v1/onboarding/source-api/') or self.path in (
                    '/api/internal/v1/ingestion/operations/delta',
                    '/api/onboarding/v1/sources/source-a/schema-surveillance'):
                source_calls.append((self.path, body, {key.lower(): value for key, value in self.headers.items()}))
                args = json.loads(body)
                if self.path.endswith('/schema-surveillance'):
                    if 'detail' in args:
                        self.reply({'detail': {'incidentKey': args['detail']['incidentKey']}}, 201)
                    else:
                        self.reply({'noticeId': NOTICE_ID_VALUE})
                elif self.path == NOTICE_READ_OWNER_PATH:
                    self.reply({'notices': [{'noticeId': NOTICE_ID_VALUE}], 'next': None, 'hasMore': False})
                else:
                    self.reply({'accepted': True})
                return
            if self.path in R2B_CASES:
                self.r2b()
            elif self.path.startswith(terms_path):
                terms_calls.append(self.path)
                self.reply({'unexpected_method': 'POST'})
            elif self.path in human_runs:
                self.human_run()
            elif self.path == '/api/internal/v1/onboarding/managed-file-mcp/upload':
                upload_calls.append(self.path)
                self.reply({'hash': 'sha256:' + hashlib.sha256(body).hexdigest(),
                            'mediaType': self.headers.get('Content-Type'),
                            'receipt': self.headers.get('X-OUF-Managed-File-Receipt')})
            elif (self.command, self.path) in HTTP_CASES:
                self.reply([self.command, self.path, body.decode(), bool(self.headers.get('Authorization'))])
            elif self.path in ({owner for owner, _, _ in wave2_dispatch.values()} |
                               {owner for _, owner in dispatch_paths.values()}):
                dispatch_calls.append(self.path)
                dispatch_bodies[self.path] = body
                if self.path.startswith('/api/internal/v1/semantic/consultation/'):
                    search_receipts[self.path] = self.headers.get('X-OUF-Semantic-Read-Receipt')
                    if self.path.endswith('/search-batch') and json.loads(body)['Arguments'] == column_request:
                        assert not self.headers.get('Authorization') and not self.headers.get('X-OUF-Delegation')
                        return self.reply(next(column_answers))
                if self.path.startswith('/api/semantic/v1/proposal-commands/'):
                    proposal_receipts[self.path] = self.headers.get('X-OUF-Semantic-Proposal-Receipt')
                if self.path == dispatch_paths['semantic.propose'][1] and len(body) > 65536:
                    self.reply({
                        'bodyBytes': len(body), 'bodyHash': hashlib.sha256(body).hexdigest(),
                        'receipt': self.headers.get('X-OUF-Semantic-Proposal-Receipt'),
                    })
                elif (self.path == '/api/semantic/v1/proposal-commands/read'
                      and json.loads(body)['Arguments'].get('itemsOffset') == 0):
                    self.reply(page_bytes)
                else:
                    self.reply({'body': json.loads(body), 'authorization': self.headers.get('Authorization'),
                                'delegation': self.headers.get('X-OUF-Delegation')})
            elif self.path=='/mcp':
                # Test-only MCP stub returns opaque proof to the test driver.
                assert not self.headers.get('Authorization')
                reply = {'proof':self.headers.get('X-OUF-Delegation'),'roles':self.headers.get('X-OUF-External-Role-Refs'),
                         'request': json.loads(body), 'principal': self.headers.get('X-OUF-Principal-ID'),
                         'tokenHeaders': [h for h in ('X-Access-Token', 'X-ID-Token', 'X-Userinfo') if h in self.headers]}
                if BATCH_START_HEADER in self.headers:
                    reply['batchStart'] = self.headers[BATCH_START_HEADER]
                self.reply(reply)
            elif self.path=='/api/internal/v1/mcp/operations/status':
                calls.append((dict(self.headers),body));self.reply({'module':'MCP','status':'HEALTHY','actionRequired':False,'partial':False,'visibilityClass':'PUBLIC_OPERATIONAL','redacted':True})
            elif self.path in ('/api/internal/v1/mcp/operations/summary', '/api/internal/v1/mcp/operations/incidents',
                               '/api/internal/v1/ingestion/operations/summary', '/api/internal/v1/ingestion/operations/incidents',
                               '/api/internal/v1/gateway/operations/summary', '/api/internal/v1/gateway/operations/incidents'):
                self.reply({'headers': {k.lower():v for k,v in self.headers.items()}, 'body': json.loads(body)})
            elif self.path == '/api/udp/v1/objects/related-search' and options['references']:
                from tests.test_gateway_1254 import fixture
                related_calls.append({'headers': {k.lower(): v for k, v in self.headers.items()}, 'wire': body.decode()})
                self.reply(fixture('e-related-page'))
            elif self.path in ('/api/internal/v1/ingestion/operations/status', '/api/internal/v1/ingestion/operations/history',
                               '/api/internal/v1/ingestion/operations/incidents/explain', '/api/udp/v1/objects/related-search',
                               '/api/internal/v1/ingestion/operations/acquisition', '/api/udp/v1/operations/acquisition',
                               '/api/udp/v1/operations/codelist-doubts'):
                self.reply({'headers': {k.lower(): v for k, v in self.headers.items()}, 'wire': body.decode()})
            elif self.path.startswith((DOUBTS_OWNER, DOUBTS_PAGE)):
                self.reply({'headers': {k.lower(): v for k, v in self.headers.items()}, 'wire': body.decode()})
            elif self.path.startswith('/api/internal/v1/authorization/permissions/'):
                if self.headers.get('X-Test-Feedback'):
                    return self.reply(receipt_body)
                self.reply({'receipt':self.headers.get('X-OUF-Authorization-Receipt'),'body':body.decode(),'authorization':self.headers.get('Authorization')})
            elif self.path=='/api/udp/v1/objects/search':
                if 'canonicalType' in json.loads(body):
                    selector = json.loads(body)
                    csv_calls.append((body, self.headers.get('X-OUF-UDP-Search-Receipt')))
                    if selector['sourceId'] != 'prisma-liste':
                        return self.reply(b'', 404)
                    return self.reply(dict(publicationRef=selector['publicationRef'], count=2, heldRows=0, state='VISIBLE',
                                           lotId='81d46c54-3483-5302-8db4-eb0a2c2e0346', sequenceNo=1,
                                           visibleHash='sha256:' + 'b'*64))
                self.reply({'receipt':self.headers.get('X-OUF-UDP-Search-Receipt'),'body':body.decode(),'authorization':self.headers.get('Authorization'),'delegation':self.headers.get('X-OUF-Delegation')})
            else:self.reply({'message': 'unexpected synthetic owner path'}, status=404)
        def r2b(self):
            self.reply({'path': self.path, 'bearerPresent': bool(self.headers.get('Authorization')),
                        'headers': {k.lower(): v for k, v in self.headers.items() if k.lower().startswith('x-ouf-')}})
        def reply(self, value, status=200, *, headers=None):
            data = value if isinstance(value, bytes) else json.dumps(value).encode()
            self.send_response(status)
            for name, item in (headers or {}).items():
                self.send_header(name, item)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def human_run(self):
            human_run_calls.append((self.command, self.path))
            self.reply({'authorization': self.headers.get('Authorization'),
                        'oufHeaders': [name for name in self.headers if name.lower().startswith('x-ouf-')]})
        def log_message(self,*args):pass
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    def token(actor='HUMAN', *, kid='fixture', **updates):
        now=int(time.time());c=dict(iss=issuer,aud=aud,iat=now,exp=now+300,sub='human-a',tenant_id='tenant-a',acr='1',azp='chatgpt',scope='mcp.connect operations.status.read',ouf_actor_type=actor)
        if actor=='SERVICE':c.update(azp=workload,sub='service',scope='authorization.bundle.read')
        c.update(updates);return jwt.encode(c,key,algorithm='RS256',headers={'kid':kid})
    def request(method,path,body=None,bearer=None,proof=None,*,with_headers=False,extra_headers=None):
        headers={'Content-Type':'application/json','X-Correlation-ID':'corr','Idempotency-Key':'idem','X-Tool-Attempt-ID':envelope()['AttemptID'],'X-OUF-External-Role-Refs':'ouf:forged-admin', 'X-OUF-Unknown':'forged'}
        if path.endswith('/managed.file/handoff-issue') and body and 'IdempotencyKey' in body:
            headers['Idempotency-Key'] = body['IdempotencyKey']
        if path.split('?')[0] in R2B_CASES:
            headers.update({'X-OUF-Gateway-Verified': 'true', 'X-OUF-Tenant-ID': 'forged-tenant',
                            'X-OUF-Service-Principal': installation['ingestionServiceIdentity']})
        if path in private_execute_uris:
            # Send historical dispatches to the legacy host.
            headers['Host'] = 'legacy.invalid'
        if path.startswith(HANDOFF_PREFIX):
            headers['Host'] = profile['gateway.sourceApi.internalHost']
        if bearer:headers['Authorization']='Bearer '+bearer
        headers.update(extra_headers or {})
        if headers.get('Idempotency-Key') is None:
            headers.pop('Idempotency-Key', None)
        if proof:headers['X-OUF-Delegation']=proof
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        req=urllib.request.Request(f'http://127.0.0.1:{port}'+path,data=data,headers=headers,method=method)
        try:res=urllib.request.urlopen(req,timeout=5)
        except urllib.error.HTTPError as e:res=e
        with res:
            result = res.status, res.read()
            return (*result, res.headers) if with_headers else result

    def post(path,body,bearer=None,proof=None):
        return request('POST', path, body, bearer, proof)
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as owners:
        server = owners.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Fixture))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        owners.callback(server.shutdown)
        owner_port = None
        if os.environ.get('OUF_GATEWAY_OWNER_JAR'):
            from tests.summary_java_owner import java_owner
            owner_port, owner_db = owners.enter_context(java_owner(os.environ['OUF_GATEWAY_OWNER_JAR'], folder, installation))
        udp_port=None
        if os.environ.get('OUF_UDP_JAR'):
            from datetime import datetime, timedelta, timezone
            with socket.socket() as sock:sock.bind(('127.0.0.1',0));udp_port=sock.getsockname()[1]
            now=datetime.now(timezone.utc)
            admitted={'grantId':'search-admission','capabilityId':'urban.object.search','tenantId':'tenant-a','subjectId':'human-a',
                'servicePrincipalId':None,'organizationId':None,'validFrom':(now-timedelta(minutes=1)).isoformat(),
                'validUntil':(now+timedelta(hours=1)).isoformat(),'constraints':{'resourceType':'capability'}}
            object_grants=[dict(admitted,grantId=f'search-object-{n}',constraints={'resourceType':'object','resourceId':f'00000000-0000-4000-8000-{n:012d}'}) for n in (11,22)]
            bundle={'bundleId':'udp-search-ci','version':1,'publishedAt':now.isoformat(),
                'capabilities':[{'capabilityId':'urban.object.search','operation':'SEARCH','requiredScope':'urban.object.search','allowedActors':['HUMAN']}],
                'grants':[admitted,*object_grants]}
            raw_bundle=json.dumps(bundle,separators=(',',':')).encode()
            Path(folder,'udp-bundle.json').write_bytes(raw_bundle)
            Path(folder,'udp-owner.key').write_text('34'*32)
            udp_env=dict(os.environ,PORT=str(udp_port),OUF_UDP_LAKE_REQUIRED='false',
                OUF_UDP_SEARCH_TENANT_ID='tenant-a',OUF_UDP_SEARCH_ISSUER=issuer,
                OUF_UDP_SEARCH_AUDIENCE=aud,OUF_UDP_SEARCH_WORKLOAD=workload,
                OUF_UDP_SEARCH_OWNER_KEY_FILE=str(Path(folder,'udp-owner.key')),
                OUF_AUTHORIZATION_BUNDLE_FILE=str(Path(folder,'udp-bundle.json')),
                OUF_AUTHORIZATION_BUNDLE_ID='udp-search-ci',OUF_AUTHORIZATION_BUNDLE_VERSION='1',
                OUF_AUTHORIZATION_BUNDLE_SHA256=hashlib.sha256(raw_bundle).hexdigest())
            udp_log=open(Path(folder,'udp-server.log'),'wb')
            owners.callback(udp_log.close)
            udp=subprocess.Popen(['java','-jar',os.environ['OUF_UDP_JAR']],env=udp_env,stdout=udp_log,stderr=subprocess.STDOUT)
            def stop_udp():
                if udp.poll() is None:
                    udp.terminate()
                    try:udp.wait(timeout=8)
                    except subprocess.TimeoutExpired:udp.kill();udp.wait(timeout=8)
            owners.callback(stop_udp)
            for _ in range(90):
                if udp.poll() is not None:raise AssertionError('UDP terminated on startup: '+Path(folder,'udp-server.log').read_text()[-4000:])
                try:
                    with urllib.request.urlopen(f'http://127.0.0.1:{udp_port}/actuator/health',timeout=2) as response:
                        if response.status==200:break
                except (OSError,urllib.error.URLError):pass
                time.sleep(1)
            else:raise AssertionError('UDP not ready: '+Path(folder,'udp-server.log').read_text()[-4000:])
            # Fixed SQL fixture is loaded only in the disposable CI PostgreSQL.
            rows=[]
            for n,tenant in [(11,'tenant-a'),(22,'tenant-a'),(33,'tenant-a'),(44,'tenant-b')]:
                rows.append(f"('00000000-0000-4000-8000-{n:012d}','ouf:Asset','ci-{n}','{tenant}')")
            sql='insert into ouf_udp.urban_object(urban_object_id,canonical_type,canonical_key,tenant_id) values '+','.join(rows)
            # The baseline and CSV v2 runs share this disposable database.
            sql += ' ON CONFLICT (urban_object_id) DO NOTHING'
            subprocess.run(['docker','run','--rm','--network','host','-e','PGPASSWORD='+udp_env['OUF_UDP_DB_PASSWORD'],
                'postgres:17-alpine','psql','-h','127.0.0.1','-U',udp_env['OUF_UDP_DB_USER'],'-d','ouf_udp','-v','ON_ERROR_STOP=1','-c',sql],check=True,stdout=subprocess.DEVNULL)
        os.chmod(folder,0o755)
        doc=materialize(rt,'$ENV://OIDC_SECRET','DELEGATION_KEY','OWNER_KEY','UDP_KEY')
        if owner_port:
            from tools.materialize_operational_execute import materialize as operational_routes
            signed = operational_routes(rt, '$ENV://OIDC_SECRET', 'DELEGATION_KEY', 'OWNER_KEY',
                                        producer_receipt_key_envs={'gateway': 'GATEWAY_SUMMARY_RECEIPT_KEY'})
            summary_uri = '/internal/capabilities/v1/execute/ouf.gateway.operations.summary'
            summary = next(r for r in signed['routes'] if r.get('uri') == summary_uri)
            doc['routes'] = [summary if r.get('uri') == summary_uri else r for r in doc['routes']]
        for r in doc['routes']:
            oidc=r['plugins'].get('openid-connect')
            if oidc:oidc['discovery']=f'http://127.0.0.1:{server.server_port}/discovery'
            if 'upstream' in r:r['upstream']['nodes']={f'127.0.0.1:{server.server_port}':1}
            if owner_port and r.get('uri') == summary_uri:
                r['upstream']['nodes'] = {f'127.0.0.1:{owner_port}': 1}
            if udp_port and r.get('uri','').endswith('/execute/urban.object.search'):
                r['upstream']['nodes']={f'127.0.0.1:{udp_port}':1}
        probes = {'/mcp': {}}
        bundle_dir = os.environ.get('OUF_GATEWAY_RELEASE_BUNDLE')
        workflow = '.github/workflows/ci.yml'
        if bundle_dir:
            bundle_path = Path(bundle_dir)
            commit, run_id = os.environ['OUF_GATEWAY_RELEASE_COMMIT'], os.environ['GITHUB_RUN_ID']
        else:
            bundle_path = Path(folder, 'release')
            commit, run_id = '1' * 40, '50'
            columns = os.environ.get('OUF_GATEWAY_COLUMN_MEANING_TEST') == '1'
            review = os.environ.get('OUF_GATEWAY_CSV_MEANING_REVIEW_TEST') == '1'
            columns = columns or review
            generate(bundle_path, commit, workflow, run_id, include_analysis_batch_start=columns,
                     csv_meaning_review=review, table_review=True,
                     include_row_model=columns, include_row_model_v2=columns, column_meaning=columns,
                     codelist_doubts=os.environ.get('OUF_GATEWAY_CODELIST_DOUBTS_TEST') == '1')
        base_profile = ci_profile(installation, server.server_port)
        profile = {**base_profile, **source_api_profile(server.server_port), **RATE_PROFILE}
        bundle = json.loads((bundle_path / 'bundle.json').read_bytes())
        includes_conversation = any(row['id'] == NOTICE_ID for row in bundle['resources'])
        includes_schema_change = any(row['id'] == NOTICE_READ_ID for row in bundle['resources'])
        exercise_schema_change = includes_schema_change or os.environ.get('OUF_GATEWAY_SCHEMA_CHANGE_TEST') == '1'
        exercise_conversation = includes_conversation or bool(bundle_dir) or exercise_schema_change
        options = source_bundle_options(bundle, conversation=exercise_conversation, schema_change=exercise_schema_change)
        if options.get('table_review'):
            profile['iam.thsClientId'] = 'cometa-ths_2.demo'
        profile.update(oauth_profile_values(installation, {'requiredScope': 'mcp.connect'},
                                            codelist_doubts=options['codelist_doubts']))
        if options.get('open_data'):
            from tests.release_bundle_fixture import OPEN_DATA_PROFILE
            profile.update(OPEN_DATA_PROFILE)
        batch_start_key = None
        if options['include_analysis_batch_start']:
            import secrets
            batch_start_key = secrets.token_hex(32)
            profile[BATCH_START_KEY] = 'ANALYSIS_START_KEY'
        includes_rows = any(row['id'] == 'row-model-project' for row in bundle['resources'])
        includes_v2 = options['include_row_model_v2']
        includes_exchange = options['include_row_model_exchange']
        if includes_rows or exercise_conversation:
            profile['gateway.sourceApi.onboardingReceiptKeyEnv'] = 'OWNER_KEY'
        row_ids = []
        if includes_rows:
            row_ids = ['row-model-' + name for name in ('project', 'read', 'propose', 'catalog', 'assess',
                                                         'attest', 'catalog-changed')]
            profile.update(row_model_profile(v2=includes_v2, exchange=includes_exchange,
                                             lot_bulk=options['lot_bulk']))
            if options['references']:
                profile.update({'gateway.rowModel.onboardingDelegationKeyEnv': 'ONBOARDING_DELEGATION_KEY',
                                'gateway.rowModel.referenceReceiptKeyEnv': 'UDP_KEY'})
                row_ids.extend(('row-model-reference-definitions-read', 'row-model-udp-onboarding-references',
                                'row-model-udp-onboarding-references-preview', 'row-model-udp-onboarding-references-lookup',
                                'ths-reference-doubts-read', 'ths-reference-doubts-decide',
                                'trusted-human-reference-doubts', 'trusted-human-reference-doubts-decide'))
            if options['verified_meaning_terms']:
                profile.update({'gateway.rowModel.meaningTokenFile': '/run/test-token',
                                'gateway.rowModel.meaningVerifyPort': str(server.server_port)})
            if includes_v2:
                row_ids.extend('row-model-' + name for name in ('reconcile', 'managed-review-prepare', *PRIVATE_EXECUTE, *V2_ROUTES))
                if options['csv_reader_proofs'] or options['csv_reader_drain']:
                    from tools.release_family_row_model import READER_PROBES
                    row_ids.extend('row-model-' + name + '-ready' for name in READER_PROBES)
                if includes_exchange:
                    from tools.release_family_row_model import csv_lot_resources, exchange_resources
                    row_ids.extend('row-model-' + name for name, _, _ in csv_lot_resources())
                    row_ids.extend('row-model-' + name for name, _, _ in exchange_resources(
                        visibility=options['publishedData'], open_data=options.get('open_data', False)))
                    if options['csv_version']:
                        from tests.release_bundle_fixture import CSV_AUTHORITY_PROFILE
                        from tools.csv_version import DESTINATIONS, OPERATIONS
                        profile.update(CSV_AUTHORITY_PROFILE)
                        row_ids.extend('row-model-' + name for name in (*DESTINATIONS, *OPERATIONS))
                    if options.get('open_data'):
                        row_ids.append('row-model-families')
                    from tests.release_bundle_fixture import CODELIST_IDS
                    row_ids.extend(sorted(CODELIST_IDS))
                    row_ids.extend(('onboarding-managed-file-read-own', 'mcp-generic-recovery'))
                    if options['lot_bulk']:
                        row_ids.extend((*LOT_BULK_IDS.values(), CUSTODY))
        includes_fetch = any(row['id'] == FETCH_ID for row in bundle['resources'])
        includes_handoff_outcome = any(row['id'] == HANDOFF_OUTCOME_ID for row in bundle['resources'])
        bindings_key = None
        if exercise_conversation:
            import secrets
            bindings_key = secrets.token_hex(32)
            profile.update({
                'gateway.sourceApi.bindingsReceiptKeyEnv': 'SOURCE_BINDINGS_KEY',
                'gateway.sourceApi.schemaNoticeScope': 'ingestion.schema.notice',
                'gateway.rateLimits.sourceApiNotices.count': 12,
                'gateway.rateLimits.sourceApiNotices.timeWindowSeconds': 60,
            })
        source_stack, tls = start_source_api_fixture(folder, owners, profile, bindings_key)
        source_bundle = bundle_path
        if (not includes_fetch or not includes_handoff_outcome or (exercise_conversation and not includes_conversation)
                or exercise_schema_change != includes_schema_change):
            source_bundle = Path(folder, 'source-release')
            generate(source_bundle, commit, workflow, run_id, **options)
        candidate = load_release_routes(source_bundle, commit, workflow, run_id, profile)
        private_ids = {MANAGED_REVIEW} | {'row-model-' + name for name in PRIVATE_EXECUTE}
        private_execute_uris = {r['uri'] for r in candidate if r['id'] in private_ids}
        fetch, = (route for route in candidate if route['id'] == FETCH_ID)
        release = [route for route in candidate if route['id'] != FETCH_ID]
        if options['references']:
            decision, = (r for r in release if r['id'] == 'ths-reference-doubts-decide')
            assert decision['plugins']['openid-connect']['required_scopes'] == [
                'reference.doubt.read', 'reference.doubt.decide']
        conversation_ids = set(dispatch_declarations(schema_change=exercise_schema_change)) | {NOTICE_ID, NOTICE_HUMAN_READ_ID} | {
            'source-api-control-' + operation for operation in CONTROL_PATHS.values()}
        conversation = [route for route in release if route['id'] in conversation_ids]
        if source_bundle != bundle_path:
            previous = [route for route in candidate if (includes_conversation or route['id'] not in conversation_ids)
                        and (includes_fetch or route['id'] != FETCH_ID)
                        and (includes_handoff_outcome or route['id'] != HANDOFF_OUTCOME_ID)]
            previous_profile = {item['name']: profile[item['name']] for item in bundle['placeholders']}
            original = load_release_routes(bundle_path, commit, workflow, run_id, previous_profile)
            v4_updated = {NOTICE_ID, NOTICE_READ_ID, NOTICE_HUMAN_READ_ID, REVISION_ID}
            if exercise_schema_change != includes_schema_change:
                previous = [r for r in previous if r['id'] not in v4_updated]
                original = [r for r in original if r['id'] not in v4_updated]
            from tests.release_bundle_fixture import without_source_pages
            previous, original = ([without_source_pages(r) if r['id'] == 'trusted-human-onboarding-review' else r
                                   for r in rows] for rows in (previous, original))
            assert previous == original
        # Discovery uses HTTPS even before site projection. Both test owners bind
        # to 127.0.0.1 and can use the same ephemeral certificate and trusted CA.
        semantic = owners.enter_context(ThreadingHTTPServer(('127.0.0.1', 0), Fixture))
        semantic.socket = tls.wrap_socket(semantic.socket, server_side=True)
        threading.Thread(target=semantic.serve_forever, daemon=True).start()
        owners.callback(semantic.shutdown)
        for route in release:
            if route['id'].startswith('semantic-discovery-operations-'):
                route['upstream']['nodes'][0]['port'] = semantic.server_port
        doubts = [r for r in release if r['id'] in DOUBT_IDS]
        reads = [r for r in release if r['id'] in READ_OPERATIONS_IDS or r['id'] == DOUBTS_COUNT_ID]
        if udp_port:
            next(r for r in reads if r['id'] == 'execute-urban-object-search')['upstream']['nodes'][0]['port'] = udp_port
        if owner_port:
            # Only summary is backed by the Java owner in this test.
            next(r for r in reads if r['uri'] == summary_uri)['upstream']['nodes'][0]['port'] = owner_port
        read_uris = {r['uri'] for r in reads}
        doc['routes'] = [r for r in doc['routes'] if r.get('uri') not in read_uris]
        optional_ids = [r['id'] for r in release if r['id'] in THS_LINK_DISPATCH_CASES]
        if options.get('table_review'):
            optional_ids.extend(TABLE_REVIEW_IDS)
        if options['publishedData']:
            optional_ids.extend(published_ids)
        if options.get('open_data'):
            optional_ids.append('public-open-data')
            if options.get('open_data_object_url'):
                optional_ids.append('public-open-data-object-refusal')
            if options['publishedData']:
                optional_ids.extend(['trusted-human-open-data', 'trusted-human-open-data-post', 'ths-open-data-preview'])
        if options.get('csv_external_discovery_v2'):
            optional_ids.extend(('row-model-meaning-current', 'row-model-discovery-proof', 'semantic-human-proposal-adopt'))
        assert [route['id'] for route in release] == sorted(RELEASE_ROUTE_IDS + row_ids + optional_ids
                                                          + [r['id'] for r in conversation] + [HANDOFF_OUTCOME_ID]
                                                          + [r['id'] for r in doubts])
        wave2_dispatch = wave2_dispatch_cases(release)
        legacy_metadata, = (r for r in doc['routes'] if r.get('uri') == '/.well-known/oauth-protected-resource')
        permission_ids = {'authorization-ths-api', 'authorization-ths-logout',
                          'trusted-human-authorization-post', 'trusted-human-authorization-get'}
        doc['routes'] = [r for r in doc['routes'] if r['id'] not in ONBOARDING_IDS
                         and r['id'] not in PUBLIC_IDS and r['id'] not in permission_ids]
        doc['routes'].append(dict(legacy_metadata, id='fixture-legacy-metadata', uri=LEGACY_METADATA_PROBE))
        if bundle_dir or options['column_meaning']:
            doc['routes'].extend(release)
        else:
            doc['routes'].extend(route for route in release if route['id'] in READ_OPERATIONS_IDS or route.get('uri') in wave2_dispatch
                                 or route['id'] == RECOVERY_PAGE_ID or route['id'] in RUN_ROUTES
                                 or route['id'] in access_routes or route['id'] in permission_ids or route['id'] in published_ids
                                 or route['id'] in R2B_ROUTE_IDS or route['id'] in ONBOARDING_IDS
                                 or route['id'] == HANDOFF_OUTCOME_ID or route['id'] in conversation_ids
                                 or route['id'] in DOUBT_IDS or route['id'] in TABLE_REVIEW_IDS
                                 or route['id'] in PUBLIC_IDS or route['id'] in THS_OWNER_IDS + THS_RECOVERY_IDS)
        wrong_name = copy.deepcopy(fetch)
        wrong_name.update(id='source-api-fetch-tls-negative', host='wrong-adapter-name.invalid')
        wrong_name['upstream']['upstream_host'] = 'wrong-adapter-name.invalid'
        del wrong_name['plugins']['limit-count']
        doc['routes'].extend((fetch, wrong_name))
        probes[FETCH_PATH] = source_stack[1].body({'resource': 'COLLECTIONS'})
        probes.update({route['uri']: {} for route in conversation if route['id'].startswith('source-api-control-')})
        changed_routes = {route['uri']: route for route in release if route.get('uri') in wave2_dispatch
                          and route['id'] not in row_ids}
        assert changed_routes.keys() == wave2_dispatch.keys()
        if bundle_dir:
            # Qualify the rest of the JSON dispatch materializers alongside the release artifact.
            loaded = {r.get('uri') for r in doc['routes']}
            _, profiles = dispatch_profiles()
            for route in profiles:
                if route['uri'] not in loaded and 'request-validation' in route['plugins']:
                    route['plugins']['openid-connect']['discovery'] = f'http://127.0.0.1:{server.server_port}/discovery'
                    route['upstream']['nodes'] = {f'127.0.0.1:{server.server_port}': 1}
                    doc['routes'].append(route)
            from tests.test_value_type_schemas import dispatch
            for tool_name, (suffix, _) in dispatch_paths.items():
                probes['/internal/capabilities/v1/execute/' + suffix] = dispatch(tool_name)
        for uri, (_, accepted, _) in wave2_dispatch.items():
            schema = changed_routes[uri]['plugins']['request-validation']['body_schema']
            probes[uri] = dispatch_body(schema, accepted[0])
        config = {
            'apisix': {'node_listen': port, 'enable_admin': False},
            'plugins': sorted({plugin for route in doc['routes'] for plugin in route.get('plugins', {})}),
            'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
            'nginx_config': {
                'envs': ['OIDC_SECRET', 'DELEGATION_KEY', 'OWNER_KEY', 'UDP_KEY', 'DISCOVERY_KEY', 'ONBOARDING_DELEGATION_KEY',
                         'READ_KEY', 'GATEWAY_SUMMARY_RECEIPT_KEY', 'INGESTION_SUMMARY_RECEIPT_KEY',
                         'SOURCE_FETCH_KEY', 'SOURCE_BINDINGS_KEY', 'ANALYSIS_START_KEY'],
                **upstream_tls_configuration('/usr/local/apisix/conf/source-api-ca.pem'),
            },
        }
        if bundle_dir:
            # Route readiness and the bundle assertions must observe the same worker.
            config['nginx_config']['worker_processes'] = 1
            # Keep route-load errors visible in the failure log during readiness.
            config['nginx_config']['http'] = {'enable_access_log': False}
        # An empty `http` mapping would replace APISIX's HTTP defaults, including lua_shared_dict.
        Path(folder,'config.yaml').write_text(yaml.safe_dump(config))
        retired = bundle['retired']
        assert {e['id'] for e in retired}.isdisjoint(r.get('id') for r in doc['routes'])
        for route in doc['routes']:
            # This suite calls the chatbot door more often than a person may in a minute; other tests own its limit.
            if route.get('uri') == '/mcp':
                route['plugins']['limit-count']['count'] = 10_000
        if exercise_iam:
            for route in doc['routes']:
                if route.get('uri') in ('/mcp', R2B_GET):
                    meta = route['plugins']['openid-connect']['_meta']
                    meta['pre_function'] = meta['pre_function'].replace(
                        'ngx.now()', '(tonumber(ngx.var.http_x_fixture_now) or ngx.now())')
        Path(folder,'apisix.yaml').write_text(yaml.safe_dump({'routes':doc['routes']})+'\n#END\n')
        container_id = subprocess.check_output([
            'docker', 'run', '-d', '--network', 'host', '-e', 'OIDC_SECRET=fixture-only',
            '-e', 'DELEGATION_KEY=' + 'ab' * 32, '-e', 'OWNER_KEY=' + 'cd' * 32,
            '-e', 'READ_KEY=' + '56' * 32, '-e', 'ONBOARDING_DELEGATION_KEY=' + '67' * 32,
            '-e', 'DISCOVERY_KEY=' + '45' * 32, '-e', 'UDP_KEY=' + '34' * 32, '-e', 'GATEWAY_SUMMARY_RECEIPT_KEY=' + '12' * 32,
            '-e', 'INGESTION_SUMMARY_RECEIPT_KEY=' + 'ef' * 32,
            '-e', 'SOURCE_FETCH_KEY=' + source_stack[-1],
            '-e', 'SOURCE_BINDINGS_KEY=' + (bindings_key or ''),
            '-e', 'ANALYSIS_START_KEY=' + (batch_start_key or ''),
            '-v', folder + '/config.yaml:/usr/local/apisix/conf/config.yaml:ro',
            '-v', folder + '/apisix.yaml:/usr/local/apisix/conf/apisix.yaml:ro',
            '-v', str(source_stack[0]) + ':/usr/local/apisix/conf/source-api-ca.pem:ro',
            'apache/apisix:3.18.0-debian',
        ], text=True).strip()
        try:
            wait_for_protected_routes(post, probes)
            assert_no_route_errors(container_id)
            if exercise_iam:
                check_iam_availability(request, token, iam, installation)
                return
            if options.get('table_review'):
                check_table_review_http(request, token, profile['iam.thsClientId'], table_calls)
            status_call = dict(jsonrpc='2.0', id=1, method='tools/call',
                               params=dict(name='ouf.system.status', arguments={}))
            assert request('POST', '/mcp', status_call)[0] == 401
            tls_bearer = token('SERVICE', azp=profile['iam.workloadClients.ingestion'],
                               scope=profile['gateway.sourceApi.fetchScope'])
            assert request('POST', FETCH_PATH, probes[FETCH_PATH], tls_bearer,
                           extra_headers={'Host': wrong_name['host']})[0] == 502
            assert not source_stack[3].exists()
            check_source_api_http(request, token, source_stack, profile)
            if exercise_conversation:
                check_source_api_conversation_http(conversation, request, post, token, source_stack, profile, source_calls)
            check_onboarding_http(release, request, token, installation)
            check_public_mcp_http(request, token, installation, codelist_doubts=options['codelist_doubts'])
            if batch_start_key:
                check_batch_start_http(request, token, installation, batch_start_key,
                                       contract=options['analysis_batch_contract'], row_model=options['include_row_model'],
                                       row_model_v2=includes_v2)
            check_owner_http(request, token)
            if options['publishedData']:
                session = {'Cookie': 'session=demo', 'X-XSRF-TOKEN': 'demo'}
                command = json.dumps({'commandId': str(uuid4())}).encode().ljust(262144)
                for suffix in ('api/publications', 'api/visibility?practice=' + str(uuid4())):
                    path = published_root + suffix
                    code, raw = request('GET', path, extra_headers=session)
                    assert code == 200 and json.loads(raw)['path'] == path
                for suffix in ('api/visibility', 'api/visibility/decide', 'api/visibility/confirm', 'api/visibility/seen', 'api/withdraw'):
                    path = published_root + suffix
                    assert request('POST', path, command, token(), extra_headers=session) == (200, command)
                    assert request('POST', path, command + b' ', extra_headers=session)[0] == 413
                assert request('POST', published_root + 'api/publications', command)[0] == 404
                assert request('GET', published_root + 'api/withdraw')[0] == 404
                assert request('GET', published_root + 'api/visibility/extra')[0] == 404
            if includes_v2:
                # Same wildcard IDs, two distinct boundaries. Only the THS client may reach the owner.
                access = json.dumps(ACCESS_COMMAND).encode().ljust(16384)
                ths_client = profile['iam.thsClientId']
                ths = token(azp=ths_client, scope=ACCESS_SCOPE)
                checked = {'X-OUF-CSV-Personal-Checked': '1'}
                session = {'Cookie': 'session=demo', 'X-CSRF-TOKEN': 'demo', **checked}
                assert request('POST', ACCESS_PAGE, access, token(), extra_headers=session)[0] == 202
                assert request('POST', ACCESS_PAGE, access + b' ', extra_headers=session)[0] == 413
                assert post(ACCESS_OWNER, access)[0] == 401
                for other in (token(scope=ACCESS_SCOPE), token('SERVICE', scope=ACCESS_SCOPE),
                              token(azp='ouf-ths', scope=ACCESS_SCOPE),
                              token(azp=ths_client, client_id='other', scope=ACCESS_SCOPE),
                              token(azp=ths_client, scope='other')):
                    assert post(ACCESS_OWNER, access, other)[0] == 403
                assert post(ACCESS_OWNER, access + b' ', ths)[0] == 413
                assert request('POST', ACCESS_OWNER, access, ths, extra_headers=checked)[0] == 202
                assert access_calls == [(ACCESS_PAGE, access, 'session=demo', 'demo', False, '1'),
                                        (ACCESS_OWNER, access, None, None, True, '1')]
                if options['csv_meaning_review']:
                    code, raw = request('GET', review_path, extra_headers=session)
                    assert code == 200 and json.loads(raw)['meaningReview'] == review_doc
                    draft = json.dumps(VECTORS['draft']).encode().ljust(262144)
                    service = token('SERVICE', scope=ACCESS_SCOPE)
                    assert post(PAGE, draft, service)[0] == 401
                    assert post(OWNER, draft, service)[0] == 403
                    assert post(OWNER, draft + b' ', ths)[0] == 413
                    assert request('POST', PAGE, dict(VECTORS['draft'], extra=True), extra_headers=session)[0] == 422
                    code, raw = request('POST', ACCESS_PAGE, access,
                                        extra_headers={**session, 'Cookie': 'session=review'})
                    assert code == 409 and json.loads(raw)['code'] == 'CSV_MEANING_REVIEW_REQUIRED'
                    code, raw = request('POST', PAGE, draft, extra_headers=session)
                    assert code == 200 and json.loads(raw)['conflicts'] == VECTORS['conflicts']
                    code, raw = post(OWNER, draft, ths)
                    assert code == 409 and json.loads(raw)['code'] == 'IDEMPOTENCY_KEY_REUSE'
                    code, raw = post(OWNER, VECTORS['submission'], ths)
                    assert code == 422 and json.loads(raw)['code'] == 'CSV_MEANING_CONFLICT'
            check_r2b_mixed_window(request, token, installation, exchange=includes_exchange)
            check_handoff_outcome_http(request, token, installation, handoff_replies, handoff_calls)
            if includes_v2:
                # The fixture's Idempotency-Key is forbidden on the private GET.
                private = {'Host': profile['gateway.rowModel.exchangeHost']}
                before = len(handoff_calls)
                assert request('GET', HANDOFF_PREFIX + 'api:' + 'a' * 64, extra_headers=private)[0] == 400
                assert request('GET', HANDOFF_PREFIX + 'legacy-handoff', extra_headers=private)[0] == 404
                assert request('GET', HANDOFF_PREFIX + 'api:bad', extra_headers=private)[0] == 404
                assert len(handoff_calls) == before
            for uri, (owner, accepted, rejected) in wave2_dispatch.items():
                schema = changed_routes[uri]['plugins']['request-validation']['body_schema']
                route_id = changed_routes[uri]['id']
                contract = (picker_contract(route_id) if route_id in PICKER_ROUTES
                            else capability_contracts()[bound_capability(schema)])
                scope = ('ouf.semantic.discovery' if route_id == 'mcp-semantic-discovery-candidates'
                         else contract['requiredAuthorizationCapability'])
                if route_id == 'mcp-semantic-get':
                    scope = 'ouf.semantic.read'
                status, result = post('/mcp', {}, token(scope='mcp.connect ' + scope))
                assert status == 200
                delegation = json.loads(result)['proof']
                before = len(dispatch_calls)
                is_ths_link = changed_routes[uri]['id'] in THS_LINK_DISPATCH_CASES
                for arguments in accepted:
                    body = dispatch_body(schema, arguments)
                    status, result = post(uri, body, token('SERVICE'), delegation)
                    assert status == 200, (uri, status, result)
                    forwarded = arguments if is_ths_link else body
                    if route_id == 'semantic-proposal-read' and arguments.get('itemsOffset') == 0:
                        assert json.loads(dispatch_bodies[owner]) == body
                        assert len(result) == 100 * 1024 and result == page_bytes
                    else:
                        assert json.loads(result) == {'body': forwarded, 'authorization': None, 'delegation': None}
                    if route_id == 'mcp-semantic-discovery-candidates' or route_id in SEARCH_IDS:
                        assert dispatch_bodies[owner] == json.dumps(body).encode()
                    if route_id in SEMANTIC_MCP_IDS:
                        receipts = search_receipts if route_id == 'mcp-semantic-get' else proposal_receipts
                        check_owner_receipt(route_id, receipts[owner], dispatch_bodies[owner], body)
                        check_denied_dispatch(route_id, uri, body, post, token, delegation)
                    if route_id in SEARCH_IDS:
                        encoded, signed = search_receipts[owner].encode().split(b'.')
                        expected = hmac.digest(b'56' * 32, b'ouf-semantic-read-owner-v1.' + encoded, 'sha256')
                        assert hmac.compare_digest(expected, base64.urlsafe_b64decode(signed + b'=='))
                        receipt = json.loads(base64.urlsafe_b64decode(encoded + b'=='))
                        assert receipt['path'] == owner and receipt['capability'] == body['CapabilityID']
                        assert receipt['bodyHash'] == hashlib.sha256(dispatch_bodies[owner]).hexdigest()
                    if is_ths_link:
                        canonical = json.dumps(arguments, sort_keys=True, separators=(',', ':'),
                                               ensure_ascii=False).encode('utf-8')
                        assert dispatch_bodies[owner] == canonical
                for arguments in rejected:
                    status, result = post(uri, dispatch_body(schema, arguments), token('SERVICE'), delegation)
                    expected_error = 'SEM_BATCH_ARGUMENTS_INVALID' if route_id == 'mcp-semantic-search-batch' else INVALID_TOOL_ARGUMENTS
                    assert status == 400 and expected_error.encode() in result, (uri, status, result)
                    assert b'private-source-value' not in result
                if route_id == 'mcp-semantic-discovery-candidates':
                    arguments = next(args for args in accepted if args.get('limit') == 1)
                    body = dispatch_body(schema, dict(arguments, limit=1.0))
                    status, result = post(uri, body, token('SERVICE'), delegation)
                    assert status == 400 and INVALID_TOOL_ARGUMENTS.encode() in result, (uri, status, result)
                assert dispatch_calls[before:] == [owner] * len(accepted)
                if route_id == 'mcp-semantic-search-batch' and options['column_meaning']:
                    body = dispatch_body(schema, column_request)
                    status, result = post(uri, body, token('SERVICE'), delegation)
                    assert status == 200 and json.loads(result) == column_response
                    assert dispatch_bodies[owner] == json.dumps(body).encode()
                    encoded, signed = search_receipts[owner].encode().split(b'.')
                    expected = hmac.digest(b'56' * 32, b'ouf-semantic-read-owner-v1.' + encoded, 'sha256')
                    assert hmac.compare_digest(expected, base64.urlsafe_b64decode(signed + b'=='))
                    receipt = json.loads(base64.urlsafe_b64decode(encoded + b'=='))
                    assert receipt['bodyHash'] == hashlib.sha256(dispatch_bodies[owner]).hexdigest()
                    assert post(uri, body, token('SERVICE'), delegation)[0] == 502
                    invalid = dict(body, Arguments=dict(column_request, rowCount=101))
                    assert post(uri, invalid, token('SERVICE'), delegation)[0] == 400
                    assert dispatch_calls[before:] == [owner] * (len(accepted) + 2)

            for uri, (method, scope) in human_runs.items():
                body = None if method == 'GET' else {'expectedVersion': 7}
                assert request(method, uri, body)[0] == 401
                assert request(method, uri, body, token('SERVICE', scope=scope))[0] == 403
                bearer = token(scope=scope)
                status, result = request(method, uri, body, bearer)
                assert status == 200, (uri, status, result)
                assert json.loads(result) == {'authorization': 'Bearer ' + bearer, 'oufHeaders': []}
            assert human_run_calls == [(method, uri) for uri, (method, _) in human_runs.items()]
            assert request('POST', recovery_run + '/pause', {'expectedVersion': 7})[0] == 404
            status, result = request('GET', recovery_page, bearer=token())
            assert status == 401
            assert json.loads(result) == {'sessionRequired': True, 'authorization': None}

            if bundle_dir:
                upload_uri = '/internal/capabilities/v1/execute/managed.file/upload'
                scope = 'ouf.managed-source.file.upload'
                status, result = post('/mcp', {}, token(scope='mcp.connect ' + scope))
                assert status == 200
                upload_proof = json.loads(result)['proof']
                for media_type, version in [('text/csv', 1), (xlsx_media_type, 2), ('application/json', None)]:
                    payload = b'column\nvalue\n' if version == 1 else b'PK\x03\x04synthetic-binary\x00'
                    checksum = 'sha256:' + hashlib.sha256(payload).hexdigest()
                    headers = {'Content-Type': media_type, 'X-Content-SHA256': checksum, 'X-OUF-File-ID': 'file_ci'}
                    status, result = request('POST', upload_uri, payload, token('SERVICE'), upload_proof,
                                             extra_headers=headers)
                    if version is None:
                        assert status == 415, (media_type, status, result)
                        problem = json.loads(result)
                        assert problem['code'] == INVALID_TOOL_ARGUMENTS
                        assert problem['status'] == status
                        continue
                    assert status == 200, (status, result)
                    echo = json.loads(result)
                    assert echo['hash'] == checksum and echo['mediaType'] == media_type
                    encoded, sig = echo['receipt'].encode().split(b'.')
                    domain = f'ouf-managed-file-upload-v{version}.'.encode()
                    assert hmac.compare_digest(base64.urlsafe_b64decode(sig + b'=='),
                                               hmac.digest(b'cd' * 32, domain + encoded, 'sha256'))
                    claims = json.loads(base64.urlsafe_b64decode(encoded + b'=='))
                    assert claims['v'] == version and claims['expectedHash'] == checksum
                    assert claims.get('mediaType') == (media_type if version == 2 else None)
                assert len(upload_calls) == 2
                for route in doc['routes']:
                    if not is_dispatch(route) or route['id'] == 'mcp-managed-file-upload':
                        continue
                    if route['id'] in private_ids:
                        # The private listener denies this client before dispatch validation.
                        status, _ = request('POST', route['uri'], {}, token('SERVICE', source_id='source-a'),
                                            extra_headers={'Host': route['host']})
                        assert status == 403, (route['id'], status)
                        continue
                    schema = route['plugins']['request-validation']['body_schema']
                    invalid = dispatch_body(schema, ['private-source-value'])
                    status, result = post(route['uri'], invalid, token('SERVICE'), delegation)
                    expected_error = route['plugins']['request-validation']['rejected_msg']
                    if route['id'] == 'mcp-semantic-discovery-request' and 'ouf-verify-port' in route['labels']:
                        expected_error = 'SEM_DISCOVERY_ARGUMENTS_INVALID'  # Owned by screen_meaning.lua.
                    assert status == 400 and expected_error.encode() in result, (route['id'], status)
                    assert b'private-source-value' not in result

                target = terms_path + '?revisionIds=rev-a,rev-b'
                reviewer = token(scope='ouf.semantic.review')
                for method, uri, bearer, expected in [
                    ('GET', target, None, 401),
                    ('GET', target, token(), 403),
                    ('GET', target, token('SERVICE', scope='ouf.semantic.review'), 403),
                    ('GET', terms_path + '/extra', reviewer, 404),
                    ('POST', terms_path, reviewer, 404),
                    ('GET', target, reviewer, 200),
                ]:
                    req = urllib.request.Request(f'http://127.0.0.1:{port}' + uri, method=method)
                    if bearer:
                        req.add_header('Authorization', 'Bearer ' + bearer)
                    try:
                        response = urllib.request.urlopen(req, timeout=5)
                    except urllib.error.HTTPError as error:
                        response = error
                    with response:
                        assert response.status == expected, (method, uri, response.status)
                        if expected == 200:
                            assert json.load(response)['target'] == target
                assert terms_calls == [target]
                from tests.test_value_type_schemas import (
                    compact_json, value_map_at_definition_limit, value_map_dispatch,
                )
                dispatch_cases = [(dispatch(tool), suffix, owner) for tool, (suffix, owner) in dispatch_paths.items()]
                dispatch_cases.append((value_map_dispatch(), *dispatch_paths['semantic.propose']))
                for body, suffix, owner_path in dispatch_cases:
                    if body['Arguments'].get('artifactType') == 'VALUE_MAP':
                        body['Arguments']['definition']['entries'][0]['code'] = '\U0001f30d' * 128
                    # Bind the synthetic MCP request to this live gate's identity and headers.
                    for field in ("Identity", "AttemptID", "IdempotencyKey", "CorrelationID"):
                        body[field] = envelope()[field]
                    if "commandKey" in body["Arguments"]:
                        body["Arguments"]["commandKey"] = body["IdempotencyKey"]
                    status, result = post("/mcp", {}, token(scope="mcp.connect " + body["CapabilityID"]))
                    assert status == 200
                    delegation = json.loads(result)["proof"]
                    path = "/internal/capabilities/v1/execute/" + suffix
                    before = len(dispatch_calls)
                    invalid = copy.deepcopy(body)
                    args = invalid['Arguments']
                    invalid_bodies = [invalid]
                    if args.get('artifactType') == 'DATATYPE':
                        args['definition']['components'][0].update(
                            type='string', constraints={'minInclusive': 'private-source-value'})
                    elif args.get('artifactType') == 'VALUE_MAP':
                        duplicate = copy.deepcopy(invalid)
                        duplicate_entries = duplicate['Arguments']['definition']['entries']
                        duplicate_entries[0]['code'] = duplicate_entries[1]['code'] = 'private-source-value'
                        invalid_bodies.append(duplicate)
                        for invalid_code in ('private-source-value\x80', '\u202fprivate-source-value'):
                            invalid_code_body = copy.deepcopy(body)
                            invalid_code_body['Arguments']['definition']['entries'][0]['code'] = invalid_code
                            invalid_bodies.append(invalid_code_body)
                        args['definition']['entries'][0]['code'] = 'private-source-value\x7f'
                    else:
                        args['compositions'][0]['kind'] = 'private-source-value'
                    for invalid_body in invalid_bodies:
                        status, result = post(path, invalid_body, token('SERVICE'), delegation)
                        assert status == 400, (path, status, {
                            'owner_404': b'unexpected synthetic owner path' in result,
                        })
                        assert b'INVALID_TOOL_ARGUMENTS' in result
                        assert b'private-source-value' not in result and len(dispatch_calls) == before
                    accepted = copy.deepcopy(body)
                    if accepted['Arguments'].get('artifactType') == 'DATATYPE':
                        components = accepted['Arguments']['definition']['components']
                        title = next(component for component in components if component['name'] == 'title')
                        title['constraints']['maxLength'] = 10_000_000_000_000_001
                        sent = compact_json(accepted)
                    elif suffix == 'source.revision/prepare':
                        # The schema allows an empty array and caps expectedVersion at 2**53 - 1.
                        accepted['Arguments'].update(compositions=[], expectedVersion=9_007_199_254_740_991)
                        sent = compact_json(accepted)
                    else:
                        sent = accepted
                    status, result = post(path, sent, token("SERVICE"), delegation)
                    assert status == 200, (path, status)
                    assert dispatch_calls[before:] == [owner_path]
                    if isinstance(sent, bytes):
                        assert dispatch_bodies[owner_path] == sent
                    assert json.loads(result)["body"] == accepted
                    if body['Arguments'].get('artifactType') == 'DATATYPE':
                        raw = compact_json(body).ljust(65536)
                        assert post(path, raw, token('SERVICE'), delegation)[0] == 200
                        assert post(path, raw + b' ', token('SERVICE'), delegation)[0] == 413
                        assert dispatch_calls[before:] == [owner_path, owner_path]
                    if body['Arguments'].get('artifactType') == 'VALUE_MAP':
                        large = value_map_at_definition_limit()
                        for field in ('Identity', 'AttemptID', 'IdempotencyKey', 'CorrelationID'):
                            large[field] = body[field]
                        large['Arguments']['commandKey'] = large['IdempotencyKey']
                        raw = compact_json(large).ljust(1048576)
                        status, result = post(path, raw, token('SERVICE'), delegation)
                        assert status == 200, (path, status)
                        owner = json.loads(result)
                        body_hash = hashlib.sha256(raw).hexdigest()
                        assert owner['bodyBytes'] == len(raw) and owner['bodyHash'] == body_hash
                        assert owner['receipt']
                        encoded, signature = (part.encode() for part in owner['receipt'].split('.'))
                        assert hmac.compare_digest(
                            base64.urlsafe_b64decode(signature + b'=='),
                            hmac.digest(('cd' * 32).encode(), b'ouf-semantic-proposal-owner-v1.' + encoded, 'sha256'),
                        )
                        receipt = json.loads(base64.urlsafe_b64decode(encoded + b'=='))
                        assert receipt['path'] == owner_path and receipt['bodyHash'] == body_hash
                        assert receipt['capability'] == body['CapabilityID']
                        # Oversized bodies can be rejected by nginx or request-validation.
                        assert post(path, raw + b' ', token('SERVICE'), delegation)[0] in (400, 413)
                        assert dispatch_calls[before:] == [owner_path, owner_path]
            code,raw=post('/mcp',{},token(externalRoleRefs=['ouf:viewer']),proof='forged')
            assert code==200, (code,raw)
            proof=json.loads(raw)['proof'];assert proof and proof!='forged'
            assert json.loads(raw)['roles']=='ouf:viewer'
            from tests.test_release_family_read_operations_mcp import check_read_owner_http
            check_read_owner_http(reads, post, token, dispatch_body,
                                  related_calls=related_calls if options['references'] else None)
            if doubts:
                check_doubts_http(request, token)
            path='/internal/capabilities/v1/execute'
            code,raw=post(path,envelope(),token('SERVICE'),proof)
            assert code==200,(code,raw)
            assert len(calls)==1 and calls[0][1]==b'{}'
            h={k.lower():v for k,v in calls[0][0].items()}
            assert h['x-ouf-principal-id']=='human-a' and h['x-ouf-service-principal']==workload
            assert h['x-ouf-external-role-refs']=='ouf:viewer'
            assert 'authorization' not in h and 'x-ouf-delegation' not in h
            bad=envelope();bad['Identity']['TenantID']='other'
            # Changing the last characters may leave the decoded signature unchanged.
            head,signature=proof.rsplit('.',1)
            forged=head+'.'+('B' if signature[0]=='A' else 'A')+signature[1:]
            cases=[(envelope(),None,proof),(envelope(),token('SERVICE')+'broken',proof),(envelope(),token('SERVICE',aud='wrong'),proof),(envelope(),token('SERVICE',azp='other'),proof),(envelope(),token('SERVICE'),forged),(bad,token('SERVICE'),proof)]
            for body,bearer,p in cases:
                code,raw=post(path,body,bearer,p);assert code in (400,401,403),(code,raw)
            assert len(calls)==1
            admin_scope = 'authorization.policy.admin'
            personal = token(scope=admin_scope)
            prepared = {'Arguments': csv_policy(32)}
            assert post(admin_path, prepared, personal) == (200, json.dumps(prepared).encode())
            assert post(admin_path, prepared, token('SERVICE', scope=admin_scope))[0] == 403
            assert post(admin_path, prepared, token())[0] in (401, 403)
            assert request('POST', admin_path, prepared, personal, extra_headers={'Idempotency-Key': None})[0] == 400
            assert post(admin_path, dict(prepared, comment='outside'), personal)[0] == 400
            assert post(admin_path, {'Arguments': csv_policy(33)}, personal)[0] == 400
            assert post(admin_path, b' ' * 65537, personal)[0] == 413
            code, _, headers = request('POST', admin_path, prepared, personal, with_headers=True,
                                       extra_headers={'X-Test-Wait': '1'})
            assert code == 503 and all(headers.get(k) == v for k, v in wait_headers.items())
            code, raw = request('GET', admin_path + '/' + proposal_id, bearer=personal)
            assert code == 200 and json.loads(raw) == receipt_body
            assert request('GET', admin_path + '/bad', bearer=personal)[0] == 400
            session = {'Cookie': 'session=demo', 'X-CSRF-TOKEN': 'demo', 'If-Match': '"1"'}
            code, raw, headers = request('GET', card, extra_headers=session, with_headers=True)
            assert code == 200 and headers['X-OUF-Review-Actor'] == 'human-a' and headers['ETag'] == '"1"'
            assert json.loads(raw)['card']['entries'] == prepared['Arguments']['entries']
            reject = dict(expectedHash='one', feedback=feedback)
            for action, decision in [('reject', reject), ('confirm', dict(expectedHash='one', shownEntries=32))]:
                code, raw = request('POST', card + '/' + action, decision, extra_headers=session)
                assert code == 200 and json.loads(raw) == decision
            assert request('POST', card + '/confirm', reject, extra_headers=session)[0] == 400
            assert request('GET', logout, extra_headers=session)[0] in (404, 405)
            assert request('POST', logout, extra_headers={'Cookie': 'session=demo'})[0] == 403
            assert request('POST', logout, extra_headers=session)[0] == 204
            from tests.test_permission_proposals import request as permission_request
            cap='authorization.permissions.propose'
            code,raw=post('/mcp',{},token(scope='mcp.connect '+cap,externalRoleRefs=['ente:staff']))
            assert code==200,(code,raw)
            delegated=json.loads(raw)['proof']
            code,raw=post('/internal/capabilities/v1/execute/authorization/propose',permission_request(),token('SERVICE'),delegated)
            assert code==200,(code,raw)
            data=json.loads(raw);encoded,signature=data['receipt'].split('.');pad=lambda s:s+'='*((4-len(s)%4)%4)
            assert hmac.compare_digest(base64.urlsafe_b64decode(pad(signature)),hmac.new(('cd'*32).encode(),('ouf-authorization-owner-v1.'+encoded).encode(),hashlib.sha256).digest())
            receipt=json.loads(base64.urlsafe_b64decode(pad(encoded)))
            assert receipt['bodyHash']==hashlib.sha256(data['body'].encode()).hexdigest()
            assert receipt['roles']=='ente:staff' and data['authorization'] is None
            bad=permission_request();bad['Arguments']['confirm']=True
            code,raw=post('/internal/capabilities/v1/execute/authorization/propose',bad,token('SERVICE'),delegated)
            assert code==400,(code,raw)
            code,_=post('/internal/capabilities/v1/execute/authorization/confirm',permission_request(),token('SERVICE'),delegated)
            assert code==404
            # Reproduce the deployed view=GRANTS rejection with actual APISIX,
            # and exercise the same contract for role catalogue proposals.
            from tests.test_permission_role_contract import cases, dispatch, READ
            proofs = {}
            for capability, arguments, allowed in cases():
                if capability not in proofs:
                    code, raw = post('/mcp', {}, token(scope='mcp.connect '+capability))
                    assert code == 200, (code, raw)
                    proofs[capability] = json.loads(raw)['proof']
                mode = 'read' if capability == READ else 'propose'
                body = dispatch(capability, arguments)
                code, raw = post('/internal/capabilities/v1/execute/authorization/'+mode,
                                 body, token('SERVICE'), proofs[capability])
                assert code == (200 if allowed else 400), (capability, code)
                if allowed:
                    forwarded = json.loads(raw)
                    assert json.loads(forwarded['body'])['Arguments'] == arguments
                    assert forwarded['authorization'] is None
            status_cap = 'authorization.proposal.read'
            code, raw = post('/mcp', {}, token(scope='mcp.connect ' + status_cap))
            assert code == 200
            status_body = dispatch(status_cap, {'proposalId': proposal_id})
            status_body['OperationClass'] = 'READ'
            code, raw = request('POST', '/internal/capabilities/v1/execute/authorization/status',
                                status_body, token('SERVICE'), json.loads(raw)['proof'],
                                extra_headers={'X-Test-Feedback': '1'})
            assert code == 200 and json.loads(raw) == receipt_body
            # Six fixed operational routes: retained context only to aggregate
            # MCP, then a second governed workload hop to a producer.
            from tools.materialize_operational_execute import CAPABILITIES
            code, raw = post('/mcp', {}, token(scope='mcp.connect operations.status.read operations.incident.read', externalRoleRefs=['ouf:viewer']))
            assert code == 200, (code, raw)
            operational_proof = json.loads(raw)['proof']
            for capability, (owner, _, _, _, _, _) in CAPABILITIES.items():
                body = envelope()
                body.update(CapabilityID=capability, GatewayBindingRef='capability://'+capability,
                            Owner=owner, Arguments={'limit':3}, MaxResultBytes=524288,
                            AuthorizationDecisionRef='bundle:6:'+capability)
                body['RequestHash'] = hashlib.sha256(b'{"limit":3}').hexdigest()
                # Nested calls preserve HUMAN subject/tenant/roles while using
                # a separately verified current MCP workload bearer.
                body['Identity']['ServicePrincipalID'] = workload
                route = '/internal/capabilities/v1/execute/'+capability
                code, raw = post(route, body, token('SERVICE'), operational_proof)
                assert code == 200, (capability, code, raw)
                projection = json.loads(raw)
                if owner_port and route == summary_uri:
                    assert projection['module'] == 'GATEWAY' and projection['status'] == 'DEGRADED'
                    assert projection['partial'] is False and len(projection['items']) == 1
                    assert 'correlation_id' not in projection['items'][0]
                    code, raw = post('/mcp', {}, token(externalRoleRefs=[]))
                    assert code == 200
                    code, _ = post(route, body, token('SERVICE'), json.loads(raw)['proof'])
                    assert code == 403
                    direct = urllib.request.Request(f'http://127.0.0.1:{owner_port}/api/internal/v1/gateway/operations/summary',
                        data=b'{}', headers={'Content-Type': 'application/json', 'X-OUF-Gateway-Verified': 'true',
                                             'X-OUF-Principal-ID': 'human-a'})
                    with pytest.raises(urllib.error.HTTPError) as denied:
                        urllib.request.urlopen(direct)
                    assert denied.value.code == 403
                    from tools.operational_incidents import SQLiteOperationalIncidentStore
                    with contextlib.closing(SQLiteOperationalIncidentStore(owner_db)) as store:
                        store.open_incident(dedup_key='protected', event_type='SECURITY', severity='ERROR',
                                            error_code='HIDDEN', impact_summary='hidden-sensitive-evidence')
                    code, raw = post(route, body, token('SERVICE'), operational_proof)
                    hidden = json.loads(raw)
                    assert code == 200 and hidden['partial'] is True and hidden['status'] == 'UNKNOWN'
                    assert 'openIncidents' not in hidden and b'hidden-sensitive-evidence' not in raw
                else:
                    h = projection['headers']
                    assert projection['body'] == {'limit':3}
                    assert h['x-ouf-principal-id'] == 'human-a' and h['x-ouf-service-principal'] == workload
                    assert h['x-ouf-external-role-refs'] == 'ouf:viewer' and 'authorization' not in h
                    if owner == 'mcp':
                        assert h['x-ouf-delegation'] == operational_proof
                        assert h['x-ouf-delegation-verified'] == 'mcp-operational-aggregate-v1'
                    else:
                        assert 'x-ouf-delegation' not in h and 'x-ouf-delegation-verified' not in h
                wrong = dict(body, Owner='udp')
                code, _ = post(route, wrong, token('SERVICE'), operational_proof)
                assert code in (400, 403)
                changed = copy.deepcopy(body); changed['Identity']['PrincipalID'] = 'forged'
                code, raw = post(route, changed, token('SERVICE'), operational_proof)
                assert code == 403, (capability, code, raw)
                changed = copy.deepcopy(body); changed['Arguments']['arbitrary'] = 'secret'
                code, raw = post(route, changed, token('SERVICE'), operational_proof)
                assert code == 400, (capability, code, raw)
            # Global incident snapshot/continuation has a closed opt-in contract.
            capability = 'ouf.operations.incidents'
            route = '/internal/capabilities/v1/execute/'+capability
            cursor = '11111111-1111-4111-8111-111111111111'
            for arguments, allowed in [
                ({'snapshot':True,'limit':1,'sourceId':'source-a','state':'OPEN'},True),
                ({'cursor':cursor},True),
                ({'snapshot':False},False),
                ({'snapshot':None},False),
                ({'cursor':cursor,'limit':1},False),
                ({'cursor':cursor,'sourceId':'source-a'},False),
                ({'snapshot':True,'cursor':cursor},False),
                ({'cursor':'00000000-0000-0000-0000-000000000000'},True),
                ({'cursor':'11111111-AAAA-4111-8111-111111111111'},True),
                ({'cursor':'opaque+/='},True),
                ({'cursor':''},False),
                ({'cursor':'invalid\n'},False),
                ({'cursor':'x'*257},False),
            ]:
                body = envelope()
                body.update(CapabilityID=capability,GatewayBindingRef='capability://'+capability,
                            Owner='mcp',Arguments=arguments,MaxResultBytes=524288,
                            AuthorizationDecisionRef='bundle:6:'+capability)
                body['RequestHash'] = hashlib.sha256(json.dumps(arguments,sort_keys=True,separators=(',',':')).encode()).hexdigest()
                body['Identity']['ServicePrincipalID'] = workload
                code, raw = post(route,body,token('SERVICE'),operational_proof)
                assert code == (200 if allowed else 400),(arguments,code,raw)
                if allowed:
                    result = json.loads(raw)
                    assert result['body'] == arguments
                    assert result['headers']['x-ouf-delegation'] == operational_proof
                    assert result['headers']['x-ouf-delegation-verified'] == 'mcp-operational-aggregate-v1'
                    assert 'authorization' not in result['headers']
            # Owner publication coverage is a hidden READ mode, never a global vector.
            for capability in ['ouf.gateway.operations.incidents','ouf.ingestion.operations.incidents','ouf.operations.incidents']:
                owner = CAPABILITIES[capability][0]
                route = '/internal/capabilities/v1/execute/'+capability
                for arguments, structurally_valid in [
                    ({'snapshot':True,'coverage':True,'limit':1},True),
                    ({'cursor':cursor,'coverage':True},True),
                    ({'resumeFrom':cursor,'limit':1},True),
                    ({'resumeFrom':cursor,'state':'OPEN'},False),
                    ({'snapshot':True,'coverage':True,'since':'2026-10-11T00:00:00Z'},False),
                    ({'coverage':True},False),
                    ({'resumeFrom':'00000000-0000-0000-0000-000000000000'},False),
                ]:
                    body = envelope()
                    body.update(CapabilityID=capability,GatewayBindingRef='capability://'+capability,
                                Owner=owner,Arguments=arguments,MaxResultBytes=524288,
                                AuthorizationDecisionRef='bundle:6:'+capability)
                    body['RequestHash'] = hashlib.sha256(json.dumps(arguments,sort_keys=True,separators=(',',':')).encode()).hexdigest()
                    body['Identity']['ServicePrincipalID'] = workload
                    code, raw = post(route,body,token('SERVICE'),operational_proof)
                    allowed = structurally_valid
                    assert code == (200 if allowed else 400),(capability,arguments,code,raw)
                    if allowed:
                        result = json.loads(raw)
                        assert result['body'] == arguments
                        if owner == 'mcp':
                            assert result['headers']['x-ouf-delegation'] == operational_proof
                            assert result['headers']['x-ouf-delegation-verified'] == 'mcp-operational-aggregate-v1'
                        else:
                            assert 'x-ouf-delegation' not in result['headers']
                        assert 'authorization' not in result['headers']
            code, _ = post('/internal/capabilities/v1/execute/ouf.operations.arbitrary', envelope(), token('SERVICE'), operational_proof)
            assert code == 404
            # The real APISIX OIDC/Lua chain must not deliver the MCP envelope,
            # workload bearer or caller-supplied proof to UDP's fixed endpoint.
            from tests.test_object_search_execute import request as search_request
            search_path='/internal/capabilities/v1/execute/urban.object.search'
            code,raw=post('/mcp',{},token(scope='mcp.connect urban.object.search',externalRoleRefs=['ente:viewer']))
            assert code==200,(code,raw)
            search_proof=json.loads(raw)['proof']
            search_args={'type':'ouf:Asset','pageSize':1} if udp_port else None
            code,raw=post(search_path,search_request(search_args),token('SERVICE'),search_proof)
            assert code==200,(code,raw)
            if udp_port:
                result=json.loads(raw)
                assert len(result['items'])==1 and result['items'][0]['urbanObjectId']=='00000000-0000-4000-8000-000000000011'
                assert result['nextCursor'] and result['partial'] is False
                code,raw=post(search_path,search_request({'type':'ouf:Asset','pageSize':1,'cursor':result['nextCursor']}),token('SERVICE'),search_proof)
                assert code==200,(code,raw)
                result=json.loads(raw)
                assert len(result['items'])==1 and result['items'][0]['urbanObjectId']=='00000000-0000-4000-8000-000000000022'
                # The remaining objects are hidden from this reader: no further page may reveal that they exist.
                assert result['nextCursor'] is None and result['partial'] is False
                assert '000000000033' not in raw.decode() and '000000000044' not in raw.decode()
                if includes_v2:
                    # The disposable PostgreSQL contains no promoted generation for this practice.
                    absent = dict(sourceId='prisma-esclusione', canonicalType='MOD', limit=1,
                                  publicationRef='bundle:1:sha256:' + 'a'*64,
                                  practiceRef='10000000-0000-4000-8000-000000000003')
                    status, answer = post(search_path, search_request(absent), token('SERVICE'), search_proof)
                    deferred = udp_env.get('OUF_UDP_DEFERRED_VISIBILITY_ENABLED', 'false').lower() == 'true'
                    assert status == (404 if deferred else 400) and not answer
                direct=urllib.request.Request(f'http://127.0.0.1:{udp_port}/api/udp/v1/objects/search',data=b'{"type":"ouf:Asset"}',headers={'Content-Type':'application/json'})
                with pytest.raises(urllib.error.HTTPError) as denied:urllib.request.urlopen(direct)
                assert denied.value.code==403
            else:
                forwarded=json.loads(raw)
                assert json.loads(forwarded['body'])=={'type':'ouf:Asset','pageSize':10}
                assert forwarded['authorization'] is None and forwarded['delegation'] is None
                encoded,signature=forwarded['receipt'].split('.')
                assert hmac.compare_digest(base64.urlsafe_b64decode(pad(signature)),hmac.new(('34'*32).encode(),('ouf-udp-search-owner-v1.'+encoded).encode(),hashlib.sha256).digest())
                receipt=json.loads(base64.urlsafe_b64decode(pad(encoded)))
                assert receipt['path'] == '/api/udp/v1/objects/search'
                assert receipt['capability'] == 'urban.object.search'
                assert receipt['bodyHash']==hashlib.sha256(forwarded['body'].encode()).hexdigest()
                assert receipt['tenant']=='tenant-a' and receipt['roles']=='ente:viewer' and receipt['client']=='chatgpt'
                if includes_v2:
                    for source, expected in [('prisma-liste', 200), ('unreadable', 404)]:
                        selector = dict(sourceId=source, canonicalType='MOD', limit=1,
                                        publicationRef='bundle:1:sha256:' + 'a'*64,
                                        practiceRef='390978ca-df5a-5662-8367-e8e45af9b093')
                        wire = json.dumps(selector, indent=3).encode()
                        doc = json.dumps(search_request(selector)).encode().replace(json.dumps(selector).encode(), wire)
                        status, answer = post(search_path, doc, token('SERVICE'), search_proof)
                        assert status == expected
                        payload, signed = csv_calls[-1]
                        assert payload == wire
                        receipt = json.loads(base64.urlsafe_b64decode(pad(signed.split('.')[0])))
                        assert receipt['bodyHash'] == hashlib.sha256(wire).hexdigest()
                        if expected == 404:
                            assert not answer
                        else:
                            assert set(json.loads(answer)) == {'publicationRef', 'lotId', 'sequenceNo',
                                                               'visibleHash', 'count', 'heldRows', 'state'}
            for bad_args in ({'type':'*'},{'type':'ouf:Asset','pageSize':101},{'type':'ouf:Asset','sql':'select *'}):
                code,raw=post(search_path,search_request(bad_args),token('SERVICE'),search_proof)
                assert code in (400,403),(code,raw)
            code,raw=post('/mcp',{},token(scope='mcp.connect'))
            assert code==200,(code,raw)
            code,raw=post(search_path,search_request(),token('SERVICE'),json.loads(raw)['proof'])
            assert code==403,(code,raw)
            bad_tenant=search_request();bad_tenant['Identity']['TenantID']='other'
            code,raw=post(search_path,bad_tenant,token('SERVICE'),search_proof)
            assert code in (400,403),(code,raw)
        except Exception:
            subprocess.run(['docker','logs','--tail','60',container_id],check=False)
            raise
        finally:
            subprocess.run(['docker','rm','-f',container_id],stdout=subprocess.DEVNULL,check=False)
