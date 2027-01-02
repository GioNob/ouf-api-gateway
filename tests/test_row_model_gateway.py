"""Offline OUF wave 1: actual release Lua and listener, simulated peer transports."""
import copy
import io
import json
import runpy
import secrets
from contextlib import nullcontext
from pathlib import Path
from threading import BoundedSemaphore
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest
from jsonschema import Draft7Validator, FormatChecker

from tests import test_execute_delegation as lua
from tests import test_source_api_conversation as source
from tests.release_bundle_fixture import ci_profile, load_release_routes, row_model_profile, source_api_profile
from tools import source_api_adapter as adapter
from tools.analysis_batch_mandate import BatchMandates, Clock, MANDATE_BINDING, START_BINDING
from tools.analysis_batch_protocol import START_DOMAIN, digest, parse, sign_binding, verify_binding, wire
from tools.analysis_batch_service import AUTHORIZATION_PATH, BASE, Authorization, Handler
from tools.gateway_release_bundle import generate
from tools.release_family_public_mcp import BATCH_START_KEY
from tools.release_family_row_model import ONBOARDING, SEMANTIC

CONTRACT = Path(__file__).resolve().parents[1] / 'contracts/ouf.row-model.v1'
V1 = runpy.run_path(str(CONTRACT / 'valida.py'))
MODELS = [V1['read'](CONTRACT / 'esempi' / (name + '.json')) for name in ('prima', 'rettifica', 'attesa')]
MANIFEST = V1['read'](CONTRACT / 'catalogo.json')
UNIT = MODELS[0]['source']['unitProfileRef']
TENANT = MODELS[0]['tenant']
BATCH = digest(b'analysis')
EPOCH = digest(b'epoch')
PAIR = dict(discoveryKind='API_SCHEMA', discoveryVersion=1)
START = b'x-ouf-analysis-batch-start'
OWNER_KEY = secrets.token_hex(32)
ISSUER = lua.INSTALL['issuerUrl']
MCP = lua.INSTALL['mcpServiceIdentity']
AUDIENCE = lua.INSTALL['gatewayAudience']


def uid():
    return str(uuid4())


def release_routes(tmp_path_factory, enabled, conversation=True, *, v2=False, batch=True, exchange=False,
                   overrides=None, published_data=False, open_data=False, open_data_object_url=False):
    directory = tmp_path_factory.mktemp('bundle')
    args = ('1' * 40, '.github/workflows/ci.yml', '11')
    generate(directory, *args, include_analysis_batch_start=batch,
             include_source_api_conversation=conversation, include_row_model=enabled, include_row_model_v2=v2,
             include_row_model_exchange=exchange, publishedData=published_data, open_data=open_data,
             open_data_object_url=open_data_object_url)
    if open_data:
        from tests.release_bundle_fixture import OPEN_DATA_PROFILE
        overrides = {**OPEN_DATA_PROFILE, **(overrides or {})}
    return resolve_routes(directory, args, v2=v2, exchange=exchange, overrides=overrides)


def resolve_routes(directory, args, *, v2, exchange, overrides=None):
    installation = dict(lua.INSTALL, installationId='fixture', revision='1')
    profile = {**ci_profile(installation, 18080), **source_api_profile(18080),
               BATCH_START_KEY: 'START', 'gateway.sourceApi.internalHost': 'private-host',
               'gateway.sourceApi.onboardingReceiptKeyEnv': 'OWNER',
               'gateway.sourceApi.bindingsReceiptKeyEnv': 'BINDINGS',
               'gateway.sourceApi.schemaNoticeScope': 'ingestion.schema.notice',
               'gateway.rateLimits.sourceApiNotices.count': 12,
               'gateway.rateLimits.sourceApiNotices.timeWindowSeconds': 60,
               **row_model_profile(v2=v2, exchange=exchange)}
    from tests.release_bundle_fixture import CSV_AUTHORITY_PROFILE
    profile.update(CSV_AUTHORITY_PROFILE)
    placeholders = json.loads((directory / 'manifest.json').read_bytes())['placeholders']
    if overrides:
        assert overrides.keys() <= set(placeholders)
        profile.update(overrides)
    resolved = load_release_routes(directory, *args, {key: profile[key] for key in placeholders})
    return {row['id']: row for row in resolved}


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    def release(enabled, conversation=True):
        return release_routes(tmp_path_factory, enabled, conversation)

    off, on = release(False), release(True)
    assert on.keys() - off.keys() == {'row-model-' + name for name in (
        'project', 'read', 'propose', 'catalog', 'assess', 'attest', 'catalog-changed')}
    for name in off:
        if name == 'trusted-human-onboarding-review':
            from tools.ths_browser import onboarding_selector, session_guard
            expected = copy.deepcopy(off[name])
            assert expected['vars'] == onboarding_selector(source=True)
            expected['vars'] = onboarding_selector(source=True, rows=True)
            hooks = expected['plugins']['serverless-pre-function']['functions']
            hooks[hooks.index(session_guard(source=True))] = session_guard(source=True, rows=True)
            assert on[name] == expected
        elif off[name].get('uri') != '/mcp':
            assert on[name] == off[name]
    isolated = release(True, conversation=False)
    assert 'mcp-source-api-prepare' not in isolated and 'source-api-fetch' not in isolated
    assert all(isolated[key] == on[key] for key in on.keys() - off.keys())
    return off, on


def execute(engine, route, phases, *, reencode=False):
    decode = engine.modules[b'cjson.safe'][b'decode']
    ctx = decode(wire(dict(matched_route=dict(value=route))))
    engine.request_context = ctx
    ctx[b'plugins'] = engine.lua.table()
    try:
        for phase in phases:
            for code in route['plugins'][phase]['functions']:
                engine.lua.execute(code.encode())(None, ctx)
            if reencode and phase == 'serverless-pre-function':
                engine.body = json.dumps(json.loads(engine.body), separators=(',', ':')).encode()
    finally:
        plugins = ctx[b'plugins']
        for index in range(1, len(plugins), 2):
            plugins[index][b'log'](plugins[index + 1], ctx)


def sign(routes, plan, *, enabled=True, claims=None, duplicate=False):
    route, = (r for r in routes[enabled].values() if r.get('uri') == '/mcp')
    claims = claims or dict(lua.human(), auth_time=970, tenant_id=TENANT)
    rpc = dict(method='tools/call', params=dict(name='source.analysis.plan', arguments=plan))
    engine = lua.Engine(claims, body=rpc)
    if duplicate:
        engine.body = engine.body.replace(b'"discoveryKind":', b'"discoveryKind":"bad","discoveryKind":')
    hook = route['plugins']['serverless-post-function']['functions'][2]
    ctx = engine.modules[b'cjson.safe'][b'decode'](wire(dict(matched_route=dict(value=route))))
    engine.lua.execute(hook.encode())(None, ctx)
    return engine.headers[START].decode()


class Peers:
    """Wire peers for MCP work evidence and Authorization's mTLS command client."""
    def __init__(self, plan, enabled=True):
        self.plan = plan
        self.settings = SimpleNamespace(installation='fixture', issuer=ISSUER, workload=MCP, audience=AUDIENCE,
                                        start_key=lua.KEY.encode(), binding_key=secrets.token_hex(32).encode(),
                                        row_model_enabled=enabled)
        self.now = 1_000_000
        self.phase = 'FIRST_ROUND'
        self.queries, self.calls = [], []
        self.view = dict(mandateRef=uid(), generation=1, version=1, state='ACTIVE',
                         analysisId=BATCH, expiresAtMs=self.now + 86_400_000)
        self.expected = PAIR if 'discoveryKind' in plan else {}
        self.restart()

    def restart(self):
        auth = Authorization.__new__(Authorization)
        auth.post = self.post
        self.api = BatchMandates(self.settings, None, auth, None, self, None,
                                 Clock(500, lambda: self.now, lambda: self.now))

    def evidence(self, raw):
        q = parse(raw)
        self.queries.append(q)
        assert q['contract'] == 'ouf.analysis.batch.mandate.v1'
        assert q['analysisId'] == BATCH and q['tenant'] == TENANT and q['subject'] == lua.human()['sub']
        assert q['assetId'] == self.plan.get('assetId', '') and q['profileId'] == UNIT['profileId']
        assert q['schemaHash'] == UNIT['schemaHash'][7:]
        assert {k: q[k] for k in PAIR if k in q} == self.expected
        return dict(clockSynchronized=True, observedAtMs=self.now, validUntilMs=self.now + 10000,
                    requestHash=digest(raw), bound=True, phase=self.phase, analysisId=BATCH, policyEpoch=EPOCH)

    def post(self, path, raw, headers, *args, **kwargs):
        action = path.removeprefix(AUTHORIZATION_PATH)
        q = parse(raw)
        self.calls.append((action, q))
        if action in ('issue', 'expire'):
            assert {k: q[k] for k in PAIR if k in q} == self.expected
            assert 'tableDiscoveryVersion' not in q
        if action == 'issue':
            assert q['unitProfileRef'] == self.plan['unitProfileRef']
            assert q['assetId'] == self.plan.get('assetId', '')
            assert q['profileId'] == UNIT['profileId'] and q['schemaHash'] == UNIT['schemaHash'][7:]
            assert q['issueKey'] == self.plan['commandKey']
            if len(self.calls) == 1:
                assert q['proof']['actorType'] == 'HUMAN' and q['proof']['authenticatedAtMs'] == 970000
            else:
                assert 'proof' not in q
                assert q == {k: v for k, v in self.calls[0][1].items() if k != 'proof'}
        elif action == 'expire':
            assert q['reason'] == 'CANCELLED'
            self.view.update(state='EXPIRED', version=2)
        elif action == 'revoke':
            assert headers['Authorization']
            self.view.update(state='REVOKED', version=2)
        else:
            assert action == 'read'
        return 200, wire(self.view), {}

    def request(self, action, body, status=200, *, pinned=True, human=False):
        # Feed the HTTP handler a pinned in-memory connection, without opening a socket.
        data = wire(body)
        header = (f'POST {BASE}{action} HTTP/1.0\r\nContent-Type: application/json\r\n'
                  f'Content-Length: {len(data)}\r\n').encode()
        if human:
            header += b'Authorization: Bearer synthetic\r\n'
        stream = io.BytesIO(header + b'\r\n' + data)
        out = io.BytesIO()
        cert = b'fixture'
        conn = SimpleNamespace(makefile=lambda *_: stream, sendall=out.write, getpeercert=lambda binary_form=False: cert if binary_form else {})
        server = SimpleNamespace(api=self.api, pins={digest(cert): 'mcp'} if pinned else {}, data=BoundedSemaphore())
        Handler(conn, ('fixture', 0), server)
        head, raw = out.getvalue().split(b'\r\n\r\n')
        self.last_headers = {k.lower(): v for k, v in (line.decode().split(': ', 1) for line in head.splitlines()[1:])}
        assert int(head.split()[1]) == status, raw
        return parse(raw)


def test_lua_and_listener_deny_partial_mixed_or_disabled(routes):
    plan = dict(mode='BATCH_V1', unitProfileRef=UNIT, commandKey=uid(), **PAIR)
    peers = Peers(plan, enabled=False)
    signed = sign(routes, plan)
    assert peers.request('prepare', dict(startProof=signed), 403)['code'] == 'ANALYSIS_START_PROOF_DENIED'
    peers.settings.row_model_enabled = True
    payload = verify_binding(signed, peers.settings.start_key, START_DOMAIN, 'bad')
    assert payload['plan'] == plan and payload['actor'] == 'HUMAN' and payload['authTime'] == 970
    with pytest.raises(lua.Denied):
        sign(routes, plan, enabled=False)
    with pytest.raises(lua.Denied):
        sign(routes, plan, duplicate=True)
    with pytest.raises(lua.Denied):
        sign(routes, plan, claims=dict(lua.workload(), auth_time=970))
    for bad in [
        *[{k: v for k, v in plan.items() if k != name} for name in PAIR],
        *[dict(plan, discoveryVersion=v) for v in (0, 2, True, 1.0, '1')],
        dict(plan, discoveryKind='TABLE'), dict(plan, tableDiscoveryVersion=1),
        dict(plan, profileId=UNIT['profileId']), dict(plan, commandKey='bad'),
        dict(plan, unitProfileRef=dict(UNIT, unitRef='table:0'), assetId=uid(), tableDiscoveryVersion=1),
    ]:
        with pytest.raises(lua.Denied):
            sign(routes, bad)
        invalid = sign_binding(peers.settings.start_key, START_DOMAIN, dict(payload, plan=bad))
        peers.request('prepare', dict(startProof=invalid), 403)
    peers.request('prepare', dict(startProof=signed), 403, pinned=False)
    peers.request('prepare', dict(startProof=signed + 'x'), 403)
    assert not peers.calls and not peers.queries


@pytest.mark.parametrize('unit', ['collection:0', 'table:0', 'sheet:3'])
def test_issue_restart_expire_and_d129(routes, unit):
    api = unit == 'collection:0'
    plan = dict(mode='BATCH_V1', commandKey=uid(), unitProfileRef=dict(UNIT, unitRef=unit),
                **(PAIR if api else dict(tableDiscoveryVersion=1, assetId=uid())))
    peers = Peers(plan, enabled=api)
    proof = sign(routes, plan, enabled=api)
    pending = peers.request('prepare', dict(startProof=proof))
    start = peers.api.verify(pending['startBinding'], START_BINDING)
    assert all(start[k] == v for k, v in plan.items())
    issue = dict(mandateRef=pending['mandateRef'], startBinding=pending['startBinding'], generation=1,
                 commandKey=plan['commandKey'], analysisId=BATCH, policyEpoch=EPOCH)
    active = peers.request('issue', dict(issue, startProof=proof))
    bound = peers.api.verify(active['mandateBinding'], MANDATE_BINDING)
    assert all(bound[k] == v for k, v in start.items())
    peers.now += 3 * 3600_000
    peers.settings.row_model_enabled = False
    peers.restart()
    assert peers.request('issue', issue) == active
    handle = {k: active[k] for k in ('mandateRef', 'generation', 'mandateBinding')}
    if api:
        dispatch = dict(handle, analysisId=BATCH, operation='semantic.search.batch', arguments={},
                        attemptId=uid(), correlationId=uid())
        assert peers.request('dispatch', dispatch, 403)['code'] == 'ANALYSIS_OPERATION_NOT_ALLOWED'
        for change in (dict(discoveryVersion=False), dict(tableDiscoveryVersion=1)):
            forged = peers.api.sign(MANDATE_BINDING, dict(bound, **change))
            peers.request('expire', dict(handle, expectedVersion=1, mandateBinding=forged), 403)
    peers.phase = 'CANCELLED'
    assert peers.request('expire', dict(handle, expectedVersion=1))['state'] == 'EXPIRED'
    assert [q['action'] for q in peers.queries] == ['issue', 'expire']
    assert [action for action, _ in peers.calls] == ['issue', 'issue', 'expire']


def test_revocation_remains_effective_after_restart(routes):
    plan = dict(mode='BATCH_V1', commandKey=uid(), unitProfileRef=UNIT, **PAIR)
    peers = Peers(plan)
    proof = sign(routes, plan)
    pending = peers.request('prepare', dict(startProof=proof))
    issue = dict(mandateRef=pending['mandateRef'], startBinding=pending['startBinding'], generation=1,
                 commandKey=plan['commandKey'], analysisId=BATCH, policyEpoch=EPOCH)
    active = peers.request('issue', dict(issue, startProof=proof))
    handle = dict(mandateRef=active['mandateRef'], generation=1)
    peers.request('revoke', dict(handle, expectedVersion=1), 403)
    peers.request('revoke', dict(handle, expectedVersion=1), human=True)
    peers.restart()
    assert peers.request('read', dict(handle, mandateBinding=active['mandateBinding']))['state'] == 'REVOKED'
    assert peers.request('issue', issue) == peers.view


def assert_private_host(route, internal='private-host', exchange='exchange.invalid'):
    assert route['labels']['ouf-exposure'] == 'internal'
    assert route['host'] == (exchange if route['id'] == 'row-model-handoff-read' else internal)


def mediate(route, claims, body, headers, *, uri=None, tls=True, mtls=True, raw=None, certificate=None,
            body_forbidden=False):
    assert_private_host(route)
    assert route['upstream']['scheme'] == 'https' and route['upstream']['retries'] == 0
    plugins = route['plugins']
    if route.get('vars') or route['uri'].endswith('*'):
        assert 'proxy-rewrite' not in plugins
    else:
        owners = {
            'onboarding-managed-file-read': '/api/internal/v1/onboarding/managed-files/content',
            'row-model-managed-review-prepare': '/api/internal/v1/onboarding/managed-file-mcp/review-prepare',
            'row-model-create': '/api/internal/v1/onboarding/managed-file-mcp/create',
            'row-model-adopt': '/api/semantic/v1/proposal-commands/adopt',
            'row-model-discovery-assess': '/api/internal/v1/semantic/discovery/assess',
            'row-model-get': '/api/internal/v1/semantic/consultation/get',
        }
        assert plugins['proxy-rewrite']['uri'] == owners.get(route['id'], route['uri'])
    claims = {key: value for key, value in claims.items() if value is not None}
    engine = lua.Engine(claims, {'Content-Type': 'application/json',
                                 **{k: v for k, v in headers.items() if isinstance(v, str)}}, body, uri=route['uri'])
    for name, value in headers.items():
        if isinstance(value, list):
            engine.headers[name.lower().encode()] = engine.lua.table_from([v.encode() for v in value])
    ngx = engine.lua.globals()[b'ngx']
    ngx[b'var'][b'request_uri'] = (uri or route['uri']).encode()
    ngx[b'var'][b'ouf_source_api_tls_verified'] = b'1' if tls else b'0'
    ngx[b'var'][b'ssl_client_verify'] = b'SUCCESS' if mtls else b'NONE'
    if certificate is None:
        client = claims.get('azp') or claims.get('client_id')
        certificate = next((role for role in ('onboarding', 'semantic', 'mcp', 'ingestion', 'udp', 'authorization')
                            if route['labels'].get('ouf-' + role + '-workload') == client), 'unknown')
    ngx[b'var'][b'ssl_client_raw_cert'] = certificate.encode()
    engine.modules[b'ngx.ssl'] = engine.lua.table_from({b'cert_pem_to_der': lambda pem: pem})
    if route['id'] == 'r4a-udp-runtime-lake-write':
        decoded = engine.modules[b'cjson.safe'][b'decode'](wire(dict(valid=True, payload=claims)))
        engine.modules[b'resty.jwt'] = engine.lua.table_from({b'load_jwt': lambda *_: decoded})
    ngx[b'req'][b'get_method'] = lambda: route['methods'][0].encode()
    ngx[b'req'][b'get_body_file'] = lambda: None
    if raw is not None:
        engine.body = raw
    elif body is None:
        engine.body = b''
    if uri and '?' in uri:
        from urllib.parse import parse_qs
        args = parse_qs(uri.partition('?')[2], keep_blank_values=True)
        query = {key: values[0] if len(values) == 1 else values for key, values in args.items()}
        ngx[b'req'][b'get_uri_args'] = lambda limit: engine.modules[b'cjson.safe'][b'decode'](wire(query))
    if body_forbidden:
        def refuse(*_):
            raise AssertionError('the body was read')
        for name in (b'read_body', b'get_body_data', b'get_body_file', b'set_body_data', b'socket'):
            ngx[b'req'][name] = refuse
        engine.modules[b'apisix.core'][b'request'] = engine.lua.table_from({b'get_body': refuse})
    if route['labels'].get('ouf-csv-version'):
        from tests.test_codelist_exchange import preserve_nulls
        preserve_nulls(engine)
    core = engine.modules[b'apisix.core']
    core[b'json'] = engine.modules[b'cjson.safe']
    if 'request-validation' in plugins:
        validator = Draft7Validator(plugins['request-validation']['body_schema'], format_checker=FormatChecker())
        core[b'schema'] = engine.lua.table_from({b'check': lambda *_: validator.is_valid(json.loads(engine.body))})
    engine.lua.globals()[b'OWNER'] = OWNER_KEY.encode()
    engine.lua.execute(b"os.getenv=function(name) if name=='OWNER' or name=='OWNER_KEY' or name=='DISCOVERY_KEY' then return OWNER end return TEST_KEY end")
    original = engine.body
    phases = ('serverless-pre-function', 'serverless-post-function')
    if plugins['serverless-pre-function']['phase'] in ('header_filter', 'body_filter'):
        phases = ('serverless-post-function',)
    # Exercise terminating owner calls separately with an in-memory upstream.
    hooks = plugins.get('serverless-post-function', {}).get('functions', [])
    if hooks and 'local response = client:request(request)' in hooks[-1]:
        route = copy.deepcopy(route)
        engine.owner_hook = route['plugins']['serverless-post-function']['functions'].pop()
    execute(engine, route, phases,
            reencode='request-validation' in plugins and route['labels']['ouf-mediation'] == 'row-model-v2')
    assert engine.body == original
    return engine


def delegated(routes, action, args, *, corrupt=False, scope=None, tenant=TENANT, result_limit=None,
              client=MCP, csv_source=None, **options):
    route = routes[True]['row-model-' + action]
    read = action in ('read', 'reconcile')
    cap = 'ouf.source.api.' + ('read' if read else 'prepare')
    if csv_source:
        assert read
        cap = 'ouf.managed-source.onboarding.read'
    proof = lua.proof(dict(lua.human(), tenant_id=tenant, scope=scope or cap))
    if corrupt:
        proof = ('x' if proof[0] != 'x' else 'y') + proof[1:]
    body = lua.envelope()
    body['Identity']['TenantID'] = tenant
    body.update(Owner='onboarding', CapabilityID=cap, GatewayBindingRef='capability://' + cap,
                OperationClass='READ' if read else 'COMMAND', Arguments=args,
                RequestHash=digest(wire(args)), MaxResultBytes=result_limit if result_limit is not None else (1048576 if action == 'read' else 65536))
    headers = {'X-OUF-Delegation': proof, 'X-OUF-Source-Api-Receipt': 'forged',
               'X-Correlation-ID': body['CorrelationID'], 'Idempotency-Key': body['IdempotencyKey'],
               'X-Tool-Attempt-ID': body['AttemptID']}
    claims = dict(lua.workload(), tenant_id=tenant, azp=client, source_id=csv_source or MODELS[0]['source']['sourceId'])
    if route['labels']['ouf-mediation'] == 'row-model-v2':
        claims['scope'] = cap
    engine = mediate(route, claims, body, headers, **options)
    assert b'authorization' not in engine.headers and b'x-ouf-delegation' not in engine.headers
    receipt = verify_binding(engine.headers[b'x-ouf-source-api-receipt'].decode(), OWNER_KEY.encode(),
                             'ouf-source-api-owner-v1', 'bad')
    assert receipt['path'] == route['uri'] == ONBOARDING + action
    assert receipt['method'] == 'POST' and receipt['capability'] == cap
    assert receipt['tenant'] == tenant and receipt['subject'] == body['Identity']['PrincipalID']
    assert receipt['bodyHash'] == digest(engine.body) and receipt['exp'] == 1030
    return json.loads(engine.body)['Arguments']


def service(routes, action, doc, **changes):
    route = routes[True]['row-model-' + action]
    to_semantic = action in ('catalog', 'assess')
    assert route['uri'] == (SEMANTIC if to_semantic else ONBOARDING) + action
    caller = 'onboarding' if to_semantic else 'semantic'
    scope = {'catalog': 'ouf.semantic.row-model.read', 'assess': 'ouf.semantic.row-model.assess',
             'attest': 'ouf.onboarding.row-model.attest',
             'catalog-changed': 'ouf.onboarding.row-model.invalidate'}[action]
    assert route['plugins']['openid-connect']['required_scopes'] == [scope]
    claims = dict(lua.workload(), tenant_id=TENANT, azp=route['labels']['ouf-' + caller + '-workload'], scope=scope)
    if action in ('assess', 'attest'):
        claims['source_id'] = doc.get('model', doc.get('basis', {})).get('source', {}).get('sourceId')
    claims.update(changes)
    engine = mediate(route, claims, doc, {'X-OUF-Tenant-ID': 'forged', 'X-OUF-Delegation': 'forged'})
    assert b'authorization' in engine.headers and not any(k.startswith(b'x-ouf-') for k in engine.headers)
    return json.loads(engine.body) if engine.body else None


def test_private_sequence_against_owners(routes):
    practice = uid()
    ids = dict(batchId=BATCH, analysisId=MODELS[0]['analysisId'])
    project = dict(ids, unitProfileRef=UNIT, expectedVersion=0)
    assert delegated(routes, 'project', project) == project
    read = dict(ids, unitProfileRef=UNIT, practiceRef=practice, contract='ouf.row-model.v1', view='ROW_MODEL')
    service(routes, 'catalog', None)
    previous = None
    for revision, model in enumerate(MODELS, 1):
        assert model['revision'] == revision and model['source']['unitProfileRef'] == UNIT
        assert model['catalog']['hash'] == V1['H'](MANIFEST)
        base = {k: v for k, v in model.items() if k != 'result'}
        args = dict(practiceRef=practice, analysisId=ids['analysisId'], expectedVersion=revision)
        assess = service(routes, 'assess', dict(args, basis=base))
        result = {k: v for k, v in model['result'].items() if k != 'approval'}
        # The third vector is frozen after THS. Semantic attests the candidate before approval.
        if revision == 3:
            result['status'] = 'VERIFICATO_SU_SCHEMA'
        assert result['status'] == 'VERIFICATO_SU_SCHEMA'
        verified = dict(assess['basis'], result=result)
        attested = service(routes, 'attest', dict(args, model=verified, manifest=MANIFEST, generation=1))
        assert attested['model'] == verified and attested['manifest'] == MANIFEST
        binding = result['binding']
        assert binding == V1['binding'](verified)
        deferred = {r['obligation']: (r['code'], r['owner'], r['phase'])
                    for r in result['rules'] if r['status'] == 'DEFERRED'}
        assert deferred == V1['OBLIGATIONS']
        assert delegated(routes, 'read', read) == read
        if revision <= 2:
            proposal = dict(ids, practiceRef=practice, expectedVersion=revision, expectedRevision=revision,
                            basisHash=binding['basisHash'], commandKey=uid(), readingHash=binding['planHash'],
                            reason='Verificare il riferimento')
            assert delegated(routes, 'propose', proposal) == proposal
        if revision == 2:
            assert model['plan']['change']['previousBasisHash'] == previous['basisHash']
        if revision == 3:
            assert previous['basisHash'] != binding['basisHash'] and previous['planHash'] == binding['planHash']
            assert result['rules'] == MODELS[1]['result']['rules']
            approval = model['result']['approval']
            assert approval['channel'] == 'THS' and approval['basisHash'] == binding['basisHash']
            assert approval['rulesHash'] == V1['H'](result['rules']) and model['result']['status'] == 'ATTESA_LOTTO'
        previous = binding
    service(routes, 'catalog-changed', dict(eventId=uid(), catalog=model['catalog'], generation=2))


def test_no_public_extension_or_tampered_delegation(routes):
    args = dict(batchId=BATCH, analysisId=MODELS[0]['analysisId'], unitProfileRef=UNIT,
                practiceRef=uid(), contract='ouf.row-model.v1', view='ROW_MODEL')
    for action in ('read', 'prepare'):
        public = routes[True]['mcp-source-api-' + action]['plugins']['request-validation']['body_schema']
        assert not Draft7Validator(public['properties']['Arguments']).is_valid(args)
    for options in (dict(corrupt=True), dict(scope='ouf.source.api.prepare'), dict(tls=False),
                    dict(uri=ONBOARDING + 'read?extra')):
        with pytest.raises(lua.Denied):
            delegated(routes, 'read', args, **options)
    for bad in (dict(args, analysisId=BATCH), dict(args, approval={}), dict(args, view='OPEN'),
                dict(args, unitProfileRef=dict(UNIT, unitRef='table:0')), dict(args, contract='ouf.row-model.v2')):
        with pytest.raises(lua.Denied):
            delegated(routes, 'read', bad)


@pytest.mark.parametrize('action', ['catalog', 'assess', 'attest', 'catalog-changed'])
def test_private_service_requires_distinct_workload_and_scope(routes, action):
    for changes in (dict(azp=MCP), dict(client_id=MCP), dict(scope='other'), dict(tenant_id=''),
                    dict(ouf_actor_type='HUMAN'), dict(exp=999)):
        with pytest.raises(lua.Denied):
            service(routes, action, {}, **changes)
    if action == 'attest':
        doc = dict(analysisId=MODELS[0]['analysisId'], practiceRef=uid(), expectedVersion=1,
                   model=MODELS[0], manifest=MANIFEST, generation=1)
        for bad in (dict(doc, Arguments={}), dict(doc, model=MODELS[2]), dict(doc, analysisId=uid()),
                    dict(doc, model=dict(MODELS[0], tenant='other')), dict(doc, manifest='x' * 2097152),
                    {k: v for k, v in doc.items() if k != 'generation'}):
            with pytest.raises(lua.Denied):
                service(routes, action, bad)


def test_schema_authenticated_bytes_only_v2_hash_changes():
    fixture = source.CustodyConversation()
    fixture.setUp()
    fixture.config.credential_present.return_value = True
    args = dict(bindingRef=fixture.ref, parameters=dict(resource='SCHEMA', collection='edicole'), correlationId=uid())
    body, headers = fixture.service_request(adapter.FETCH_PATH, args)
    limiter = Mock(admit=lambda _: nullcontext())
    native = MODELS[0]['source']
    fields = list(native['projection']['document']['properties'])
    doc = dict(collection=args['parameters']['collection'], epoch='1', schemaVersion=native['schemaVersion'],
               fields=fields, fieldsSha256=digest(wire(fields)), key=native['projection']['key'], geometry=None,
               projection=native['projection'])
    changed = json.loads(wire(doc))
    changed['projection']['document']['properties']['nome']['description'] += ' (ente)'
    hashes = []
    ready_profiles = []
    with patch.object(adapter, 'exchange') as vertical:
        for response in (doc, changed):
            raw = json.dumps(response, indent=2, ensure_ascii=False).encode()
            vertical.return_value = adapter.Upstream(200, {'Content-Type': ['application/json'],
                                                    'X-Schema-Version': [doc['schemaVersion']]}, raw)
            out = adapter.dispatch(fixture.config, 'POST', adapter.FETCH_PATH, headers, body,
                                   limiter=limiter, now=source.NOW)
            assert out.body == raw
            received = json.loads(out.body)
            assert received['fieldsSha256'] == doc['fieldsSha256']
            assert {k: v for k, v in received.items() if k != 'projection'} == {
                k: v for k, v in doc.items() if k != 'projection'}
            # Simulated Onboarding uses the READY pin, independently of the enriched document.
            pin = tuple(received[k] for k in ('collection', 'schemaVersion', 'fieldsSha256', 'epoch'))
            ready_profiles.append((pin, UNIT.copy()))
            hashes.append(V1['schema_hash'](received))
        with pytest.raises(adapter.SourceFailure):
            adapter.dispatch(fixture.config, 'POST', adapter.FETCH_PATH, headers, body + b' ',
                             limiter=limiter, now=source.NOW)
        assert [c.args[1] for c in vertical.call_args_list] == ['/collections/edicole/schema'] * 2
    assert ready_profiles[0] == ready_profiles[1]
    fixture.config.publication.assert_not_called()
    assert hashes[0] == native['schemaHash'] == UNIT['schemaHash'] and hashes[0] != hashes[1]
