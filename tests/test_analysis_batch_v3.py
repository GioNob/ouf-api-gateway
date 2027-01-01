"""M8 option 47. Real bundle Lua and listener with in-memory transports only."""
import ctypes
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from tests import test_execute_delegation as lua, test_row_model_gateway as gw
from tests.release_bundle_fixture import before_request_alignment, canonical_json
from tests.test_csv_discovery_gateway import BATCH
from tools import analysis_batch_service as service
from tools.analysis_batch_mandate import BatchMandates, Clock, MANDATE_BINDING
from tools.analysis_batch_protocol import Denied, START_DOMAIN, digest, parse, sign_binding, verify_binding, verify_start, wire

V2 = 'ouf.analysis.batch.installation.v2'
V3 = 'ouf.analysis.batch.installation.v3'
DOMAIN = 'ouf-analysis-batch-start-v2'
ARGS = ('1' * 40, '.github/workflows/ci.yml', '33')
ID = '11111111-1111-4111-8111-111111111111'
PLAN = dict(mode='BATCH_V1', commandKey=ID, assetId=ID, profileId=ID, schemaHash='a'*64)
LOCAL = dict(mode='linux-adjtimex', maxErrorMs=500)


def test_branch_106_bundle_bytes(tmp_path):
    # Original 106 pins for legacy profiles and CSV v2 with the current private response checks.
    for opts, bundle, manifest in [
        ({}, '4a4c87f37402b12296011c3b8dbba2c0e592ceffae5cd220ed3c0832d4d8e026',
         '658b975a529a7c7c6740653ec19db048ddde4a35e0b5a70f244d6e9752a05636'),
        (dict(include_analysis_batch_start=True),
         '32e0010d6efd68dad4e35cd2e0f04a669d12649adff70ebeff4dc8e69c36438e',
         'a772819538c433210ff69311e5af8f18e62845fca721fa59bc26a3c5fae793e6'),
        (dict(include_analysis_batch_start=True, include_row_model=True, include_row_model_v2=True),
         '46180fdf2b67120e4310ee44d33b653024639beaa6d135df7eed8a91b7cea521',
         '8f11b1362601d103c10c613052673937268abbb7a17f03fc7c14411639b947db'),
    ]:
        gw.generate(tmp_path, *ARGS, **opts)
        payload = (tmp_path / 'bundle.json').read_bytes()
        metadata = (tmp_path / 'manifest.json').read_bytes()
        sums = f'{digest(payload)}  bundle.json\n{digest(metadata)}  manifest.json\n'.encode()
        assert (tmp_path / 'SHA256SUMS').read_bytes() == sums
        current, info = json.loads(payload), json.loads(metadata)
        assert info['bundleSha256'] == digest(payload)
        assert info['resourcesSha256'] == current['resourcesSha256'] == digest(canonical_json(current['resources']))
        current['resources'] = before_request_alignment(current['resources'])
        if opts.get('include_row_model_v2'):
            # Reconstruct only the client binding from the historical CSV release.
            field = 'iam.thsClientId'
            current['placeholders'].remove({'name': field, 'type': 'string'})
            info['placeholders'].remove(field)
            route, = (r['body'] for r in current['resources'] if r['id'] == 'trusted-human-onboarding-approvals-post')
            assert route['labels'].pop('ouf-ths-client-id') == {'$installation': field}
            hooks = route['plugins']['serverless-post-function']['functions']
            start = hooks[0].index('        local route = ctx and ctx.matched_route')
            end = hooks[0].index('            return ngx.exit(403)', start)
            original = "        if claims.azp ~= 'ouf-ths' or (claims.client_id ~= nil and claims.client_id ~= 'ouf-ths') then\n"
            hooks[0] = hooks[0][:start] + original + hooks[0][end:]
        info['resourcesSha256'] = current['resourcesSha256'] = digest(canonical_json(current['resources']))
        info['bundleSha256'] = digest(canonical_json(current))
        assert info['bundleSha256'] == bundle
        assert digest(canonical_json(info)) == manifest


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    result = []
    for contract in (V2, V3):
        root = tmp_path_factory.mktemp('release')
        gw.generate(root, *ARGS, include_analysis_batch_start=True, analysis_batch_contract=contract)
        result.append(gw.resolve_routes(root, ARGS, v2=False, exchange=False))
    return result


def test_bundle_requires_explicit_valid_combination(tmp_path):
    with pytest.raises(ValueError):
        gw.generate(tmp_path, *ARGS, analysis_batch_contract=V3)
    with pytest.raises(ValueError):
        gw.generate(tmp_path, *ARGS, include_analysis_batch_start=True, analysis_batch_contract='v3')


def fixture(contract=V3):
    cfg = SimpleNamespace(contract=contract, installation='fixture', issuer=gw.ISSUER, audience=gw.AUDIENCE,
                          workload=gw.MCP, start_key=lua.KEY.encode(), binding_key=b'cd'*32,
                          owner_keys={'read': b'ef'*32}, max_result_bytes=65536)
    clock = Clock(500, lambda: 1000000, lambda: 0, synchronized=(lambda: True) if contract == V3 else None)
    view = dict(mandateRef=ID, generation=1, version=1, state='ACTIVE', analysisId='b'*64, expiresAtMs=12345678)
    auth = Mock()
    auth.command.return_value = view
    mcp = Mock()
    mcp.evidence.side_effect = lambda raw, **kw: dict(requestHash=digest(raw), clockSynchronized=True,
        observedAtMs=1000000, validUntilMs=1010000, bound=True, phase='FIRST_ROUND',
        policyEpoch='c'*64, analysisId='b'*64)
    return BatchMandates(cfg, None, auth, None, mcp, Mock(), clock)


def signed(api, **changes):
    v3 = api.config.contract == V3
    payload = dict(v=2 if v3 else 1, installation='fixture', issuer=gw.ISSUER, audience=gw.AUDIENCE,
                   workload=gw.MCP, tenant='tenant-a', subject='human-a', client='chatgpt', actor='HUMAN',
                   scope=lua.human()['scope'], iat=1000, exp=1060, authTime=977, plan=PLAN)
    if v3:
        payload.update(acr='1', amr=[])
    payload.update(changes)
    return sign_binding(api.config.start_key, DOMAIN if v3 else START_DOMAIN, payload)


def prepare(api, proof):
    pending = api.prepare(dict(startProof=proof), {}, None)
    return pending, dict(mandateRef=pending['mandateRef'], startBinding=pending['startBinding'], generation=1,
                         commandKey=ID, analysisId='b'*64, policyEpoch='c'*64)


def test_branch_106_signatures_and_owner_bytes():
    api = fixture(V2)
    proof = signed(api)
    pending, issue = prepare(api, proof)
    active = api.issue(dict(issue, startProof=proof), {}, None)
    assert digest(proof.encode()) == '28ce8825cb877b2d5f2cf3ee108f47e7b742e37f59146fb13737ddab6f49884b'
    assert digest(wire(pending)) == 'ba7672b97a9e17638838368a8957576abb44670615d9b3ba40e1c6a14065e6c8'
    assert digest(wire(api.authorization.command.call_args.args[1])) == (
        '8cd10b1dbdbd695b68d8e69805ac873460a0750dc05ae33c7372cc7d7013f62c')
    assert digest(wire(active)) == '3dccd49af9b4fe85009e2bb8f650715909b520a0f64ea339585ac4cb9adb72e2'


@pytest.mark.parametrize('claims,expected', [({}, []), ({'amr': []}, []), ({'amr': ['pwd', 'otp']}, ['otp', 'pwd'])])
def test_verified_consent_through_issue_and_reconciliation(routes, claims, expected):
    api = fixture()
    proof = gw.sign(routes, PLAN, claims=dict(lua.human(), auth_time=977, **claims))
    _, issue = prepare(api, proof)
    active = api.issue(dict(issue, startProof=proof), {}, None)
    assert api.authorization.command.call_args.args[1]['proof'] == dict(
        actorType='HUMAN', phase='FIRST_ROUND', mode='BATCH_V1', authenticatedAtMs=977000,
        observedAtMs=1000000, validUntilMs=1010000, acr='1', amr=expected)
    assert 'acr' not in parse(api.mcp_state.evidence.call_args.args[0])
    assert api.issue(issue, {}, None) == active
    assert 'proof' not in api.authorization.command.call_args.args[1]
    with pytest.raises(Denied):
        api.issue(dict(issue, startProof=signed(api, acr='other')), {}, None)
    assert api.authorization.command.call_count == 2


def test_lua_and_listener_reject_malformed_context(routes):
    api = fixture()
    for field, invalid in [('acr', [None, '', 'bad value', 'é', 'x'*513, 1, []]),
                           ('amr', ['pwd', {}, [1], [''], ['a b'], ['x'*65], ['pwd']*2, list(map(str, range(17)))])]:
        for value in invalid:
            claims = dict(lua.human(), auth_time=977)
            if value is None:
                del claims[field]
            else:
                claims[field] = value
            with pytest.raises(lua.Denied):
                gw.sign(routes, PLAN, claims=claims)
            with pytest.raises(Denied):
                verify_start(signed(api, **{field: value}), api.config, 1000000)
    for extra in (dict(amr=None), dict(amr=['pwd', 'otp']), dict(v=1), dict(extra=True)):
        with pytest.raises(Denied):
            verify_start(signed(api, **extra), api.config, 1000000)
    for missing in ('acr', 'amr'):
        payload = verify_binding(signed(api), api.config.start_key, DOMAIN, 'bad')
        del payload[missing]
        with pytest.raises(Denied):
            verify_start(sign_binding(api.config.start_key, DOMAIN, payload), api.config, 1000000)


def test_v3_csv_and_v2_claim_isolation(routes, tmp_path):
    claims = dict(lua.human(), auth_time=977, amr=['pwd', 'otp'], scope='ouf.managed-source.preview')
    old = gw.sign(routes, PLAN, enabled=False, claims=claims)
    payload = verify_start(old, fixture(V2).config, 1000000)
    assert 'acr' not in payload and 'amr' not in payload
    with pytest.raises(Denied):
        verify_start(old, fixture().config, 1000000)
    gw.generate(tmp_path, *ARGS, include_row_model=True, include_row_model_v2=True, analysis_batch_contract=V3)
    current = gw.resolve_routes(tmp_path, ARGS, v2=True, exchange=False)
    plan = dict(PLAN, unitProfileRef=dict(unitRef='table:0', profileId=ID, profileVersion=1,
                                         schemaHash='sha256:' + 'a'*64), tableDiscoveryVersion=1)
    proof = gw.sign([None, current], plan, claims=claims)
    config = fixture().config
    config.row_model_enabled = config.row_model_v2_enabled = True
    payload = verify_start(proof, config, 1000000)
    assert payload['tableMandate'] and payload['amr'] == ['otp', 'pwd']


def test_same_command_cannot_rebind_proofless_owner_replay():
    v2, v3 = fixture(V2), fixture()
    _, legacy = prepare(v2, signed(v2))
    _, current = prepare(v3, signed(v3))
    assert current['mandateRef'] != legacy['mandateRef']
    assert prepare(fixture(), signed(v3))[1] == current


@pytest.mark.parametrize('source,target', [(V2, V3), (V3, V2)])
def test_cross_profile_and_rollback_even_with_identical_keys(source, target):
    before, after = fixture(source), fixture(target)
    proof = signed(before)
    _, issue = prepare(before, proof)
    active = before.issue(dict(issue, startProof=proof), {}, None)
    handle = {k: active[k] for k in ('mandateRef', 'generation', 'mandateBinding')}
    for action, body in [('prepare', dict(startProof=proof)), ('issue', issue),
                         ('issue', dict(issue, startProof=signed(after))), ('read', handle),
                         ('expire', dict(handle, expectedVersion=1)), ('dispatch', dispatch(handle))]:
        with pytest.raises(Denied) as denied:
            after.handle(action, wire(body), 'mcp')
        assert denied.value.status == 403
    after.authorization.command.assert_not_called()
    after.mcp_state.evidence.assert_not_called()
    after.semantic.send.assert_not_called()


def dispatch(handle):
    return dict(handle, analysisId='b'*64, operation='semantic.search.batch', arguments=BATCH,
                attemptId=ID, correlationId=ID)


def issued(api, deadline=12345678):
    api.authorization.command.return_value['expiresAtMs'] = deadline
    proof = signed(api)
    _, issue = prepare(api, proof)
    active = api.issue(dict(issue, startProof=proof), {}, None)
    handle = {k: active[k] for k in ('mandateRef', 'generation', 'mandateBinding')}
    binding = api.verify(handle['mandateBinding'], MANDATE_BINDING)
    claims = {k: binding[k] for k in ('issuer', 'tenant', 'subject', 'client', 'workload', 'scope')}
    claims.update(actorType='HUMAN', roles=[], acr='1', decisionRef='decision', validUntilMs=1005500)
    api.authorization.command.reset_mock()
    api.authorization.command.return_value = dict(api.authorization.command.return_value, receiptContext=claims)
    api.semantic.send.return_value = 200, b'{}', {}
    return handle


def transport(kind=service.HTTPS, status=200, data=b'{}'):
    # Exercise the actual HTTPS adapter through connect, request and response.
    endpoint = object.__new__(kind)
    endpoint.timeout, endpoint.path = 3, '/evidence'
    endpoint.connection = Mock()
    connection = endpoint.connection.return_value
    response = MagicMock(status=status, length=0)
    response.read.return_value = data
    response.getheader.return_value = '15'
    response.__enter__.return_value = response
    connection.getresponse.return_value = response
    return endpoint, connection


@pytest.mark.parametrize('status', [408, 425, 429, 500, 502, 503, 504, 599])
@pytest.mark.parametrize('fault', [b'', b'<html>', b'{}', b'{"code":"UNKNOWN"}', 'short', 'timeout'])
def test_authorization_wait_without_evidence(status, fault):
    endpoint, connection = transport(service.Authorization, status, fault)
    response = connection.getresponse.return_value
    response.getheader.return_value = '137'
    if fault == 'short':
        response.read.return_value = b'{"code":"REGISTRY_FAILURE"}'
        response.length = 100
    if fault == 'timeout':
        response.read.side_effect = TimeoutError
    with pytest.raises(Denied) as error:
        endpoint.command('admit', {})
    assert (error.value.status, error.value.retry_after, error.value.code) == (
        status, '137', service.AUTHORIZATION_UNAVAILABLE)
    connection.request.assert_called_once()


@pytest.mark.parametrize('status', [408, 425, 429, 503])
def test_owner_wait_without_reading_body(status):
    endpoint, connection = transport(status=status)
    response = connection.getresponse.return_value
    response.getheader.return_value = '2678400'
    response.read.side_effect = AssertionError('waited for optional owner details')
    assert endpoint.send('/semantic', b'{}', {}, 4096) == (status, b'', {'Retry-After': '2678400'})
    connection.close.assert_called_once()


def test_short_columns():
    endpoint, connection = transport(data=b'{')
    response = connection.getresponse.return_value
    response.getheader.return_value = None
    response.length = 1
    with pytest.raises(Denied) as error:
        endpoint.send('/semantic', b'{}', {}, 4096, columns=True)
    assert error.value.status == 503


def test_dispatch_shares_remaining_time_between_control_and_owner(monkeypatch):
    now = [1000.]
    monkeypatch.setattr(service.time, 'monotonic', lambda: now[0])
    monkeypatch.setattr(service.threading, 'Timer', Mock())
    endpoint, connection = transport()
    endpoint.timeout = 15
    control, admission = transport()

    def handle(*args):
        control.post('/admit', b'{}', {}, 4096, 'control')
        now[0] += 4
        return endpoint.send('/semantic', b'{}', {}, 4096)

    handler = SimpleNamespace(server=SimpleNamespace(api=SimpleNamespace(handle=handle)), reply=Mock())
    service.Handler.run_action(handler, 'dispatch', b'{}', 'mcp', None)
    assert admission.timeout == 3 and connection.timeout == 11
    assert [call.args[0] for call in service.threading.Timer.call_args_list] == [3, 11]
    endpoint.send('/semantic', b'{}', {}, 4096)
    assert connection.timeout == 15


def test_exhausted_dispatch_stays_transient_without_sending():
    endpoint, connection = transport()
    token = service.DISPATCH_DEADLINE.set(0)
    try:
        with pytest.raises(Denied) as rejected:
            endpoint.send('/semantic', b'{}', {}, 4096)
        assert rejected.value.status == 503
        connection.connect.assert_not_called()
    finally:
        service.DISPATCH_DEADLINE.reset(token)


def ready(server):
    handler = SimpleNamespace(server=server, path='/health/ready', reply=Mock())
    service.Handler.do_GET(handler)
    return handler.reply.call_args.args[0]


def probe(server):
    stop = Mock()
    stop.is_set.side_effect = [False, True]
    service.monitor_readiness(server, 10, stop)


def test_v2_readiness_preserves_monitor_window_on_clock_regression():
    api = fixture(V2)
    server = SimpleNamespace(api=api, ready_until=10000)
    result = []
    for now in (1000000, 999999, 1000000):
        api.clock.wall = lambda: now
        result.append(ready(server))
    assert result == [204, 503, 204]


@pytest.mark.parametrize('status', [503, 200])
def test_unverifiable_mcp_exchange_needs_fresh_evidence_and_probe(status):
    api = fixture()
    request = wire(dispatch(issued(api)))
    healthy = api.mcp_state
    api.mcp_state, connection = transport(status=status, data=b'invalid')
    server = SimpleNamespace(api=api)
    probe(server)
    assert ready(server) == 204
    with pytest.raises(Denied, match='ANALYSIS_AUTHORITY_UNAVAILABLE') as error:
        api.handle('dispatch', request, 'mcp')
    assert error.value.status == 503
    if status == 503:
        assert error.value.retry_after == '15'
    connection.request.assert_called_once()
    api.authorization.command.assert_not_called()
    assert ready(server) == 503
    if status == 503:
        probe(server)
        assert ready(server) == 503
    api.mcp_state = healthy
    assert api.handle('dispatch', request, 'mcp')[0] == 200
    assert ready(server) == 503
    probe(server)
    assert ready(server) == 204


def test_late_mcp_response_cannot_restore_readiness_after_newer_503():
    api = fixture()
    server = SimpleNamespace(api=api)
    probe(server)
    failed, _ = transport(status=503)
    original = api.mcp_state.evidence.side_effect

    def delayed(raw, **kw):
        response = original(raw)
        with pytest.raises(Denied, match='ANALYSIS_AUTHORITY_UNAVAILABLE'):
            api.clock.evidence(failed, dict(action='dispatch'))
        return response

    api.mcp_state.evidence.side_effect = delayed
    api.clock.evidence(api.mcp_state, dict(action='issue'))
    probe(server)
    assert ready(server) == 503
    api.mcp_state.evidence.side_effect = original
    api.clock.evidence(api.mcp_state, dict(action='issue'))
    probe(server)
    assert ready(server) == 204


def test_probe_started_before_failure_cannot_reopen_readiness():
    api = fixture()
    server = SimpleNamespace(api=api)
    probe(server)
    failed, _ = transport(status=503)

    def failure_and_recovery_during_probe():
        with pytest.raises(Denied, match='ANALYSIS_AUTHORITY_UNAVAILABLE'):
            api.clock.evidence(failed, dict(action='dispatch'))
        api.clock.evidence(api.mcp_state, dict(action='dispatch'))

    api.mcp_state.reachable.side_effect = failure_and_recovery_during_probe
    probe(server)
    assert ready(server) == 503
    api.mcp_state.reachable.side_effect = None
    probe(server)
    assert ready(server) == 204


@pytest.mark.parametrize('action', ['dispatch', 'expire'])
@pytest.mark.parametrize('local,remote,rtt', [(990, 1010, 0), (1010, 990, 0), (990, 980, 20)])
def test_deadline_straddled_by_local_or_mcp_interval(action, local, remote, rtt):
    api = fixture()
    handle = issued(api, deadline=1001000)
    original = api.mcp_state.evidence.side_effect
    api.clock.wall = lambda: 1000000 + local - rtt
    api.clock.monotonic = lambda: local - rtt

    def evidence(raw, **kwargs):
        api.clock.wall = lambda: 1000000 + local
        api.clock.monotonic = lambda: local
        return dict(original(raw), observedAtMs=1000000 + remote)

    api.mcp_state.evidence.side_effect = evidence
    body = dispatch(handle) if action == 'dispatch' else dict(handle, expectedVersion=1)
    with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED') as error:
        api.handle(action, wire(body), 'mcp')
    assert error.value.status == 503
    api.authorization.command.assert_not_called()
    api.semantic.send.assert_not_called()


@pytest.mark.parametrize('target', ['mcp', 'issue', 'reconcile', 'read', 'admit', 'expire', 'closed', 'semantic'])
def test_sync_lost_in_connect_stops_before_request(target):
    api = fixture()
    handle = issued(api, deadline=1000000 if target == 'expire' else 12345678)
    if target == 'closed':
        original = api.mcp_state.evidence.side_effect
        api.mcp_state.evidence.side_effect = lambda raw, **kw: dict(original(raw), phase='CLOSED')
    action, body = 'dispatch', dispatch(handle)
    if target in ('issue', 'reconcile'):
        action = 'issue'
        proof = signed(api)
        _, body = prepare(api, proof)
        if target == 'issue':
            body['startProof'] = proof
    elif target == 'expire':
        action, body = 'expire', dict(handle, expectedVersion=1)
    elif target == 'read':
        action, body = 'read', handle
    if target == 'semantic':
        api.semantic, connection = transport()
    elif target == 'mcp':
        api.mcp_state, connection = transport()
    else:
        api.authorization, connection = transport(service.Authorization)
    connection.connect.side_effect = lambda: setattr(api.clock, 'synchronized', lambda: False)
    with pytest.raises(Denied) as error:
        api.handle(action, wire(body), 'mcp')
    connection.connect.assert_called_once()
    connection.request.assert_not_called()
    connection.close.assert_called_once()
    assert (error.value.status, error.value.code) == (503, 'ANALYSIS_CLOCK_UNVERIFIED')


@pytest.mark.parametrize('target,elapsed', [
    ('issue', 1000), ('admit', 990), ('semantic', 990), ('receipt', 5000),
    ('mcp-proof', 10000), ('expire', 10000),
])
def test_time_passes_during_connect(target, elapsed):
    api = fixture()
    deadline = 1000000 if target == 'expire' else 1001000 if target in ('admit', 'semantic') else 12345678
    handle = issued(api, deadline)
    action, body = 'dispatch', dispatch(handle)
    if target == 'issue':
        proof = signed(api, exp=1001)
        _, body = prepare(api, proof)
        action, body = 'issue', dict(body, startProof=proof)
    elif target == 'expire':
        action, body = 'expire', dict(handle, expectedVersion=1)
    if target in ('admit', 'semantic'):
        original = api.mcp_state.evidence.side_effect
        api.mcp_state.evidence.side_effect = lambda raw, **kw: dict(original(raw), observedAtMs=1000020)
    if target in ('semantic', 'receipt'):
        api.semantic, connection = transport()
    else:
        api.authorization, connection = transport(service.Authorization)

    def connect():
        api.clock.wall = lambda: 1000000 + elapsed
        api.clock.monotonic = lambda: elapsed

    connection.connect.side_effect = connect
    with pytest.raises(Denied) as error:
        api.handle(action, wire(body), 'mcp')
    connection.connect.assert_called_once()
    connection.request.assert_not_called()
    assert error.value.status == 503


@pytest.mark.parametrize('elapsed', [0, 999])
def test_dispatch_with_time_remaining_after_connect(elapsed):
    api = fixture()
    request = wire(dispatch(issued(api, deadline=1001000)))
    admitted = api.authorization.command.return_value
    api.authorization, owner = transport(service.Authorization, data=wire(admitted))
    api.semantic, semantic = transport()

    def connect():
        api.clock.wall = lambda: 1000000 + elapsed
        api.clock.monotonic = lambda: elapsed

    semantic.connect.side_effect = connect
    assert api.handle('dispatch', request, 'mcp')[0] == 200
    owner.request.assert_called_once()
    semantic.request.assert_called_once()


def test_revocation_remains_available_over_https_without_time():
    api = fixture()
    view = dict(api.authorization.command.return_value, version=2, state='REVOKED')
    api.authorization, connection = transport(service.Authorization, data=wire(view))
    api.clock.synchronized = lambda: False
    request = wire(dict(mandateRef=ID, generation=1, expectedVersion=1))
    assert api.handle('revoke', request, 'human', 'Bearer synthetic')[0] == 200
    connection.request.assert_called_once()
    api.mcp_state.evidence.assert_not_called()


@pytest.fixture
def local_config(monkeypatch):
    cfg = dict(contract=V3, installationId='fixture', issuer=gw.ISSUER, audience=gw.AUDIENCE, workload=gw.MCP,
               authorization={}, semantic={}, mcpState={}, localClock=LOCAL, clockSkewMs=500, timeoutSeconds=3,
               readinessSeconds=10, maxResultBytes=65536, dispatchCapacity=2,
               listen=dict(host='fixture', port=8443, caFile='', certFile='', keyFile='',
                           mcpCertSha256='a'*64, humanRelayCertSha256='b'*64))
    for name in ('Authorization', 'HTTPS', 'tls_context'):
        monkeypatch.setattr(service, name, Mock())
    monkeypatch.setattr(service, 'credential', lambda _, key, env: digest(key.encode()))
    monkeypatch.setattr(service, 'Listener', lambda address, api, *args: SimpleNamespace(api=api))
    return cfg


def test_external_discovery_requires_owner(local_config, tmp_path):
    cfg = dict(local_config, rowModelEnabled=True, rowModelV2Enabled=True, csvExternalDiscoveryV2Enabled=True)
    with pytest.raises(ValueError, match='meaningVerification'):
        service.application(cfg)
    cfg['meaningVerification'] = dict(endpoint={}, tokenFile=str(tmp_path/'token'), receiptKeyFile=str(tmp_path/'key'))
    with pytest.raises(ValueError, match='csvExternalDiscoveryV2Enabled'):
        service.application(dict(cfg, csvExternalDiscoveryV2Enabled=1))
    server, _ = service.application(cfg)
    assert server.api.config.csv_external_discovery_v2 is True


def test_semantic_timeout_is_independent_of_control_timeout(local_config):
    service.application(local_config)
    assert service.HTTPS.call_args.args == (local_config['semantic'], 15)
    assert service.HTTPS.call_args_list[0].args == (local_config['mcpState'], 3)
    assert service.Authorization.call_args.args == (local_config['authorization'], 3)


def test_closed_context_and_readiness(local_config):
    cfg = local_config
    for changes in (dict(rights={}), dict(contract=V2), dict(contract=V2, rights={}), dict(localClock={}),
                    dict(localClock=dict(LOCAL, mode='off')), dict(localClock=dict(LOCAL, maxErrorMs=True)),
                    dict(localClock=dict(LOCAL, extra=True)), dict(localClock=dict(LOCAL, maxErrorMs=0))):
        with pytest.raises(ValueError):
            service.application(dict(cfg, **changes))
    for key in ('localClock', 'contract'):
        with pytest.raises(ValueError):
            service.application({k: v for k, v in cfg.items() if k != key})
    fragment = Path(__file__).resolve().parents[1] / 'deploy/authority/analysis-batch-v3.fragment.json'
    server, interval = service.application({**cfg, **parse(fragment.read_bytes())})
    api = server.api
    assert api.receipt_context is None and service.HTTPS.call_count == 2
    assert api.config.contract == V3
    assert interval == 10 and api.clock.skew_ms == 2000

    def monitor():
        probe(server)
        return server.ready_until

    assert api.clock.synchronized.args == (1000,)
    api.clock.synchronized = Mock(return_value=False)
    assert monitor() == 0
    handler = SimpleNamespace(server=server, path='/health/live', reply=Mock())
    service.Handler.do_GET(handler)
    handler.reply.assert_called_with(204)
    handler.path = '/health/ready'
    service.Handler.do_GET(handler)
    handler.reply.assert_called_with(503)
    api.clock.synchronized.return_value = True
    assert monitor() > 0
    service.Handler.do_GET(handler)
    handler.reply.assert_called_with(204)
    api.authorization.reachable.assert_called()
    api.mcp_state.reachable.assert_called()
    api.mcp_state.evidence.assert_not_called()
    api.mcp_state.evidence.side_effect = lambda raw, **kw: dict(requestHash=digest(raw), clockSynchronized=False)
    with pytest.raises(Denied):
        api.clock.evidence(api.mcp_state, dict(action='issue'))
    assert monitor() == 0
    now = api.clock.wall()
    api.mcp_state.evidence.side_effect = lambda raw, **kw: dict(requestHash=digest(raw), clockSynchronized=True,
                                                          observedAtMs=now, validUntilMs=now+10000)
    api.clock.evidence(api.mcp_state, dict(action='issue'))
    assert monitor() > 0
    api.authorization.reachable.side_effect = OSError
    assert monitor() == 0


def test_holdover_config(local_config):
    for value in (True, False, None, '1', 1.0, -1, 30001):
        with pytest.raises(ValueError):
            service.application(dict(local_config, localClock=dict(LOCAL, holdoverMs=value)))
    for value in (0, 1, 30000):
        server, _ = service.application(dict(local_config, localClock=dict(LOCAL, holdoverMs=value)))
        assert server.api.clock.holdover_ms == value
    assert service.application(local_config)[0].api.clock.holdover_ms == 0


@pytest.fixture
def discipline(local_config, monkeypatch):
    sample = SimpleNamespace(tick=0, offset=0, status=0, error=500000, result=0)

    def query(pointer):
        pointer._obj.status = sample.status
        pointer._obj.maxerror = sample.error
        return sample.result

    monkeypatch.setattr(sys, 'platform', 'linux')
    monkeypatch.setattr(ctypes, 'CDLL', Mock(return_value=SimpleNamespace(adjtimex=Mock(side_effect=query))))

    def start(source=None):
        config = dict(local_config, localClock=source or dict(LOCAL, holdoverMs=8000))
        server = service.application(config)[0]
        sample.server = server
        clock = server.api.clock
        clock.wall = lambda: 100000 + sample.tick + sample.offset
        clock.monotonic = lambda: sample.tick
        return clock

    sample.start = start
    sample.clock = start()
    return sample


@pytest.mark.parametrize('source', [LOCAL, dict(LOCAL, holdoverMs=0)])
def test_holdover_disabled(discipline, source):
    clock = discipline.start(source)
    clock.checked()
    discipline.status = 0x40
    with pytest.raises(Denied):
        clock.checked()


def test_holdover_readiness(discipline):
    s = discipline
    probe(s.server)
    s.status, s.result = 0x40, 5
    s.tick = 7000
    assert ready(s.server) == 204
    s.tick = 8000
    assert ready(s.server) == 503
    s.status, s.result = 0, 0
    probe(s.server)
    assert ready(s.server) == 204


def test_holdover_transitions(discipline, caplog):
    caplog.set_level('INFO')
    s = discipline
    check = s.clock.checked
    s.status, s.result = 0x40, 5
    with pytest.raises(Denied):
        check()
    s.status, s.result = 0, 0
    check()
    s.tick = 1000
    check()
    s.status, s.result = 0x40, 5
    s.tick = 7999
    assert check() == 107999
    s.tick = 8999
    check()
    s.tick = 9000
    with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED'):
        check()
    s.tick += 7200000
    with pytest.raises(Denied):
        check()
    s.status, s.result = 0, 0
    check()
    s.status = 0x40
    check()
    s.status = 0
    check()
    s.error += 1
    with pytest.raises(Denied):
        check()
    assert caplog.messages == [
        'clock UNVERIFIED -> SYNCED', 'clock SYNCED -> HOLDOVER',
        'clock HOLDOVER -> UNVERIFIED', 'clock UNVERIFIED -> SYNCED',
        'clock SYNCED -> HOLDOVER', 'clock HOLDOVER -> SYNCED',
        'clock SYNCED -> UNVERIFIED']


@pytest.mark.parametrize('direction', [-1, 1])
def test_holdover_skew_from_proof(discipline, direction):
    s = discipline
    s.clock.checked()
    s.status = 0x40
    s.tick, s.offset = 2000, direction * 500
    s.clock.checked()
    s.tick, s.offset = 3000, direction * 501
    with pytest.raises(Denied):
        s.clock.checked()


def test_holdover_restart(discipline):
    s = discipline
    s.clock.checked()
    s.status = 0x40
    s.clock.checked()
    with pytest.raises(Denied):
        s.start().checked()


def test_holdover_age_starts_before_the_kernel_query(discipline):
    s = discipline
    probe = s.clock.synchronized

    def paused():
        result = probe()
        s.tick += 9000
        return result

    s.clock.synchronized = paused
    s.clock.checked()
    s.clock.synchronized = probe
    s.status, s.result, s.error = 0x40, 5, 16_000_000
    with pytest.raises(Denied):
        s.clock.checked()


def test_holdover_disabled_adds_no_log(discipline, caplog):
    s = discipline
    clock = s.start(LOCAL)
    caplog.set_level('INFO')
    clock.checked()
    s.status = 0x40
    with pytest.raises(Denied):
        clock.checked()
    assert not caplog.messages


def test_holdover_accepts_the_kernel_unsync_sample(discipline):
    # Measured sample after a step: TIME_ERROR, STA_UNSYNC, maxerror = NTP_PHASE_LIMIT.
    s = discipline
    s.clock.checked()
    s.status, s.result, s.error = 0x40, 5, 16_000_000
    s.tick = 4000
    assert s.clock.checked() == 104000 and s.clock.state == 'HOLDOVER'
    s.tick = 8000
    with pytest.raises(Denied):
        s.clock.checked()


@pytest.mark.parametrize('status,result,error', [(0, 0, 500001), (0xc0, 5, 0), (0, 5, 0), (0x40, -1, 0)])
def test_holdover_hard_failure(discipline, status, result, error):
    s = discipline
    s.clock.checked()
    s.status = 0x40
    s.clock.checked()
    s.status, s.result, s.error = status, result, error
    with pytest.raises(Denied):
        s.clock.checked()
    s.status, s.result, s.error = 0x40, 5, 0
    with pytest.raises(Denied):
        s.clock.checked()


def test_holdover_concurrent(discipline, caplog):
    s = discipline
    s.clock.checked()
    caplog.set_level('INFO')
    s.status = 0x40
    barrier = Barrier(8, timeout=5)

    def check(_):
        barrier.wait()
        return s.clock.checked()

    with ThreadPoolExecutor(8) as pool:
        assert list(pool.map(check, range(8))) == [100000] * 8
    assert caplog.messages == ['clock SYNCED -> HOLDOVER']


def test_kernel_status_and_error_bound(monkeypatch):
    from tools import analysis_batch_clock as kernel
    monkeypatch.setattr(kernel.sys, 'platform', 'linux')
    for state, status, error, expected in [(0, 0, 500000, True), (5, 0, 1, False), (0, 0x40, 1, False),
                                            (-1, 0, 1, False), (0, 0, 500001, False), (0, 0, -1, False)]:
        def query(pointer):
            sample = pointer._obj
            assert sample.modes == 0 and ctypes.sizeof(sample) == 208
            sample.status, sample.maxerror = status, error
            return state
        libc = Mock()
        libc.adjtimex.side_effect = query
        monkeypatch.setattr(ctypes, 'CDLL', Mock(return_value=libc))
        assert kernel.synchronized(500) is expected
    monkeypatch.setattr(ctypes, 'CDLL', Mock(side_effect=OSError))
    assert not kernel.synchronized(500)
    monkeypatch.setattr(kernel.sys, 'platform', 'win32')
    assert not kernel.synchronized(500)


def test_no_expiry_when_only_gateway_has_reached_deadline():
    api = fixture()
    api.authorization.command.return_value['expiresAtMs'] = 1000000
    proof = signed(api)
    _, issue = prepare(api, proof)
    active = api.issue(dict(issue, startProof=proof), {}, None)
    api.authorization.command.reset_mock()
    handle = {k: active[k] for k in ('mandateRef', 'generation', 'mandateBinding')}
    original = api.mcp_state.evidence.side_effect
    api.mcp_state.evidence.side_effect = lambda raw, **kw: dict(original(raw), observedAtMs=999999)
    with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED'):
        api.handle('expire', wire(dict(handle, expectedVersion=1)), 'mcp')
    api.authorization.command.assert_not_called()
    api.mcp_state.evidence.side_effect = original
    api.handle('expire', wire(dict(handle, expectedVersion=1)), 'mcp')
    assert api.authorization.command.call_args.args[1]['reason'] == 'ABSOLUTE_DEADLINE'


def test_uncertain_clock_blocks_issue_expiry_and_forwarding():
    api = fixture()
    proof = signed(api)
    _, issue = prepare(api, proof)
    active = api.issue(dict(issue, startProof=proof), {}, None)
    handle = {k: active[k] for k in ('mandateRef', 'generation', 'mandateBinding')}
    api.authorization.command.reset_mock()
    api.clock.synchronized = lambda: False
    for action, body in [('prepare', dict(startProof=proof)), ('issue', issue),
                         ('issue', dict(issue, startProof=proof)), ('dispatch', dispatch(handle)),
                         ('expire', dict(handle, expectedVersion=1))]:
        with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED') as denied:
            api.handle(action, wire(body), 'mcp')
        assert denied.value.status == 503
    api.authorization.command.assert_not_called()
    api.clock.synchronized = lambda: True
    api.clock.wall = lambda: 999999
    for _ in range(2):
        with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED'):
            api.clock.checked()
    api.clock.wall = lambda: 1000000
    evidence = api.mcp_state.evidence.side_effect
    api.mcp_state.evidence.side_effect = lambda raw, **kw: dict(evidence(raw), observedAtMs=1000501, phase='CLOSED')
    with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED'):
        api.handle('dispatch', wire(dispatch(handle)), 'mcp')
    api.authorization.command.assert_not_called()
    api.mcp_state.evidence.side_effect = evidence

    def admit(action, payload, **kw):
        assert action == 'admit'
        api.clock.synchronized = lambda: False
        binding = api.verify(handle['mandateBinding'], MANDATE_BINDING)
        claims = {k: binding[k] for k in ('issuer', 'tenant', 'subject', 'client', 'workload', 'scope')}
        return dict(active, receiptContext=dict(claims, actorType='HUMAN', roles=[], acr='1',
                                               decisionRef='decision', validUntilMs=1005000))
    api.authorization.command.side_effect = admit
    with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED'):
        api.handle('dispatch', wire(dispatch(handle)), 'mcp')
    api.semantic.send.assert_not_called()


def test_hours_paused_then_fresh_admission_or_revocation():
    api = fixture()
    proof = signed(api)
    _, issue = prepare(api, proof)
    active = api.issue(dict(issue, startProof=proof), {}, None)
    handle = {k: active[k] for k in ('mandateRef', 'generation', 'mandateBinding')}
    request = wire(dispatch(handle))
    api.clock.synchronized = lambda: False
    delta = 3 * 3600000
    api.clock.monotonic = lambda: delta
    api.clock.wall = lambda: 1000000 + delta
    with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED'):
        api.handle('dispatch', request, 'mcp')
    assert api.authorization.command.call_count == api.mcp_state.evidence.call_count == 1
    api.semantic.send.assert_not_called()

    subprocess.run([sys.executable, '-B', '-c',
                    'from tests.test_analysis_batch_v3 import resume_after_restart\nresume_after_restart()'],
                   input=wire(dict(request=parse(request), active=active, delta=delta)),
                   cwd=Path(__file__).resolve().parents[1], check=True, timeout=30)


def resume_after_restart():
    data = parse(sys.stdin.buffer.read())
    request, active, delta = wire(data['request']), data['active'], data['delta']
    handle = data['request']
    restarted = fixture()
    assert restarted.clock.last is None and restarted.clock.monotonic() == 0
    restarted.clock.wall = lambda: 1000000 + delta
    with pytest.raises(Denied, match='ANALYSIS_CLOCK_UNVERIFIED'):
        restarted.handle('dispatch', request, 'mcp')
    restarted.authorization.command.assert_not_called()
    restarted.semantic.send.assert_not_called()
    original = restarted.mcp_state.evidence.side_effect
    restarted.mcp_state.evidence.side_effect = lambda raw, **kw: dict(
        original(raw), observedAtMs=1000000+delta, validUntilMs=1010000+delta)
    bound = restarted.verify(handle['mandateBinding'], MANDATE_BINDING)
    claims = {k: bound[k] for k in ('issuer', 'tenant', 'subject', 'client', 'workload', 'scope')}
    claims.update(actorType='HUMAN', roles=[], acr='admitted', decisionRef='decision', validUntilMs=1005000+delta)
    restarted.authorization.command.return_value = dict(active, receiptContext=claims)
    restarted.semantic.send.return_value = 200, b'{}', {}
    assert restarted.handle('dispatch', request, 'mcp')[0] == 200
    assert restarted.authorization.command.call_args.args[0] == 'admit'
    sent = parse(restarted.semantic.send.call_args.args[1])
    assert sent['Identity']['AuthenticationContextRef'] == 'admitted'

    restarted.clock.synchronized = lambda: False
    revoke = wire(dict(mandateRef=ID, generation=1, expectedVersion=1))
    restarted.authorization.command.return_value = dict(active, state='REVOKED', version=2)
    restarted.handle('revoke', revoke, 'human', 'Bearer synthetic')
    assert restarted.authorization.command.call_args.args[0] == 'revoke'
    restarted.clock.synchronized = lambda: True
    restarted.authorization.command.side_effect = Denied(403, 'MANDATE_REVOKED')
    with pytest.raises(Denied, match='MANDATE_REVOKED'):
        restarted.handle('dispatch', request, 'mcp')
    assert restarted.mcp_state.evidence.call_count == 3
    restarted.semantic.send.assert_called_once()
