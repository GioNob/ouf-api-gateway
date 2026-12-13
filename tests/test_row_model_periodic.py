"""C1/C8. Exercise the packaged private routes with synthetic owner data only."""
import json
import os
import subprocess
import time
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from tests import test_row_model_gateway as gw
from tests.test_execute_delegation import Denied, workload
from tests.test_row_model_packaging import FILES, WORKFLOW, workflow_packager
from tools import gateway_release_bundle as release
from tools.mcp_dispatch_contract import MANIFEST
from tools.release_family_row_model import INTERNAL, exchange_resources

H = gw.V1['H']
FIXTURE = gw.V1['read'](Path(__file__).parent / 'fixtures/row-model-periodic.json')
V, PINS = FIXTURE['vectors'], FIXTURE['pins']
SCOPE = V['P']['scope']
FETCH = V['first']['grant']['sourceCapability']
O, A, I = 'onboarding', 'authorization', 'ingestion'
UDP = 'ouf-udp-object-resolution'
POSTS = {
    'lot-preflight': ('ingestion/lot-preflights', O, 'ouf.ingestion.lot-preflight.write', V['P']),
    'lot-grant': ('onboarding/lot-grants', I, 'ouf.onboarding.lot-grant.request', V['first']['request']),
    'run-receipt': ('onboarding/source-api/run-receipts/*', I, 'ouf.source.api.run-receipt.report', V['receipt']),
    **{f'udp-installed-{p}': (f'udp/mapping-compatibility/installed/{p.upper()}', p,
                              f'ouf.udp.lot.{p}.installed.read', V['query']) for p in (O, A)},
    **{f'udp-lot-head-{p}': (f'udp/lot-head/{p.upper()}', p, f'ouf.udp.lot.{p}.head.read', V['Q'])
       for p in (I, O, A)},
}
DECISIONS = {p + '-ingestion-decision' for p in (O, A)}


def test_c8_all_pins():
    expanded = deepcopy(V)
    assert V['proof'] == dict(V['query'], state='INSTALLED')
    assert V['query']['attestationRef'] == V['first']['grant']['attestationRefs']['UDP']
    assert len(V['P']) == 14 and len(PINS) == 30
    previous = None
    for i, name in enumerate(('first', 'second', 'third'), 1):
        req = V[name]['request']
        lot = req['lot']
        assert lot['sequenceNo'] == req['snapshotGeneration'] == i
        assert lot['baseVisibleHash'] == req['base']['visibleHash']
        if previous:
            assert req['base'] == previous
        command = {'lot': lot}
        assert H(command) == req['commandHash']
        grant = {**V['first']['grant'], **req}
        assert len(grant) == 29 and grant == {**grant, **V['P']}
        outcome = H(f'outcome-{i}')
        previous = dict(V['Q'], sequenceNo=i, lotId=lot['lotId'], ingestionRunId=lot['ingestionRunId'],
                        outcomeHash=outcome, visibleHash=H(['visible', outcome]))
        full = dict(request=req, command=command, grant=grant, result=previous,
                    **{p: dict(V['first'][p], grantHash=H(grant)) for p in ('O', 'A')})
        if i == 1:
            assert V[name] == full
        expanded[name] = full
    assert V['deny']['allowed'] is False and V['deny']['grantHash'] == expanded['third']['A']['grantHash']
    for path, expected in PINS.items():
        value = expanded
        for key in path.split('.'):
            value = value[key]
        assert H(value) == expected, path


@pytest.fixture(scope='module')
def profiles(tmp_path_factory):
    def generate(enabled):
        return gw.release_routes(tmp_path_factory, False, v2=True, exchange=True, periodic_lots=enabled,
                                 overrides={'iam.workloadClients.onboarding': V['P']['onboardingClient'],
                                            'gateway.sourceApi.fetchScope': FETCH})
    return generate(False), generate(True)


def test_private_delta_and_distinct_fetch(profiles):
    old, new = profiles
    assert new.keys() - old.keys() == {'row-model-' + name for name in POSTS}
    assert all(new[key] == row for key, row in old.items()
               if key not in {'row-model-' + d for d in DECISIONS})
    assert gw.digest(MANIFEST.read_bytes()) == '9973171034251963ad5314c3565653fdbe9f6a533abf869499b28d15f1286aee'
    assert new['source-api-fetch']['plugins']['openid-connect']['required_scopes'] == [FETCH]
    for name in POSTS.keys() | DECISIONS:
        route = new['row-model-' + name]
        labels, plugins = route['labels'], route['plugins']
        assert route['host'] == 'private-host' and labels['ouf-exposure'] == 'internal'
        assert labels['ouf-fetch-scope'] == FETCH != labels['ouf-capability']
        assert plugins['response-rewrite'] == {'headers': {'set': {'Cache-Control': 'no-store'}}}
        assert 'proxy-cache' not in plugins and 'redirect' not in plugins
        assert route['upstream']['scheme'] == 'https' and route['upstream']['retries'] == 0
        if name in DECISIONS or name in ('lot-grant', 'run-receipt'):
            assert int(labels['ouf-owner-response-limit']) == 1 << 20
        if name in POSTS:
            path, role, scope, _ = POSTS[name]
            assert route['methods'] == ['POST'] and route['uri'] == INTERNAL + path
            assert labels['ouf-caller'] == role and labels['ouf-capability'] == scope
            assert plugins['openid-connect']['required_scopes'] == [scope]
            limit = 4096 if name.startswith('udp-') else 65536
            assert plugins['client-control']['max_body_size'] == plugins['request-validation']['max_req_body_size'] == limit


def test_workflow_opt_in_and_verified_inventory(workflow_packager):
    directories = []
    for value in (None, '', 'false', 'true'):
        result, directory = workflow_packager('true', v2=True, periodic=value)
        assert result.returncode == 0, result.stderr
        directories.append(directory)
        inventory = release.verify_exchange(directory)
        expected = {name for name, _, _ in exchange_resources()}
        if value == 'true':
            expected.update(POSTS)
            bundle = json.loads((directory / 'bundle.json').read_bytes())
            by_id = {r['id']: r['body'] for r in bundle['resources']}
            assert 'source-api-fetch' not in by_id
            for name in POSTS:
                body = by_id['row-model-' + name]
                assert body['labels']['ouf-fetch-scope'] == release.installation('gateway.sourceApi.fetchScope')
                owner = UDP if name.startswith('udp-') else (
                    'ouf-ingestion-runtime' if name == 'lot-preflight' else 'ouf-onboarding')
                node, = body['upstream']['nodes']
                assert node['host'] == release.installation('services.bindings.' + owner)
                assert node['port'] == release.installation('services.ports.' + owner)
        assert {r['id'] for r in inventory['routes']} == {'row-model-' + name for name in expected}
        for row in inventory['routes']:
            name = row['id'].removeprefix('row-model-')
            if name in POSTS:
                assert row['uri'] == INTERNAL + POSTS[name][0]
    for filename in FILES:
        assert len({(d / filename).read_bytes() for d in directories[:3]}) == 1
    with pytest.raises(ValueError):
        release.verify_exchange(directories[-1], periodic_lots=False)
    with pytest.raises(ValueError):
        release.verify_exchange(directories[0], periodic_lots=True)


def test_missing_periodic_route_prevents_publication(tmp_path, monkeypatch):
    order = release.ordered_resources

    def incomplete(rows):
        return order([row for row in rows if row['id'] != 'row-model-udp-installed-authorization'])

    monkeypatch.setattr(release, 'ordered_resources', incomplete)
    with pytest.raises(ValueError, match='missing private release route'):
        release.generate(tmp_path, '1' * 40, WORKFLOW, '56', include_periodic_lots=True,
                         include_row_model_v2=True, include_row_model_exchange=True)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('periodic,v2,exchange', [
    ('true', False, None), ('true', True, 'false'), ('true', False, 'true'),
    ('TRUE', True, 'true'), ('true ', True, 'true'), ('1', True, 'true'),
])
def test_bad_workflow_no_candidate(workflow_packager, periodic, v2, exchange):
    result, directory = workflow_packager(exchange, v2=v2, periodic=periodic)
    assert result.returncode and not directory.exists()


@pytest.mark.parametrize('flag,v2,exchange', [(1, True, True), ('false', True, True), (None, True, True),
                                              (True, False, False), (True, True, False), (True, False, True)])
def test_bad_generator_no_candidate(tmp_path, flag, v2, exchange):
    with pytest.raises(ValueError):
        release.generate(tmp_path, '1' * 40, WORKFLOW, '56', include_periodic_lots=flag,
                         include_row_model_v2=v2, include_row_model_exchange=exchange)
    assert not list(tmp_path.iterdir())


def token(route, role, scope):
    return dict(workload(), tenant_id=SCOPE['tenant'], source_id=SCOPE['sourceId'],
                azp=route['labels'][f'ouf-{role}-workload'], scope=scope)


def send(profiles, name, *, doc=None, headers=None, claims=None, uri=None, route=None, **options):
    path, role, scope, default = POSTS[name]
    if doc is None:
        doc = default
    route = route or profiles[1]['row-model-' + name]
    if headers is None:
        headers = {} if name.startswith('udp-') else {'Idempotency-Key': H(doc)}
    credentials = token(profiles[1]['row-model-' + name], role, scope)
    return gw.mediate(route, {**credentials, **(claims or {})}, doc, headers,
                      uri=uri or INTERNAL + path.replace('*', SCOPE['sourceId']), **options)


@pytest.mark.parametrize('name', POSTS)
def test_admission_matrix_and_original_bytes(profiles, name):
    route = profiles[1]['row-model-' + name]
    path, role, scope, doc = POSTS[name]
    key = {} if name.startswith('udp-') else {'Idempotency-Key': H(doc)}
    raw = json.dumps(doc, indent=2).encode() + b'\n'
    engine = send(profiles, name, headers={**key, 'X-OUF-Principal-ID': 'forged', 'Cookie': 'synthetic'}, raw=raw)
    assert engine.body == raw
    assert b'x-ouf-principal-id' not in engine.headers and b'cookie' not in engine.headers
    assert engine.headers.get(b'idempotency-key', b'').decode() == key.get('Idempotency-Key', '')
    for other in (O, A, I, 'mcp', 'udp', 'semantic'):
        if other != role:
            with pytest.raises(Denied, match='403'):
                send(profiles, name, claims={'azp': route['labels'][f'ouf-{other}-workload']})
            with pytest.raises(Denied, match='403'):
                send(profiles, name, certificate=other)
    for _, _, other_scope, _ in POSTS.values():
        if other_scope != scope:
            with pytest.raises(Denied, match='403'):
                send(profiles, name, claims=dict(scope=other_scope))
    for wrong in [dict(ouf_actor_type='HUMAN'), dict(client_id='wrong'), dict(iss='wrong'), dict(aud='wrong'),
                  dict(sub=''), dict(source_id=None), dict(tenant_id=None), dict(scope=FETCH),
                  dict(scope=scope + ' ' + scope), dict(scope=scope + ' ' + FETCH), dict(scope=' ' + scope)]:
        with pytest.raises(Denied, match='403'):
            send(profiles, name, claims=wrong)
    for options in [dict(tls=False), dict(mtls=False), dict(headers={'Idempotency-Key': [H(doc)]*2}),
                    dict(headers={'Idempotency-Key': H('wrong')}),
                    dict(uri=INTERNAL + path.replace('*', SCOPE['sourceId']) + '?'),
                    dict(uri=INTERNAL + path.replace('*', SCOPE['sourceId']) + '?x=1')]:
        with pytest.raises(Denied):
            send(profiles, name, **options)
    with pytest.raises(Denied):
        send(profiles, name, headers={} if key else {'Idempotency-Key': H(doc)})
    with pytest.raises(Denied, match='400'):
        send(profiles, name, doc=dict(doc, approval=True))
    with pytest.raises(Denied, match='400'):
        send(profiles, name, doc={k: v for k, v in doc.items() if k != next(iter(doc))})
    first = next(iter(doc))
    duplicate = b'{' + json.dumps(first).encode() + b':null,' + raw[1:]
    with pytest.raises(Denied, match='400'):
        send(profiles, name, raw=duplicate)


@pytest.mark.parametrize('name', POSTS)
def test_request_size(profiles, name):
    limit = 4096 if name.startswith('udp-') else 65536
    for size in (limit-1, limit, limit+1):
        raw = json.dumps(POSTS[name][-1]).encode().ljust(size)
        if size <= limit:
            assert send(profiles, name, raw=raw).body == raw
        else:
            with pytest.raises(Denied, match='413'):
                send(profiles, name, raw=raw)


@pytest.mark.parametrize('name', POSTS)
def test_bound_identity_and_path(profiles, name):
    path, role, _, doc = POSTS[name]
    if name == 'run-receipt':
        for suffix in ('other', '%66onte-a', 'fonte-a/', 'a/../fonte-a', '.', '..', '*', 'x'*161):
            with pytest.raises(Denied):
                send(profiles, name, uri=INTERNAL + path.replace('*', suffix))
        return
    positions = [('lot', 'scope'), ('base', 'scope')] if 'lot' in doc else [('scope',)] if 'scope' in doc else [()]
    for position in positions:
        for field in ('sourceId', 'tenant'):
            bad = deepcopy(doc)
            part = bad
            for key in position:
                part = part[key]
            part[field] = 'other'
            with pytest.raises(Denied, match='403'):
                send(profiles, name, doc=bad)
    if name.startswith('udp-'):
        for replacement in [role, 'UDP', 'INGESTION_RUNTIME', A.upper() if role != A else O.upper()]:
            with pytest.raises(Denied):
                send(profiles, name, uri=INTERNAL + path.replace(role.upper(), replacement))


def test_installed_is_distinct_from_check_and_install_lookup(profiles):
    for role in (O, A):
        action = 'udp-installed-' + role
        assert json.loads(send(profiles, action).body) == {k: v for k, v in V['proof'].items() if k != 'state'}
        for ref in ('00000000-0000-0000-0000-000000000000', 'ingestion:' + V['P']['candidateHash'][7:],
                    'AAAA0000-0000-4000-8000-000000000005'):
            with pytest.raises(Denied, match='400'):
                send(profiles, action, doc=dict(V['query'], attestationRef=ref))
        for bad in (V['proof'], {'compatible': True}, {'state': 'PENDING'}, V['Q']):
            with pytest.raises(Denied):
                send(profiles, action, doc=bad)
    for name in ('udp-mapping-compatibility', 'udp-onboarding-install-lookup'):
        route = profiles[1]['row-model-' + name]
        headers = {'Idempotency-Key': V['query']['attestationRef']} if name.endswith('lookup') else {}
        with pytest.raises(Denied, match='400'):
            gw.mediate(route, token(route, O, route['labels']['ouf-capability']), V['query'], headers)


def test_closed_preflight_and_canonical_key(profiles):
    p = V['P']
    for changes in (dict(onboardingClient='other'), dict(historyVerified=False), dict(newPractice=1),
                    dict(reserved=False), dict(attestationExpiresAt='2026-01-15T10:00:01Z'),
                    dict(gatewayCertificateSha256='bad'), dict(withdrawalSequence=-1)):
        with pytest.raises(Denied):
            send(profiles, 'lot-preflight', doc={**p, **changes})
    for number in (b'0.0', b'0e0', b'9007199254740992'):
        raw = json.dumps(p).encode().replace(b'"withdrawalSequence": 0', b'"withdrawalSequence": ' + number)
        with pytest.raises(Denied, match='400'):
            send(profiles, 'lot-preflight', raw=raw)
    doc = dict(p, generation='g"/\\\n\u0001\u00e8\U0001f600', withdrawalSequence=9007199254740991)
    raw = json.dumps(doc).encode()
    assert send(profiles, 'lot-preflight', doc=doc, raw=raw).body == raw
    with pytest.raises(Denied, match='400'):
        send(profiles, 'lot-preflight', doc=doc, raw=raw, headers={'Idempotency-Key': gw.V1['digest'](raw)})


def test_grant_rejects_inconsistent_request_even_with_new_key(profiles):
    req = V['second']['request']
    for bad in (dict(req, base=V['first']['request']['base']),
                dict(req, lot=dict(req['lot'], generation='g')),
                dict(req, lot=dict(req['lot'], lotId=V['third']['request']['lot']['lotId'])),
                dict(req, base=dict(req['base'], partitionKey='other')),
                dict(req, base=dict(req['base'], outcomeHash=H('other'))),
                dict(req, base=dict(req['base'], lotId=None)),
                dict(req, commandHash=H(req['lot'])), V['first']['grant']):
        with pytest.raises(Denied):
            send(profiles, 'lot-grant', doc=bad)
    with pytest.raises(Denied):
        send(profiles, 'run-receipt', doc=dict(V['receipt'], positionConfirmed=False))


@pytest.mark.parametrize('name', sorted(POSTS.keys() | DECISIONS))
def test_profile_incomplete_or_colliding(profiles, name):
    route = deepcopy(profiles[1]['row-model-' + name])
    for key, value in [('ouf-fetch-scope', ''), ('ouf-fetch-scope', route['labels']['ouf-capability']),
                       ('ouf-authorization-cert', ''), ('ouf-authorization-workload', None),
                       ('ouf-ingestion-cert', route['labels']['ouf-onboarding-cert'])]:
        broken = deepcopy(route)
        if value is None:
            del broken['labels'][key]
        else:
            broken['labels'][key] = value
        with pytest.raises(Denied):
            if name in POSTS:
                send(profiles, name, route=broken)
            else:
                gw.mediate(broken, token(route, I, route['labels']['ouf-capability']), None, {},
                           uri=route['uri'] + '?scopeHash=' + PINS['P.scope'][7:])


@pytest.mark.parametrize('slot', ['first', 'second', 'third'])
def test_two_decisions_same_grant_hash(profiles, slot):
    request = V[slot]['request']
    admitted = send(profiles, 'lot-grant', doc=request)
    grant = {**V['first']['grant'], **json.loads(admitted.body)}
    expected = H(grant)
    assert expected == PINS[slot + '.grant']
    seen = []
    for owner, producer in [(O, 'O'), (A, 'A')]:
        route = profiles[1]['row-model-' + owner + '-ingestion-decision']
        scope = f'ouf.{owner}.ingestion-decision.read'
        claims = token(route, I, scope)
        prefix = INTERNAL + owner + '/ingestion-decision?scopeHash='
        target = prefix + PINS['P.scope'][7:]
        assert not gw.mediate(route, claims, None, {}, uri=target).body
        response = dict(V['first'][producer], grantHash=expected)
        assert H(response) == PINS[slot + '.' + producer]
        seen.append((response['producer'], response['grantHash']))
        for bad in [prefix + PINS['P.scope'], target + '&scopeHash=' + PINS['P.scope'][7:],
                    target[:-1], target + '0', target.replace('scopeHash', 'scope%48ash'), target + '?']:
            with pytest.raises(Denied, match='400'):
                gw.mediate(route, claims, None, {}, uri=bad)
        for args in [dict(scope=scope + ' ' + FETCH),
                     dict(scope=f'ouf.{A if owner == O else O}.ingestion-decision.read')]:
            with pytest.raises(Denied, match='403'):
                gw.mediate(route, dict(claims, **args), None, {}, uri=target)
        for body, headers in [(V['Q'], {}), (None, {'Idempotency-Key': expected})]:
            with pytest.raises(Denied, match='400'):
                gw.mediate(route, claims, body, headers, uri=target)
    assert seen == [('ONBOARDING', expected), ('AUTHORIZATION', expected)]
    # Only the consumer sees both authenticated responses. Its original H cannot cover a changed grant.
    for changes in [dict(dueAt='2026-01-15T09:10:00Z'), dict(udpInstalled=V['proof']),
                    dict(capabilities=grant['capabilities'][::-1]), dict(sourceCapability='other')]:
        assert H(dict(grant, **changes)) != expected


@pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires local Docker and APISIX image')
@pytest.mark.parametrize('periodic', [False, True], ids=['18', '18+8'])
def test_private_profiles_in_isolated_apisix(profiles, periodic, tmp_path):
    """Load both standalone profiles, with neither a network nor a published listener.

    The upstream trust marker is deliberately absent. A matched private request
    must stop before OIDC or owner I/O. Exercise the same targets on a second Host.
    """
    from tests.test_apisix_lua_schema_parity import APISIX_IMAGE
    names = [name for name, _, _ in exchange_resources()]
    routes = [profiles[periodic]['row-model-' + name] for name in names + (list(POSTS) if periodic else [])]
    assert len(routes) == (26 if periodic else 18)
    probes = []
    for name in names + list(POSTS):
        row = profiles[1]['row-model-' + name]
        target = row['uri'].replace('*', SCOPE['sourceId'])
        if name in DECISIONS:
            target += '?scopeHash=' + PINS['P.scope'][7:]
        for host in (row['host'], 'public.invalid'):
            matched = host == row['host'] and (periodic or name in names)
            probes.append([row['methods'][0], target, host, 503 if matched else 404])
    config = {
        'apisix': {'node_listen': 9080, 'enable_admin': False, 'dns_resolver': ['127.0.0.1']},
        'plugins': sorted({k for row in routes for k in row['plugins']}),
        'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
        'nginx_config': {'worker_processes': 1, 'envs': ['OIDC_SECRET']},
    }
    (tmp_path / 'config.yaml').write_text(yaml.safe_dump(config), encoding='utf8')
    (tmp_path / 'apisix.yaml').write_text(yaml.safe_dump({'routes': routes}) + '\n#END\n', encoding='utf8')
    script = r"""
local probes = require('cjson').decode([=[%s]=])
for i, p in ipairs(probes) do
    local s = ngx.socket.tcp()
    s:settimeout(1000)
    assert(s:connect('127.0.0.1', 9080))
    assert(s:send(p[1] .. ' ' .. p[2] .. ' HTTP/1.1\r\nHost: ' .. p[3]
                  .. '\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'))
    local status = assert(s:receive('*l'))
    s:close()
    assert(tonumber(status:match('^HTTP/1.1 (%%d+)')) == p[4], i .. ' ' .. status)
end
print('OK ', #probes)
""" % json.dumps(probes)
    mounts = [part for file in ('config.yaml', 'apisix.yaml')
              for part in ('-v', f'{tmp_path / file}:/usr/local/apisix/conf/{file}:ro')]
    container = subprocess.check_output(
        ['docker', 'run', '--pull=never', '--network=none', '-d', '-e', 'OIDC_SECRET=fixture-only',
         *mounts, APISIX_IMAGE], timeout=60, text=True).strip()
    try:
        for _ in range(15):
            probe = subprocess.run(['docker', 'exec', container, '/usr/local/openresty/bin/resty', '-e', script],
                                   capture_output=True, text=True, timeout=15)
            if probe.returncode == 0:
                break
            time.sleep(1)
        assert probe.returncode == 0 and f'OK {len(probes)}' in probe.stdout, probe.stderr[-512:]
    finally:
        subprocess.run(['docker', 'rm', '-f', container], check=True, timeout=30, capture_output=True)
