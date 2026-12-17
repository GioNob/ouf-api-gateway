"""Task 163. Lot state towards Onboarding, conflicts and waits back from the owners."""
import base64
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import time
from uuid import uuid4

import pytest
import yaml

from tests import test_csv_discovery_gateway as draft
from tests import test_csv_execution_gateway as csv, test_row_model_gateway as gw
from tests import test_csv_source_binding as binding, test_row_model_v2_gateway as v2
from tests.test_execute_delegation import Denied, workload

HEADER = 'X-OUF-Lot-State'
LOWER = HEADER.lower().encode()
ACTION = 'onboarding-ingestion-decision'
LOT = '0b1c2d3e-4f50-4617-8899-aabbccddeeff'
HOSTS = ('private-host', 'exchange.invalid', 'owner.invalid')
SINCE, NEXT = '2026-01-01T00:00:00Z', '2026-01-01T00:15:00Z'


def compact(**fields):
    return json.dumps(fields, sort_keys=True, separators=(',', ':'))


VALID = [
    compact(lotId=LOT, nextAttemptAt=NEXT, reason='TOKEN', since=SINCE, state='WAITING'),
    compact(nextAttemptAt=NEXT, reason='DATABASE', since=SINCE, state='WAITING'),
    compact(lotId=LOT, state='RUNNING'), compact(state='RUNNING'),
    compact(lotId=LOT, reason='INVALID', since=SINCE, state='CLOSED'),
]
INVALID = [
    '', ' ', 'x', '[]', '"RUNNING"', 'null', '{}', '{"state":"RUNNING"', '[{"state":"RUNNING"}]',
    '{"state":"RUNNING"}{"state":"RUNNING"}', '{"state":"CLOSED","state":"RUNNING"}', '{"state":null}',
    '{"state":true}', '{"state":["RUNNING"]}', compact(state='OTHER'), compact(state='running'),
    compact(state='RUNNING', extra='x'), compact(state='RUNNING', reason='TOKEN'),
    compact(state='RUNNING', nextAttemptAt=NEXT), compact(state='RUNNING', lotId='not-a-uuid'),
    compact(state='RUNNING', lotId=LOT + '\n'), compact(state='RUNNING', lotId=None),
    compact(state='WAITING'), compact(state='WAITING', reason='TOKEN', since=SINCE),
    compact(state='CLOSED', reason='INVALID'), compact(state='CLOSED', since=SINCE),
    compact(state='CLOSED', reason='INVALID', since=SINCE, nextAttemptAt=NEXT),
    compact(state='CLOSED', reason='<script>alert(1)</script>', since=SINCE),
    compact(state='CLOSED', reason='A' * 65, since=SINCE), compact(state='CLOSED', reason={'a': 1}, since=SINCE),
    compact(state='CLOSED', reason='INVALID', since='yesterday'), compact(state='CLOSED', reason='INVALID', since=0),
    compact(state='CLOSED', reason='INVALID', since=SINCE + '\r\nX-OUF-Source-Binding: OTHER'),
    '{' + ' ' * 512 + '"state":"RUNNING"}', '{"state":"RUNNING","a":' + '[' * 400 + ']' * 400 + '}',
    '{"state":"RUNNING"}' + 'x' * 4000,
]


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    return gw.release_routes(tmp_path_factory, True, v2=True, exchange=True)


@pytest.mark.parametrize('value', VALID)
def test_lot_state_is_forwarded_byte_for_byte(routes, value):
    for claim in (None, 'correct'):
        sent = binding.send(routes, ACTION, claim, extra={HEADER: value})
        assert sent.headers[LOWER] == value.encode()
    assert LOWER not in binding.send(routes, ACTION).headers


def simulated(value):
    """The offline engine has neither cjson.safe failures nor cjson.null. The live test covers every value."""
    try:
        json.loads(value)
    except ValueError:
        return False
    return 'null' not in value


@pytest.mark.parametrize('value', filter(simulated, INVALID))
def test_unusable_lot_state_is_dropped_without_refusing(routes, value):
    sent = binding.send(routes, ACTION, extra={HEADER: value})
    assert LOWER not in sent.headers and sent.headers[binding.BINDING] == b'OWNER'


@pytest.mark.parametrize('action', sorted(binding.CASES.keys() - {ACTION}))
def test_lot_state_stops_on_every_other_route(routes, action):
    claim = 'correct' if action in binding.API_ONLY else None
    assert LOWER not in binding.send(routes, action, claim, extra={HEADER: VALID[0]}).headers


def test_only_one_route_carries_the_lot_state_code(routes):
    assert {name for name, route in routes.items() if 'lot_state' in json.dumps(route)} == {'row-model-' + ACTION}


def test_only_ingestion_can_send_the_lot_state(routes):
    assert routes['row-model-' + ACTION]['labels']['ouf-caller'] == 'ingestion'
    for role in ('udp', 'onboarding', 'semantic', 'mcp', 'authorization'):
        with pytest.raises(Denied):
            binding.send(routes, ACTION, role=role, certificate=role, extra={HEADER: VALID[0]})


def test_owner_answers_have_no_response_filter(routes):
    for name, route in routes.items():
        if name.startswith('row-model-') or name == 'r4a-udp-runtime-lake-write':
            plugins = route['plugins']
            assert plugins['response-rewrite'] == {'headers': {'set': {'Cache-Control': 'no-store'}}}
            assert all(plugins[key]['phase'] in ('rewrite', 'access') for key in plugins if key.startswith('serverless-'))


def pki(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    start = datetime.now(timezone.utc) - timedelta(hours=1)

    def issue(name, issuer=None):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        names = [x509.DNSName(host) for host in HOSTS]
        builder = (x509.CertificateBuilder().subject_name(subject).public_key(key.public_key())
                   .issuer_name(issuer[0].subject if issuer else subject).serial_number(x509.random_serial_number())
                   .not_valid_before(start).not_valid_after(start + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(issuer is None, None), critical=True))
        if issuer:
            builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
        cert = builder.sign(issuer[1] if issuer else key, hashes.SHA256())
        return cert, key

    def pem(cert, key):
        return cert.public_bytes(serialization.Encoding.PEM).decode(), key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()

    ca = issue('ouf163 test CA')
    (directory / 'ca.pem').write_text(pem(*ca)[0])
    pins, server = {}, None
    for role in ('server', 'onboarding', 'semantic', 'mcp', 'ingestion', 'udp', 'authorization'):
        leaf = issue(role, ca)
        (directory / (role + '.pem')).write_text(''.join(pem(*leaf)))
        if role == 'server':
            server = pem(*leaf)
        else:
            pins[role] = sha256(leaf[0].public_bytes(serialization.Encoding.DER)).hexdigest()
    return pem(*ca)[0], server, pins


def run_apisix(directory, routes, cases, ca, server, issuer):
    """No published port and no external network: the peer shares the container's own loopback."""
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from tools.release_family_source_api import upstream_tls_configuration

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = dict(json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())), kid='fixture', use='sig', alg='RS256')
    for case in cases:
        claims = dict(case.pop('claims'), exp=int(time.time()) + 600, iat=int(time.time()))
        token = jwt.encode(claims, key, algorithm='RS256', headers={'kid': 'fixture'})
        case['headers']['Authorization'] = 'Bearer ' + token
    base = 'http://127.0.0.1:8081'
    plan = dict(cases=cases, jwks=dict(keys=[jwk]), discovery=dict(
        issuer=issuer, jwks_uri=base + '/jwks', authorization_endpoint=base + '/a', token_endpoint=base + '/t',
        response_types_supported=['code'], subject_types_supported=['public'],
        id_token_signing_alg_values_supported=['RS256']))
    (directory / 'plan.json').write_text(json.dumps(plan))
    (directory / 'peer.py').write_bytes(Path(__file__).with_name('owner_answers_peer.py').read_bytes())
    config = {
        'apisix': {'node_listen': 9080, 'enable_admin': False, 'dns_resolver': ['127.0.0.1'],
                   'ssl': {'enable': True, 'listen': [{'port': 9443}],
                           'ssl_trusted_certificate': '/peer/ca.pem'}},
        'plugins': sorted({name for route in routes for name in route['plugins']}),
        'deployment': {'role': 'data_plane', 'role_data_plane': {'config_provider': 'yaml'}},
        'nginx_config': {'worker_processes': 1, 'envs': ['OIDC_SECRET'],
                         **upstream_tls_configuration('/peer/ca.pem')},
    }
    resources = {'routes': routes, 'ssls': [dict(id='private', snis=list(HOSTS), cert=server[0],
                                                 key=server[1], client=dict(ca=ca, depth=1))]}
    (directory / 'config.yaml').write_text(yaml.safe_dump(config), encoding='utf8')
    (directory / 'apisix.yaml').write_text(yaml.safe_dump(resources) + '\n#END\n', encoding='utf8')
    name = 'ouf163-apisix-' + uuid4().hex[:12]
    mounts = [part for file in ('config.yaml', 'apisix.yaml')
              for part in ('-v', f'{directory / file}:/usr/local/apisix/conf/{file}:ro')]
    hosts = [part for host in HOSTS
             for part in ('--add-host', host + ':127.0.0.1')]
    for path in directory.iterdir():
        path.chmod(0o644)
    directory.chmod(0o755)
    try:
        subprocess.run(['docker', 'run', '--network=none', '-d', '--name', name, *hosts, '-e', 'OIDC_SECRET=fixture-only',
                        '-v', f'{directory}:/peer:ro', *mounts, 'apache/apisix:3.18.0-debian'],
                       check=True, capture_output=True, timeout=180)
        peer = subprocess.run(['docker', 'run', '--rm', '--name', name + '-peer', '--network', 'container:' + name,
                               '-v', f'{directory}:/peer:ro', 'python:3.12-slim', 'python', '-B', '/peer/peer.py', '/peer'],
                              capture_output=True, text=True, timeout=300)
        logs = subprocess.run(['docker', 'logs', '--tail', '60', name], capture_output=True, text=True,
                              encoding='utf8', errors='replace', timeout=30)
        assert peer.returncode == 0, peer.stderr[-2000:] + logs.stderr[-4000:]
        results = json.loads(peer.stdout)
        assert results[0]['status'] not in (0, 404), (results[0], logs.stderr[-4000:])
        return results
    finally:
        subprocess.run(['docker', 'rm', '-f', name + '-peer', name], capture_output=True, timeout=60)


def conflict(code):
    """RuntimeConflicts of UDP: the standard error page plus the code."""
    return dict(status=409, headers={'Content-Type': 'application/json'}, body=json.dumps(dict(
        timestamp='2026-01-01T00:00:00.000+00:00', status=409, error='Conflict', path='/api', code=code)).encode())


def pause(status, retry):
    headers = {'Content-Type': 'application/problem+json', **({'Retry-After': retry} if retry else {})}
    return dict(status=status, headers=headers, body=json.dumps(dict(status=status, code='ROW_MODEL_WAIT')).encode())


OK = dict(status=200, headers={'Content-Type': 'application/json'}, body=b'{}')
CODES = ('UDP_AUTHORITY_NOT_CURRENT', 'UDP_RAW_REFERENCE_CHANGED', 'UDP_LOT_PREDECESSOR_PENDING', 'UDP_CONFLICT')
# Ingestion and Onboarding are the two callers of UDP that must tell the conflicts apart.
CONFLICTS = ('lot-handoffs', 'raw', 'udp-lot-outcomes', 'handoff-read', 'udp-lot-head-ingestion',
             'udp-lot-head-onboarding', 'udp-onboarding-install', 'udp-mapping-compatibility')
SEMANTIC = {'assess': draft.ASSESSMENT, 'codelist': v2.request('codelist')['body'], 'catalog': None}


@pytest.mark.skipif(os.environ.get('OUF_APISIX_LIVE_TEST') != '1', reason='requires Docker APISIX integration gate')
def test_real_apisix_passes_lot_state_conflicts_and_waits(tmp_path, tmp_path_factory):
    pytest.importorskip('cryptography')
    ca, server, pins = pki(tmp_path)
    owners = ('ouf-onboarding', 'ouf-udp-object-resolution', 'ouf-semantic-registry', 'ouf-ingestion-runtime')
    routes = gw.release_routes(tmp_path_factory, True, v2=True, exchange=True, overrides={
        **{'gateway.rowModel.clientCertSha256.' + role: pin for role, pin in pins.items()},
        **{'services.bindings.' + name: 'owner.invalid' for name in owners},
        **{'services.ports.' + name: 8443 for name in owners},
        'gateway.publicApiHost': 'public-host', 'caddy.oidcDiscoveryUrl': 'http://127.0.0.1:8081/discovery',
        'gateway.rateLimits.rowModel.count': 10000})
    cases, names, used = [], [], {}

    def add(action, answer=OK, *, extra=None, claim=None, role=None):
        route = routes[binding.route_id(action)]
        used[route['id']] = route
        if action in SEMANTIC:
            claim, body, headers, target = None, SEMANTIC[action], {}, ''
            if action == 'codelist':
                claim = body['sourceId']
        else:
            source, body, headers, target = binding.CASES[action]
            claim = source if claim == 'correct' or action in binding.API_ONLY else claim
        role = role or route['labels']['ouf-caller'].split('-or-')[0]
        claims = dict(workload(), tenant_id=csv.SCOPE['tenant'], acr='1',
                      azp=route['labels']['ouf-' + role + '-workload'],
                      scope=route['plugins']['openid-connect']['required_scopes'][0])
        if claim is not None:
            claims['source_id'] = claim
        raw = b'' if body is None else gw.wire(body)
        if body is not None:
            headers = {**headers, 'Content-Type': 'application/json'}
        cases.append(dict(
            host=route['host'], role=role, claims=claims, method=route['methods'][0],
            target=target if target.startswith('/') else route['uri'] + target,
            headers={'Accept': 'application/json', **headers, **(extra or {})},
            body=base64.b64encode(raw).decode(), answer=dict(answer, body=base64.b64encode(answer['body']).decode())))
        names.append((action, answer, extra))

    wire_safe = [value for value in INVALID if '\n' not in value]
    for value in VALID + wire_safe:
        add(ACTION, extra={HEADER: value})
    add(ACTION, role='udp', extra={HEADER: VALID[0]})
    others = ('authorization-ingestion-decision', 'lot-handoffs', 'raw', 'onboarding-lot-outcomes', 'udp-onboarding-install')
    for action in others:
        add(action, extra={HEADER: VALID[0]})
    border = len(cases)
    for action in CONFLICTS:
        for code in CODES:
            add(action, conflict(code))
    for action in SEMANTIC:
        for status in (403, 503):
            for retry in ('37', 'Thu, 01 Jan 2026 00:15:00 GMT', None):
                add(action, pause(status, retry))
    results = run_apisix(tmp_path, list(used.values()), cases, ca, server, workload()['iss'])

    failures = []
    for index, ((action, answer, extra), result) in enumerate(zip(names, results, strict=True)):
        body, headers = base64.b64decode(result['body']), result['headers']
        state = [value for request in result['seen'] for name, value in request if name == HEADER.lower()]
        if index == len(VALID) + len(wire_safe):  # UDP is never admitted to this route.
            good = result['status'] == 403 and not result['seen']
        elif index < border:
            value = extra[HEADER]
            good = result['status'] == 200 and len(result['seen']) == 1 and state == (
                [value] if action == ACTION and value in VALID else [])
        else:
            good = (result['status'], body) == (answer['status'], answer['body']) and len(result['seen']) == 1 \
                and headers.get('retry-after') == answer['headers'].get('Retry-After') \
                and headers['content-type'] == answer['headers']['Content-Type']
        if not good:
            failures.append((index, action, extra, answer['status'], result['status'], headers.get('retry-after'), state, body[:120]))
    assert not failures, '\n'.join(map(str, failures))
