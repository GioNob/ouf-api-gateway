"""CSV 130. Exercise the generated request schemas and the actual Gateway hooks."""
from copy import deepcopy
from hashlib import sha256
import json
import re
import subprocess
import sys

from jsonschema import Draft7Validator
import pytest

from tests import test_csv_discovery_gateway as draft, test_csv_source_binding as binding
from tests import test_row_model_gateway as gw, test_row_model_v2_gateway as v2
from tests.test_execute_delegation import Denied, envelope
from tools.apisix_request_schema import apisix_dialect

ROOT = v2.ROOT / 'csv-130'
FILES = ('128-01-local.json', '128-02-composite.json', '128-03-property.json')
VECTORS = {f'V{i}': json.loads((ROOT / name).read_bytes()) for i, name in enumerate(FILES, 1)}
MUTATIONS = json.loads((ROOT / 'mutazioni.json').read_bytes())
CHECKS = ('ingestion-mapping-compatibility', 'udp-mapping-compatibility')
INSTALL = 'udp-onboarding-install'
EXCHANGE_LOCAL = {'codelist-propose', 'codelist-check-i', 'codelist-check-u'}
ARGS = ('1' * 40, '.github/workflows/ci.yml', '33')


def test_shared_bytes():
    manifest = (ROOT / 'impronte.json').read_bytes()
    assert sha256(manifest).hexdigest() == '7aabb1cc7a05feab2e8b6ca2ac4688175248d6141369d44295d6697893cb5c02'
    for name, digest in json.loads(manifest).items():
        path = (v2.ROOT if name.endswith('.schema.json') else ROOT) / name
        assert 'sha256:' + sha256(path.read_bytes()).hexdigest() == digest


def test_requires_csv_v2(tmp_path):
    with pytest.raises(ValueError, match='--include-row-model-v2'):
        gw.generate(tmp_path, *ARGS, include_row_model=True, csv_local_key=True)
    cli = subprocess.run([sys.executable, '-m', 'tools.gateway_release_bundle', '--output', str(tmp_path),
                          '--workflow-path', ARGS[1], '--run-id', ARGS[2], '--csv-local-key'],
                         capture_output=True, text=True)
    assert cli.returncode == 2 and 'requires --include-row-model-v2' in cli.stderr
    assert not list(tmp_path.iterdir())


def test_cli_release(tmp_path):
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    cli = [sys.executable, '-m', 'tools.gateway_release_bundle', '--workflow-path', ARGS[1],
           '--run-id', ARGS[2], '--include-row-model-v2', '--include-row-model-exchange']
    for enabled in (False, True):
        path = tmp_path / str(enabled)
        subprocess.run([*cli, '--output', str(path), *(['--csv-local-key'] if enabled else [])], check=True)
        bundle = json.loads((path / 'bundle.json').read_bytes())
        # Error codes such as CSV_LOCAL_KEY_INVALID are public even with the feature off.
        changed = {r['id'] for r in bundle['resources'] if re.search(r'\bLOCAL_KEY\b', json.dumps(r))}
        expected = {'row-model-' + name for name in ('propose', 'assess', 'attest', *CHECKS, INSTALL)}
        assert changed == (expected | EXCHANGE_LOCAL if enabled else set())
    explicit = tmp_path / 'explicit'
    gw.generate(explicit, commit, *ARGS[1:], include_row_model_v2=True, include_row_model_exchange=True,
                csv_local_key=False)
    for name in ('bundle.json', 'manifest.json', 'SHA256SUMS'):
        assert (tmp_path / 'False' / name).read_bytes() == (explicit / name).read_bytes()


def release(directory, enabled):
    gw.generate(directory, *ARGS, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, include_row_model_exchange=True, csv_local_key=enabled)
    return gw.resolve_routes(directory, ARGS, v2=True, exchange=True)


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    return [release(tmp_path_factory.mktemp('csv'), enabled) for enabled in (False, True)]


def schema(routes, action):
    return routes['row-model-' + action]['plugins']['request-validation']['body_schema']


def documents(revision):
    assessed = revision['reviewInput']['model']
    mapping = revision['mapping']
    common = dict(practiceRef=mapping['onboardingVersionId'], analysisId=assessed['analysisId'],
                  expectedVersion=revision['confirm']['expectedVersion'])
    basis = {k: v for k, v in assessed.items() if k != 'result'}
    args = dict(common, basis=basis, commandKey=gw.uid(), batchId=revision['reviewInput']['batchId'])
    proposal = dict(envelope(), Arguments=args, IdempotencyKey=args['commandKey'], Owner='onboarding',
                    GatewayBindingRef='capability://' + draft.REVIEW, CapabilityID=draft.REVIEW,
                    OperationClass='COMMAND', RequestHash=v2.H(args)[7:], MaxResultBytes=65536)
    proposal['Identity']['TenantID'] = assessed['tenant']
    check = dict(publication=revision['configuration'], mapping=mapping,
                 evidence=revision['evidence'], asset=revision['asset'])
    proofs = [dict(consumer=name, attestationRef=gw.uid(), compatible=True, expiresAt='2026-01-03T00:00:00Z',
                   **{key: mapping[key] for key in ('configurationHash', 'configRevision', 'bundleHash')})
              for name in ('INGESTION_RUNTIME', 'UDP')]
    install = dict(eventId=gw.uid(), asset=revision['asset'],
                   candidate=dict(check, evidence=dict(check['evidence'], attestations=proofs)),
                   **{key: mapping['scope'][key] for key in ('tenant', 'sourceId', 'bundleRef')})
    return {'propose': proposal, 'assess': dict(common, basis=basis),
            'attest': dict(common, model=assessed, manifest=check['evidence']['manifest'],
                           generation=mapping['generation']),
            **dict.fromkeys(CHECKS, check), INSTALL: install}


def send(routes, action, body):
    route = routes['row-model-' + action]
    if action == 'propose':
        return draft.delegated(route, draft.REVIEW, body['Arguments'], source=None)
    if action in ('assess', 'attest'):
        return draft.service(route, route['labels']['ouf-caller'], route['labels']['ouf-capability'],
                             body, source=None)
    headers = {'Idempotency-Key': body['eventId']} if action == INSTALL else {}
    return binding.send(routes, action, body=body, token=dict(tenant_id='ente-1'), extra=headers)


@pytest.mark.parametrize('name', VECTORS)
@pytest.mark.parametrize('revision', ('revision1', 'revision2'))
def test_round_trip(routes, name, revision, monkeypatch):
    vector = VECTORS[name]
    monkeypatch.setattr(draft, 'TENANT', vector['tenant'])
    data = vector[revision]
    bodies = documents(data)
    assert v2.H(bodies[CHECKS[0]]) == data['hashes']['candidateHash']
    for action, body in bodies.items():
        if name != 'V3' and action in ('propose', 'assess', 'attest'):
            with pytest.raises(Denied):
                send(routes[0], action, body)
        sent = send(routes[1], action, body)
        assert json.loads(sent.body) == body
        if name == 'V3':
            assert sent.body == send(routes[0], action, body).body
    for handoff in data['handoffs']:
        key = 'handoff:' + handoff['item']['sourceObjectId'][7:]
        headers = {'Idempotency-Key': key, 'X-OUF-File-Hash': data['asset']['fileHash']}
        sent = binding.send(routes[1], 'lot-handoffs', body=handoff, token=dict(tenant_id=vector['tenant']),
                            extra=headers)
        assert json.loads(sent.body) == handoff


@pytest.mark.parametrize('local', [False, True])
def test_csv_empty_group_key(routes, monkeypatch, local):
    vector = VECTORS['V1' if local else 'V3']
    monkeypatch.setattr(draft, 'TENANT', vector['tenant'])
    revision = deepcopy(vector['revision1'])
    mapping = revision['mapping']
    for model in (revision['reviewInput']['model'], revision['evidence']['model']):
        assert model['source']['mode'] == 'CSV'
    for plan, leaves in ((revision['reviewInput']['model']['plan'], 'leaves'),
                         (revision['evidence']['model']['plan'], 'leaves'), (mapping, 'include')):
        included = [group for group in plan['groups'] if group['action'] == 'INCLUDE']
        assert included
        for group in included:
            assert group['scope'] == 'LOT'
            group['key'] = []
        targets = [leaf['target'] for leaf in plan[leaves] if 'target' in leaf]
        if local:
            assert any(target['role'] == 'LOCAL_KEY' for target in targets)
        else:
            for target in targets:
                if target['role'] == 'IDENTITY':
                    target['role'] = 'PROPERTY'
            assert targets and all(target['role'] == 'PROPERTY' for target in targets)
    if not local:
        resolution = revision['configuration']['extractionProfile']['runtime']['udp']['resolution']
        del resolution['canonicalKeyProperty'], resolution['matchProperty']

    bodies = documents(revision)
    for action in ('propose', *CHECKS, INSTALL):
        body = bodies[action]
        generated = schema(routes[1], action)
        for request in (generated, apisix_dialect(generated, csv_local_key=True)):
            assert Draft7Validator(request).is_valid(body) == (not local), action
        if local:
            with pytest.raises(Denied):
                send(routes[1], action, body)
        else:
            assert json.loads(send(routes[1], action, body).body) == body


def mutated(case):
    vector = deepcopy(VECTORS[case['vector']])
    for change in case['patch']:
        *path, key = change['path'].split('/')[1:]
        node = vector
        for part in path:
            node = node[int(part) if isinstance(node, list) else part]
        if isinstance(node, list) and key != '-':
            key = int(key)
        if change['op'] == 'remove':
            del node[key]
        elif key == '-':
            node.append(change['value'])
        else:
            node[key] = change['value']
    return vector


def invalid_documents():
    for case in MUTATIONS:
        if case['stage'] in ('row-schema', 'bundle-schema'):
            assert case['expectedCode'] == 'CSV_LOCAL_KEY_INVALID'
        elif case['id'] not in {'dataset', 'no-group', 'four', 'empty', 'repeat', 'scope', 'delta',
                                'missing-policyRef', 'missing-dataAccessLabel', 'missing-accessReason',
                                'bad-policy', 'bad-reason', 'excluded-no-policy'}:
            continue
        revision = mutated(case)['revision2' if case['stage'] == 'install' else 'revision1']
        bodies = documents(revision)
        if case['stage'] in ('row-schema', 'plan', 'proposal'):
            model = revision['model']
            basis = {k: v for k, v in model.items() if k != 'result'}
            bodies['assess']['basis'] = bodies['propose']['Arguments']['basis'] = basis
            bodies['attest']['model'] = model
            bodies[CHECKS[0]]['evidence']['model'] = model
            bodies[INSTALL]['candidate']['evidence']['model'] = model
        else:
            bodies = {k: bodies[k] for k in (*CHECKS, INSTALL)}
        yield case['id'], bodies


def test_schema_mutations(routes):
    for case, bodies in invalid_documents():
        for action, body in bodies.items():
            assert not Draft7Validator(schema(routes[1], action)).is_valid(body), (case, action)


def test_legacy_and_api(routes):
    old, new = routes
    changed = {key for key in old if old[key] != new[key]}
    assert old.keys() == new.keys()
    assert changed == EXCHANGE_LOCAL | {'row-model-' + name for name in ('propose', 'assess', 'attest', *CHECKS, INSTALL)}
    assert schema(old, 'propose')['oneOf'][0] == schema(new, 'propose')['oneOf'][0]
    for action in ('assess', 'attest'):
        assert schema(old, action)['$defs']['v1'] == schema(new, action)['$defs']['v1']
    for model in (*gw.MODELS, v2.vector('esempi/attesa'), v2.vector('esempi/liste')):
        body = dict(practiceRef=gw.uid(), expectedVersion=1, analysisId=model['analysisId'],
                    basis={k: v for k, v in model.items() if k != 'result'})
        for bundle in routes:
            Draft7Validator(schema(bundle, 'assess')).validate(body)
    for action in CHECKS:
        for body in (binding.q.candidate(), binding.candidate()):
            for bundle in routes:
                Draft7Validator(schema(bundle, action)).validate(body)
    for action in ('assess', 'attest', 'propose', *CHECKS, INSTALL):
        projected = schema(new, action)
        Draft7Validator.check_schema(projected)
        assert '"$id"' not in json.dumps(projected)
        leaf = projected['$defs']['leaf']
        assert all(f'"{keyword}":' not in json.dumps(leaf) for keyword in ('if', 'then', 'const'))
        assert leaf['properties']['target']['oneOf'][1]['additionalProperties'] is False


def projection_mutations(value, path=()):
    if isinstance(value, dict):
        for key, child in value.items():
            yield from projection_mutations(child, (*path, key))
    elif isinstance(value, list) and value:
        for index, child in enumerate(value):
            yield from projection_mutations(child, (*path, index))
    else:
        if value == []:
            changed = [{'field': 'titolo', 'in': ['Uno']}] if path[-1] == 'when' else ['titolo']
        else:
            changed = {'OPEN': 'ANONYMOUS', 'RESTRICTED': 'OPEN', 'FORWARD': 'INVERSE',
                       'PROPERTY': 'IDENTITY', 'LOCAL_KEY': 'PROPERTY', 'IDENTITY': 'TEXT_NFC_TRIM_V1',
                       'INCLUDE': 'EXCLUDE', 'FIT': 'ABSTAIN'}.get(value, value + 'x')
        yield pytest.param(path, changed, id='/'.join(map(str, path)))


@pytest.mark.parametrize('action', (*CHECKS, INSTALL))
@pytest.mark.parametrize('path,changed', projection_mutations({
    name: {key: VECTORS[name]['revision2']['mapping'][key] for key in ('groups', 'include')}
    for name in ('V1', 'V2')
}))
def test_projection_field(routes, action, path, changed):
    revision = deepcopy(VECTORS[path[0]]['revision2'])
    node = revision['mapping']
    for key in path[1:-1]:
        node = node[key]
    node[path[-1]] = changed
    with pytest.raises(Denied, match='400'):
        send(routes[1], action, documents(revision)[action])


@pytest.mark.parametrize('action', (*CHECKS, INSTALL))
def test_ordered_projection(routes, action):
    revision = deepcopy(VECTORS['V1']['revision2'])
    plan = revision['evidence']['model']['plan']
    mapping = revision['mapping']
    plan['groups'].append(dict(id='other', action='EXCLUDE', when=[], reason='Other rows'))
    mapping['groups'] = deepcopy(plan['groups'])
    plan['leaves'][1]['alternatives'] = [dict(target=plan['leaves'][1]['target'], fact='x',
                                              scope='LOT', unknown='x', reason='Alternative')]
    plan['leaves'].insert(1, dict(field='other', action='EXCLUDE', verdict='ABSTAIN', reason='Unused',
                                  dataAccessLabel='OPEN', policyRef='urn:ouf:csv:access:v1',
                                  accessReason='Public', evidenceRefs=['file'],
                                  alternatives=[], dependsOn=[]))
    body = documents(revision)[action]
    assert json.loads(send(routes[1], action, body).body) == body
    mapping['groups'].reverse()
    with pytest.raises(Denied, match='400'):
        send(routes[1], action, body)
    mapping['groups'].reverse()
    mapping['include'][1]['transformations'] = ['SPACES_V1']
    with pytest.raises(Denied, match='400'):
        send(routes[1], action, body)


def test_candidate_and_transport_guards(routes):
    new = routes[1]
    revision = VECTORS['V2']['revision2']
    for action in (*CHECKS, INSTALL):
        body = documents(deepcopy(revision))[action]
        candidate = body.get('candidate', body)
        candidate['mapping']['include'][:2] = reversed(candidate['mapping']['include'][:2])
        with pytest.raises(Denied, match='400'):
            send(new, action, body)
        case = next(m for m in MUTATIONS if m['id'] == 'key-order')
        changed = mutated(case)['revision1']
        changed['evidence']['model'] = changed['model']
        with pytest.raises(Denied, match='400'):
            send(new, action, documents(changed)[action])
    body = documents(deepcopy(revision))[INSTALL]
    body['asset'] = deepcopy(body['asset'])
    body['asset']['rowHashes'][0] = 'sha256:' + '0' * 64
    with pytest.raises(Denied):
        send(new, INSTALL, body)
    case = next(m for m in MUTATIONS if m['id'] == 'local-instead-of-K')
    data = mutated(case)['revision2']
    with pytest.raises(Denied, match='400'):
        binding.send(new, 'lot-handoffs', body=data['handoffs'][0], token=dict(tenant_id='ente-1'),
                     extra={'Idempotency-Key': 'handoff:' + data['K'][7:],
                            'X-OUF-File-Hash': data['asset']['fileHash']})
