"""Exercise the candidate workflow and verify the bytes it packages offline."""
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
import yaml

from tests import test_execute_delegation as lua
from tests import test_row_model_gateway as gw
from tests.release_bundle_fixture import canonical_json, sha256
from tools import gateway_release_bundle as release
from tools.release_family_row_model import RAW_ID, exchange_resources

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = '.github/workflows/ci.yml'
EXCHANGE = 'OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE'
PERIODIC = 'OUF_GATEWAY_INCLUDE_PERIODIC_LOTS'
RUN_ID = '55'
FILES = ('bundle.json', 'manifest.json', 'SHA256SUMS')


def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'tools.gateway_release_bundle', *args],
                          cwd=ROOT, capture_output=True, check=False)


@pytest.fixture(scope='module')
def workflow_packager(tmp_path_factory):
    bash = shutil.which('bash')
    if not bash:
        pytest.skip('the candidate packaging step requires Bash')
    steps = yaml.safe_load((ROOT / WORKFLOW).read_bytes())['jobs']['config-contract']['steps']
    step, = (step for step in steps if step.get('name') == 'Generate Gateway release bundle from the tested checkout')
    assert step['env'][EXCHANGE] == '${{ vars.OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE }}'

    assert step['env'][PERIODIC] == '${{ vars.OUF_GATEWAY_INCLUDE_PERIODIC_LOTS }}'

    def run(value=None, *, v2=False, periodic=None):
        runner_temp = tmp_path_factory.mktemp('candidate')
        env = {key: value for key, value in os.environ.items() if key not in step['env']}
        env.update(RUNNER_TEMP=runner_temp.as_posix(), GITHUB_RUN_ID=RUN_ID,
                   PACKAGING_TEST_PYTHON=Path(sys.executable).as_posix())
        if v2:
            env['OUF_GATEWAY_INCLUDE_ROW_MODEL_V2'] = 'true'
        if value is not None:
            env[EXCHANGE] = value
        if periodic is not None:
            env[PERIODIC] = periodic
        script = 'python3() { "$PACKAGING_TEST_PYTHON" -B "$@"; }\n' + step['run']
        result = subprocess.run([bash, '--noprofile', '--norc', '-e', '-c', script],
                                cwd=ROOT, env=env, capture_output=True, check=False)
        return result, runner_temp / 'gateway-release-bundle'

    return run


# Manifest digests from c41bd1b with the CI batch option, sourceCommit '1' * 40 and runId 55.
@pytest.mark.parametrize(('v2', 'baseline'), [
    (False, '6c36ac83ec13790624f7db2c7abca6b99edb3e9b79c6380a783420afe2d87f81'),
    (True, '4b2626e76df8344b6ae2db93c583f22506b1b84528c48779a8069f64a919a55e'),
], ids=['historical', 'v2'])
def test_unset_empty_and_false_preserve_bundle_bytes(workflow_packager, v2, baseline):
    runs = [workflow_packager(value, v2=v2) for value in (None, '', 'false')]
    for result, _ in runs:
        assert result.returncode == 0, result.stderr
    absent, empty, disabled = [directory for _, directory in runs]
    assert all((absent / name).read_bytes() == (empty / name).read_bytes() == (disabled / name).read_bytes()
               for name in FILES)
    payload = (absent / 'bundle.json').read_bytes()
    bundle = json.loads(payload)
    manifest = json.loads((absent / 'manifest.json').read_bytes())
    assert manifest['sourceCommit'] == bundle['sourceCommit']
    assert manifest['bundleSha256'] == sha256(payload)
    # Normalize only the checkout SHA and the digest that depends on it.
    bundle['sourceCommit'] = manifest['sourceCommit'] = '1' * 40
    manifest['bundleSha256'] = sha256(canonical_json(bundle))
    assert sha256(canonical_json(manifest)) == baseline
    assert cli('verify-exchange', str(disabled)).returncode != 0


@pytest.mark.parametrize(('value', 'v2', 'error'), [
    ('true', False, b'requires --include-row-model-v2'),
    ('TRUE', True, b'must be true or false'),
    ('true ', True, b'must be true or false'),
    ('--include-row-model-v2', False, b'must be true or false'),
])
def test_invalid_workflow_option_produces_no_bundle(workflow_packager, value, v2, error):
    result, output = workflow_packager(value, v2=v2)
    assert result.returncode != 0 and error in result.stderr
    assert not output.exists()


@pytest.fixture(scope='module')
def candidate(workflow_packager):
    result, directory = workflow_packager('true', v2=True)
    assert result.returncode == 0, result.stderr
    assert {path.name for path in directory.iterdir()} == set(FILES)
    return directory


def test_private_candidate_inventory(workflow_packager, candidate):
    result, dual = workflow_packager('false', v2=True)
    assert result.returncode == 0, result.stderr
    result, repeat = workflow_packager('true', v2=True)
    assert result.returncode == 0, result.stderr
    assert all((candidate / name).read_bytes() == (repeat / name).read_bytes() for name in FILES)
    prior = json.loads((dual / 'bundle.json').read_bytes())
    packaged = json.loads((candidate / 'bundle.json').read_bytes())
    prior_routes = {item['id']: item for item in prior['resources']}
    routes = {item['id']: item for item in packaged['resources']}
    added = routes.keys() - prior_routes.keys()
    by_id = {'row-model-' + action: spec for action, spec, _ in exchange_resources()}
    assert added == by_id.keys() and prior_routes.keys() <= routes.keys()
    assert Counter('lookup' if key.endswith('-lookup') else by_id[key][0] for key in added) == {
        'POST': 8, 'lookup': 8, 'GET': 2}
    assert packaged['sourceCommit'] == prior['sourceCommit']
    assert packaged['retired'] == prior['retired']
    assert all(routes[key] == prior_routes[key] for key in prior_routes
               if key != RAW_ID and not key.startswith('row-model-'))
    assert routes[RAW_ID] != prior_routes[RAW_ID]

    manifest = json.loads((candidate / 'manifest.json').read_bytes())
    assert 'iam.workloadClients.authorization' in manifest['placeholders']
    assert 'gateway.rowModel.clientCertSha256.authorization' in manifest['placeholders']
    vector = gw.V1['read'](ROOT / 'tests/fixtures/row-model-exchange.json')
    assert gw.V1['H'](vector) == 'sha256:f440f6ce332e1e01ef1e725a4210518ddba0c3c17d5b1df54456fe500666267d'
    channels = {row['uri']: row for row in vector['channels']}
    for key in added | {RAW_ID}:
        body = routes[key]['body']
        plugins, upstream = body['plugins'], body['upstream']
        channel = channels[body['uri']]
        assert body['host'] == {'$installation': 'gateway.sourceApi.internalHost'}
        assert body['labels']['ouf-exposure'] == 'internal'
        assert body['labels']['ouf-caller'] == channel['caller']
        assert body['methods'] == [channel['method']]
        assert plugins['openid-connect']['required_scopes'] == [channel['scope']]
        assert plugins['client-control']['max_body_size'] == channel['maxRequestBytes']
        assert plugins['response-rewrite']['headers']['set'] == {'Cache-Control': 'no-store'}
        assert upstream['scheme'] == 'https' and upstream['retries'] == 0
        backend = 'ouf-udp-object-resolution' if key == RAW_ID else by_id[key][2]
        assert upstream['nodes'][0]['host'] == {'$installation': 'services.bindings.' + backend}
        assert upstream['nodes'][0]['port'] == {'$installation': 'services.ports.' + backend}

    command = ('verify-exchange', '--expected-bundle-sha256', manifest['bundleSha256'])
    verified = cli(*command, str(candidate))
    assert verified.returncode == 0, verified.stderr
    assert verified.stdout == cli(*command, str(repeat)).stdout
    inventory = json.loads(verified.stdout)
    assert [row['id'] for row in inventory['routes']] == sorted(added)
    assert inventory['bundleSha256'] == sha256((candidate / 'bundle.json').read_bytes())
    assert inventory['manifestSha256'] == sha256((candidate / 'manifest.json').read_bytes())
    assert inventory['resourcesSha256'] == manifest['resourcesSha256']
    raw = inventory['raw']
    assert raw['id'] == RAW_ID and raw['negotiation'] == channels[raw['uri']]['lotHeader']
    for row in [*inventory['routes'], raw]:
        assert row['sha256'] == sha256(canonical_json(routes[row['id']]))
    assert inventory['exchangeSha256'] == sha256(canonical_json({'routes': inventory['routes'], 'raw': raw}))
    untrusted = cli('verify-exchange', str(candidate), '--expected-bundle-sha256', '0' * 64)
    assert untrusted.returncode == 1 and not untrusted.stdout
    assert b'does not match the expected bundle SHA-256' in untrusted.stderr


def test_missing_exchange_route_stops_packaging(tmp_path, monkeypatch):
    original = release.ordered_resources
    missing = 'row-model-onboarding-ingestion-decision'

    def drop_at_packaging(resources):
        return original([resource for resource in resources if resource['id'] != missing])

    monkeypatch.setattr(release, 'ordered_resources', drop_at_packaging)
    with pytest.raises(ValueError, match=f'missing private release route: {missing}'):
        release.generate(tmp_path, '1' * 40, WORKFLOW, RUN_ID,
                         include_row_model_v2=True, include_row_model_exchange=True)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize('value', ['false', 1, None])
def test_generator_rejects_non_boolean_exchange(tmp_path, value):
    with pytest.raises(ValueError, match='options must be booleans'):
        release.generate(tmp_path, '1' * 40, WORKFLOW, RUN_ID, include_row_model_exchange=value)
    assert not list(tmp_path.iterdir())


def write_rehashed(candidate, output, bundle):
    bundle['resourcesSha256'] = sha256(canonical_json(bundle['resources']))
    payload = canonical_json(bundle)
    manifest = json.loads((candidate / 'manifest.json').read_bytes())
    manifest.update(resourcesSha256=bundle['resourcesSha256'], bundleSha256=sha256(payload))
    manifest_payload = canonical_json(manifest)
    (output / 'bundle.json').write_bytes(payload)
    (output / 'manifest.json').write_bytes(manifest_payload)
    (output / 'SHA256SUMS').write_bytes(
        f"{manifest['bundleSha256']}  bundle.json\n{sha256(manifest_payload)}  manifest.json\n".encode())


@pytest.mark.parametrize(('target', 'selector', 'overlaps'), [
    ('row-model-authorization-ingestion-decision', lambda uri: dict(uri=uri, methods=['GET']), True),
    ('row-model-udp-onboarding-install-lookup', lambda uri: dict(uris=['/unrelated', uri], methods=['POST']), True),
    ('row-model-ingestion-onboarding-decisions', lambda uri: dict(uri=uri[:-1] + '*', methods=['POST']), True),
    (RAW_ID, lambda uri: dict(uris=['/unrelated', uri.rsplit('/', 1)[0] + '/*']), True),
    (RAW_ID, lambda uri: dict(uri=uri, methods=['GET']), False),
    (RAW_ID, lambda uri: dict(uri=uri + '/*'), False),
], ids=['exact', 'uris', 'prefix', 'raw-prefix-all-methods', 'other-method', 'other-prefix'])
def test_competing_route(candidate, tmp_path, target, selector, overlaps):
    bundle = json.loads((candidate / 'bundle.json').read_bytes())
    original, = (r['body'] for r in bundle['resources'] if r['id'] == target)
    # Keep a working upstream but omit the private host and authentication plugins.
    body = {'upstream': original['upstream'], **selector(original['uri'])}
    bundle['resources'].append({'kind': 'routes', 'id': 'foreign-route', 'body': body})
    bundle['resources'] = release.ordered_resources(bundle['resources'])
    write_rehashed(candidate, tmp_path, bundle)
    if overlaps:
        with pytest.raises(ValueError, match='foreign-route'):
            release.verify_exchange(tmp_path)
    else:
        release.verify_exchange(tmp_path)


@pytest.mark.parametrize('rehashed', [False, True], ids=['checksum-mismatch', 'rehashed-raw'])
def test_tampered_bundle_is_rejected(candidate, tmp_path, rehashed):
    if rehashed:
        bundle = json.loads((candidate / 'bundle.json').read_bytes())
        raw, = (resource for resource in bundle['resources'] if resource['id'] == RAW_ID)
        functions = raw['body']['plugins']['serverless-pre-function']['functions']
        functions[0] = functions[0].replace('ouf.raw-receipt.v2', 'disabled-receipt')
        write_rehashed(candidate, tmp_path, bundle)
        error = b'unexpected private release route: ' + RAW_ID.encode()
    else:
        for name in FILES:
            shutil.copyfile(candidate / name, tmp_path / name)
        path = tmp_path / 'bundle.json'
        path.write_bytes(path.read_bytes() + b' ')
        error = b'release SHA256SUMS mismatch'
    result = cli('verify-exchange', str(tmp_path))
    assert result.returncode == 1 and error in result.stderr and not result.stdout


def test_c8_scope_hash_reaches_both_packaged_gets(tmp_path_factory):
    # C8 P.scope and its published fingerprint, copied here for an offline test.
    scope = {'tenant': '10000000-0000-4000-8000-000000000001', 'sourceId': 'fonte-a', 'typeCode': 'Sportello',
             'bundleRef': 'bundle-a:1:sha256:4333d880d7e2f1bfe343268c0e1f99165f38b5fd1bc812aed41cec0477f8246e',
             'bundleVersion': '1'}
    scope_hash = '6d04320db58955562fc67217dd3f68342354b2d89444e31d4bf34a59bcf2a89a'
    assert gw.V1['H'](scope) == 'sha256:' + scope_hash
    routes = gw.release_routes(tmp_path_factory, False, conversation=False, v2=True, batch=False, exchange=True)
    for owner in ('onboarding', 'authorization'):
        route = routes[f'row-model-{owner}-ingestion-decision']
        token = dict(lua.workload(), tenant_id=scope['tenant'], source_id=scope['sourceId'],
                     azp=route['labels']['ouf-ingestion-workload'], scope=f'ouf.{owner}.ingestion-decision.read')
        uri = route['uri'] + '?scopeHash='
        assert not gw.mediate(route, token, None, {}, uri=uri + scope_hash).body
        with pytest.raises(lua.Denied):
            gw.mediate(route, token, None, {}, uri=uri + 'sha256:' + scope_hash)
