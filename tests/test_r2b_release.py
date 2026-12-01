"""Offline expectations for the governed R2B release and read-only plan."""
import copy
import json
from collections import defaultdict

import pytest
import yaml

from tests.dispatch_schema_parity import predecessor_arguments
from tests.release_bundle_fixture import BASELINE_3D69CB4_IDS, DISCOVERY_REVIEW_IDS, REMOVED_BY_60U, SEARCH_IDS, canonical_json, sha256
from tests.release_bundle_fixture import MANDATE_IDS, T2_ROUTE_IDS, pre_58f_body, pre_geopackage_resources
from tools.gateway_release_bundle import ROOT, canonical, digest, generate, ordered_resources, placeholder_names
from tools.r2b_limits import limit_count
from tools.materialize_apisix_internal_m2m_routes import MaterializationError, materialize
from tools.apply_installation_projection import apply_projection
from tools.compile_config import compile_config


ADOPTED_ROUTE_IDS = {
    'r2b-lake-write': 'r4a-udp-runtime-lake-write',
    'r2b-handoff-write': 'r4a-udp-runtime-handoff-write',
    'r2b-publication-feed': 'r4a-onboarding-runtime-publications-list',
}
# Original R2B IDs, with extraction-unit dispatch bodies from the merged release.
BASELINE_RESOURCES_SHA256 = '2ebb3ddb5202df8f5c6f08cc72fcbe4a18bfd67310c134d7cb88dd2e6165063a'
# Canonical 51d2/51i resource projections after the extraction-unit extension.
TASK_51D2_RESOURCES_SHA256 = '43ddc0eadb8d2a03031cd61bbb50bc08515bdd9ae8d823751233bd1d0ebac970'
TASK_51D2_PLACEHOLDERS_SHA256 = '90a9dbc7f6d05d7f26f79a799cd24eac6e38ba50a7e51168db367617d68c5695'
PICKER_IDS = {'mcp-managed-file-handoff', 'mcp-managed-file-handoff-issue'}
TASK_51I_RESOURCES_SHA256 = 'bbc43a995badfbfc3e4eb8febffe62b02b371306727673fab3c20da86b3d9cb0'

# Frozen reconstruction, not a snapshot of the installation. Keep the hashes
# independent of the materializer, including selectors, plugins, Lua and nodes.
ASSUMED_SHAPES = {
    'r4a-udp-runtime-lake-write': '69bd8bb3beaaac6aff413384e751934022a122fdcf02acda0c0433214e3e3699',
    'r4a-udp-runtime-handoff-write': 'fa3ff49ac7f3157e655adea09dd11aac65a924908ce0aa33f18cb690ad1e6c0c',
    'r2b-semantic-reference': 'c71f82fd6e33dc16d51c84953e1da869a7648f87ba417e92d70d5c57501ddcaf',
    'r4a-onboarding-runtime-publications-list': '42e4680d627154d32fb480f4ae2bc485e4ebb9b5c02c018b01df3c89c023c2bd',
    'r2b-publication-resolution': 'bb8688c9a362dfd88a7bd2c4b6f2b93a482235ada386d5a2956aa37cdc0f8e65',
}
EXPECTED_UPDATE_PATHS = (
    'labels.ouf-installation', 'labels.ouf-installation-revision',
    'plugins.limit-count.count', 'plugins.limit-count.key',
    'plugins.limit-count.show_limit_quota_header', 'plugins.limit-count.time_window',
)


@pytest.fixture(scope='module')
def bundle(tmp_path_factory):
    output = tmp_path_factory.mktemp('r2b-release')
    generate(output, '1' * 40, '.github/workflows/ci.yml', '1')
    return json.loads((output / 'bundle.json').read_bytes())


@pytest.fixture(scope='module')
def resources(bundle):
    return {item['id']: item['body'] for item in bundle['resources']}


@pytest.fixture(scope='module')
def pre_review_batch_bundle(bundle):
    """GW-59J-BUNDLE. Restore the pre-F3 routes and the two installed Arguments."""
    restored = copy.deepcopy(bundle)
    predecessor = [row for row in restored['resources'] if row['id'] not in T2_ROUTE_IDS]
    restored['resources'] = pre_geopackage_resources(predecessor)
    names = set(placeholder_names(restored['resources']))
    restored['placeholders'] = [item for item in restored['placeholders'] if item['name'] in names]
    old = predecessor_arguments()
    for row in restored['resources']:
        if row['id'] in ('semantic-proposal-read', 'semantic-proposal-review'):
            fields = row['body']['plugins']['request-validation']['body_schema']['properties']
            fields['Arguments'] = old[fields['CapabilityID']['const']]
    restored['resourcesSha256'] = digest(canonical(restored['resources']))
    # Complete train artifact with D-103 discovery and the pre-59j review Arguments.
    assert digest(canonical(restored)) == 'b1e711b118de4343d5ea27c296e6c0de2ca85fc0a73b8faa8580eef475b82253'
    return restored


def test_t2_routes_preserve_the_tranche_predecessor(bundle):
    """GW-58F-11 / GW-51P-08. Compare the T2 routes with acac66e in isolation."""
    previous = [dict(row, body=pre_58f_body(row['id'], row['body']))
                for row in bundle['resources'] if row['id'] in T2_ROUTE_IDS]
    assert {row['id'] for row in previous} == T2_ROUTE_IDS
    assert sha256(canonical_json(previous)) == 'f8c398e9097338917fad2fb99d419bf9be3f8b7d57e2b62754025b8b8d585bec'
    mandates = [row for row in previous if row['id'] in MANDATE_IDS]
    assert sha256(canonical_json(mandates)) == '540a6c9f6de04088732da8094d60ecd7c86c4bc732d18e5a588a585efc5f4b6b'
    pre_status = [row for row in mandates if row['id'] != 'mcp-analysis-mandate-status']
    assert sha256(canonical_json(pre_status)) == '66d25de690b7b7c388aed909b3a8f11ddeeec2e1385e1a9b77e0d14fc6fa0c11'


def test_release_additions_preserve_predecessor_resources_and_placeholders(pre_review_batch_bundle):
    """GW-51J-PARITY / GW-51I-BUNDLE-PARITY / GW-51D3-BASELINE-PARITY."""
    task_51j = [row for row in pre_review_batch_bundle['resources'] if row['id'] in BASELINE_3D69CB4_IDS - set(SEARCH_IDS)]
    assert len(task_51j) == 29 and sha256(canonical_json(task_51j)) == (
        '856638ca24b26dd7ea5b8186a96e686b3e09c26fca27e2eb9db91c9788299cdb')
    predecessor = [row for row in task_51j if row['id'] not in DISCOVERY_REVIEW_IDS]
    assert len(predecessor) == 24 and sha256(canonical_json(predecessor)) == TASK_51I_RESOURCES_SHA256
    retained = [item for item in predecessor if item['id'] not in PICKER_IDS]
    assert sha256(canonical_json(retained)) == TASK_51D2_RESOURCES_SHA256
    retained_names = set(placeholder_names(retained))
    assert sha256(canonical_json([p for p in pre_review_batch_bundle['placeholders']
                                  if p['name'] in retained_names])) == TASK_51D2_PLACEHOLDERS_SHA256


def test_v3_preserves_baseline_resources_and_placeholders(bundle):
    """GW-60J-01. Pin the 31 retained resources before and after the F3 extension."""
    baseline = [row for row in bundle['resources'] if row['id'] in BASELINE_3D69CB4_IDS]
    assert {row['id'] for row in baseline} == BASELINE_3D69CB4_IDS
    restored = pre_geopackage_resources(baseline)
    assert sha256(canonical_json(restored)) == 'bd0db64ee154aa4eec926f49a8224767c7fe690bf8c971069feaf9aed467493c'
    assert sha256(canonical_json(baseline)) == 'a4836242f4ccb5c74037215abf59f0b36a6fec2f208fdbb257ada8d83d00cce2'
    assert bundle['resourcesSha256'] == sha256(canonical_json(bundle['resources']))
    names = set(placeholder_names(baseline))
    placeholders = [p for p in bundle['placeholders'] if p['name'] in names]
    assert sha256(canonical_json(placeholders)) == '7970011c8370f3286cabcbf07b87de750391be60c8760c708b7de9e9946b214c'


def test_unit_changes_preserve_other_baseline_fields(pre_review_batch_bundle):
    """GW-62D-BUNDLE. Same 31 IDs and unaffected fields as the reviewed 62d release."""
    baseline = [copy.deepcopy(r) for r in pre_review_batch_bundle['resources'] if r['id'] in BASELINE_3D69CB4_IDS]
    for row in baseline:
        if row['id'] in ('mcp-managed-file-preview', 'mcp-managed-file-create',
                         'mcp-managed-file-review-prepare', 'mcp-source-revision-prepare'):
            plugins = row['body']['plugins']
            del plugins['request-validation']['body_schema']['properties']['Arguments']
            if row['id'] == 'mcp-source-revision-prepare':
                del plugins['serverless-post-function']['functions']
    assert len(baseline) == 31
    assert sha256(canonical_json(baseline)) == '055cb3a100c5803e33d074dd674319ed9dfd910e3bc5de474eb18720b0b0b761'


def test_retired_routes_are_declared_as_v2_metadata(bundle, resources):
    """GW-51D3-RETIRED-METADATA / GW-60J-02. Replacements retain the v2 wire format."""
    legacy_run = '^/api/trusted-human/v1/ingestion/runs/' + '-'.join(
        '[0-9A-Fa-f]{%d}' % size for size in (8, 4, 4, 4, 12))
    replacements = [entry for entry in bundle['retired'] if entry['supersededBy'] is not None]
    assert replacements == [
        {'kind': 'routes', 'id': 'r4a-ingestion-human-run-read',
         'supersededBy': 'trusted-human-ingestion-run-read',
         'vars': [['uri', '~~', legacy_run + '$']]},
        {'kind': 'routes', 'id': 'r4a-ingestion-human-run-resume',
         'supersededBy': 'trusted-human-ingestion-run-resume',
         'vars': [['uri', '~~', legacy_run + '/resume$']]},
    ]
    assert {entry['id'] for entry in bundle['retired']}.isdisjoint(resources)
    assert {entry['supersededBy'] for entry in replacements} <= resources.keys()


def test_obsolete_routes_pin_the_sanitized_export(bundle, resources):
    """GW-60J-03 / GW-60m-b-05. The two obsolete related-search routes are retired by the 60u release.

    After it the selector belongs to the governed mcp-related-search route, so this bundle no longer
    lists them: if they were still installed, the executor's conflict check would stop the plan
    (GATEWAY_ROUTE_CONFLICT) instead of overwriting or ignoring them.
    """
    obsolete = [entry for entry in bundle['retired'] if entry['supersededBy'] is None]
    assert obsolete == []
    assert REMOVED_BY_60U.isdisjoint(e['id'] for e in bundle['retired'])
    route = resources['mcp-related-search']
    assert route['uri'] == '/internal/capabilities/v1/execute/urban.object.related_search'
    assert route['methods'] == ['POST']
    assert [e['id'] for e in bundle['retired']] == sorted({e['id'] for e in bundle['retired']})
    assert bundle['retiredSha256'] == sha256(canonical_json(bundle['retired']))


def test_adopted_route_ids_and_unique_selectors(resources):
    """GW-51D2-ADOPTION."""
    assert set(ADOPTED_ROUTE_IDS.values()) <= resources.keys()
    assert ADOPTED_ROUTE_IDS.keys().isdisjoint(resources)
    for route_id in PICKER_IDS:
        mode = route_id.removeprefix('mcp-managed-file-')
        uri = '/internal/capabilities/v1/execute/managed.file/' + mode
        assert [key for key, body in resources.items() if uri in body.get('uris', [body.get('uri')])] == [route_id]
        assert resources[route_id]['methods'] == ['POST'] and 'vars' not in resources[route_id]

    run_root = '/api/trusted-human/v1/ingestion/runs/'
    run_actions = {f'trusted-human-ingestion-run-{action}': action for action in ('abort', 'resume')}
    run_id_pattern = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
    selectors = defaultdict(list)
    for route_id, body in resources.items():
        methods = set(body.get('methods', []))
        hosts = {host.lower() for host in body.get('hosts', [])}
        # A template host may resolve to any literal host in this static check.
        if isinstance(body.get('host'), str):
            hosts.add(body['host'].lower())
        uris = body['uris'] if 'uris' in body else [body['uri']]
        for uri in sorted(set(uris)):
            for other_id, other_methods, other_hosts in selectors[uri]:
                if methods and other_methods and methods.isdisjoint(other_methods):
                    continue
                if hosts and other_hosts and hosts.isdisjoint(other_hosts):
                    continue
                # These THS routes share a wildcard namespace and match distinct action paths.
                if {route_id, other_id} == {'semantic-human-decision', 'semantic-human-publish'}:
                    assert uri == '/api/trusted-human/v1/semantic-approval-challenges/*'
                    for action in ('decision', 'publish'):
                        assert resources['semantic-human-' + action]['vars'] == [
                            ['uri', '~~', '^' + uri[:-1] + '[0-9a-fA-F-]{36}/' + action + '$']]
                    continue
                assert uri == run_root + '*' and {route_id, other_id} == run_actions.keys(), (
                    f'Overlapping method, URI and host selectors for {route_id} and {other_id}: {uri}')
                for action_id, action in run_actions.items():
                    assert resources[action_id]['vars'] == [['uri', '~~', f'^{run_root}{run_id_pattern}/{action}$']]
            selectors[uri].append((route_id, methods, hosts))


def test_release_resources_match_6ae4886_with_original_ids(pre_review_batch_bundle):
    """GW-51D2-RESOURCE-PARITY."""
    original_ids = {adopted: original for original, adopted in ADOPTED_ROUTE_IDS.items()}
    retained_ids = BASELINE_3D69CB4_IDS.difference(PICKER_IDS, DISCOVERY_REVIEW_IDS, SEARCH_IDS)
    restored = [dict(item, id=original_ids.get(item['id'], item['id']))
                for item in pre_review_batch_bundle['resources'] if item['id'] in retained_ids]
    assert digest(canonical(ordered_resources(restored))) == BASELINE_RESOURCES_SHA256


@pytest.mark.parametrize('route_id', ASSUMED_SHAPES)
def test_expected_update_paths(resources, route_id):
    shape = copy.deepcopy(resources[route_id])
    for path in EXPECTED_UPDATE_PATHS:
        *parents, leaf = path.split('.')
        node = shape
        for parent in parents:
            node = node[parent]
        value = node.pop(leaf)
        if leaf == 'show_limit_quota_header':
            assert value is True
        else:
            assert set(value) == {'$installation'}
    assert digest(canonical(shape)) == ASSUMED_SHAPES[route_id], (route_id, EXPECTED_UPDATE_PATHS)
    print(json.dumps({'id': route_id, 'action': 'update', 'paths': EXPECTED_UPDATE_PATHS}))


def test_batch_is_one_create_with_same_oidc_and_workload_boundary(resources):
    assert {name for name in resources if name.startswith('r2b-') or name in ADOPTED_ROUTE_IDS.values()} == (
        ASSUMED_SHAPES.keys() | {'r2b-semantic-reference-batch'})
    get = resources['r2b-semantic-reference']
    batch = resources['r2b-semantic-reference-batch']
    assert get['methods'] == ['GET'] and batch['methods'] == ['POST']
    assert get['uri'] + '-batch' == batch['uri'] == batch['plugins']['proxy-rewrite']['uri']
    assert get['labels'] == batch['labels'] and get['upstream'] == batch['upstream']
    for plugin in ('openid-connect', 'serverless-pre-function', 'serverless-post-function'):
        assert get['plugins'][plugin] == batch['plugins'][plugin]
    assert batch['plugins']['openid-connect']['required_scopes'] == ['ouf.semantic.read']
    assert batch['plugins']['client-control'] == {'max_body_size': 256 * 1024}
    print(json.dumps({'id': 'r2b-semantic-reference-batch', 'action': 'create'}))


def test_direct_materialization_requires_explicit_installation_limits():
    profile = json.loads((ROOT / 'tests/fixtures/installation-projection-lab.json').read_bytes())
    runtime = apply_projection(compile_config(ROOT / 'ouf-config'), profile)
    with pytest.raises(MaterializationError, match='project gateway.rateLimits'):
        materialize(runtime, ['r2b-semantic-reference'], '$ENV://TEST')


def test_catalog_and_dev_overlay_cover_every_release_rate_field(resources):
    entries = yaml.safe_load((ROOT / 'config/runtime-catalog-v1.yaml').read_text())['entries']
    dev = yaml.safe_load((ROOT / 'config/development/r2b-rate-limits.yaml').read_text())['gateway']['rateLimits']
    fields = {}
    for route_id in ASSUMED_SHAPES.keys() | {'r2b-semantic-reference-batch'}:
        limits = resources[route_id]['plugins']['limit-count']
        assert limits == limit_count(route_id)
        for field, kind in [('count', 'integer'), ('time_window', 'integer'), ('key', 'string')]:
            name = limits[field]['$installation']
            fields[name] = kind
            assert entries[name]['type'] == kind and entries[name]['default'] is None
        assert limit_count(route_id, dev)['key'] == 'remote_addr'
    assert len(fields) == 15


@pytest.mark.parametrize('field,value', [('count', True), ('count', 0), ('timeWindowSeconds', '60'), ('key', '')])
def test_invalid_projection_limits_fail_closed(field, value):
    settings = {'count': 1, 'timeWindowSeconds': 1, 'key': 'remote_addr', field: value}
    with pytest.raises(ValueError, match='gateway.rateLimits'):
        limit_count('r4a-udp-runtime-lake-write', {'r2bLakeWrite': settings})
