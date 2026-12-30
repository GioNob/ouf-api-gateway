"""Offline qualification. Production bundle, Lua and listener with synthetic peers."""
from copy import deepcopy
import base64
from contextlib import nullcontext
from itertools import product
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
from unittest.mock import Mock, patch
from urllib.parse import unquote
from zipfile import ZipFile

import pytest
import yaml

from tests import test_execute_apisix_live as live, test_row_model_gateway as gw, test_row_model_v2_gateway as v2
from tests import test_source_api_conversation as source
from tests.test_execute_delegation import Denied, Engine, human, workload
from tests.test_release_family_handoff_outcomes import RATE_PROFILE, ROUTE_ID as HISTORIC_READ, handoff_id
from tools import source_api_adapter as adapter
from tools.analysis_batch_store import BatchMandateAudit
from tools.mcp_dispatch_contract import MANIFEST
from tools.release_family_row_model import RAW_ID


@pytest.fixture(scope='module', autouse=True)
def pins():
    hashes = v2.vector('impronte')
    assert len(hashes) == 51
    assert hashes == v2.historical_inventory()


@pytest.fixture(scope='module')
def profiles(tmp_path_factory, pins):
    def release(*, signed=False, dual=False, batch=False, exchange=False):
        return gw.release_routes(tmp_path_factory, signed, False, v2=dual, batch=batch, exchange=exchange)
    return (release(), release(batch=True), release(signed=True), release(dual=True),
            release(signed=True, dual=True, exchange=True))


def test_profiles_and_anonymous_status(profiles, tmp_path_factory):
    off, batch, signed, dual, staged = profiles
    with pytest.raises(ValueError, match='requires'):
        gw.release_routes(tmp_path_factory, False, exchange=True)
    assert gw.digest(MANIFEST.read_bytes()) == '9973171034251963ad5314c3565653fdbe9f6a533abf869499b28d15f1286aee'
    assert {k for k in off if v2.without_binding_guard(dual[k]) != off[k]} == {'execute-urban-object-search'}
    for profile, count, key in zip(profiles, [0, 0, 7, 31, 60], [False, True, True, False, True]):
        rows = [r for k, r in profile.items() if k.startswith('row-model-')]
        assert len(rows) == count
        endpoint = profile['public-mcp-endpoint']
        assert ('ouf-analysis-start-key-env' in endpoint['labels']) == key
        oidc = endpoint['plugins']['openid-connect']
        assert oidc['unauth_action'] == 'deny' and oidc['scope'].split()[0] == 'mcp.connect'
        engine = Engine(human(), body=dict(method='tools/call', params=dict(name='ouf.system.status', arguments={})))
        del engine.headers[b'authorization']
        engine.lua.globals()[b'ngx'][b'var'][b'http_authorization'] = None
        with pytest.raises(Denied, match='401'):
            gw.execute(engine, endpoint, ('serverless-post-function',))
        for r in rows:
            gw.assert_private_host(r)
            assert not any(x in r['uri'].lower() for x in ('/items', '/runs', '/mcp'))
            assert r['upstream']['scheme'] == 'https' and r['upstream']['retries'] == 0
            assert r['upstream']['upstream_host'] != r['host']
    assert batch[RAW_ID] == v2.without_binding_guard(dual[RAW_ID]) == signed[RAW_ID]
    assert [r['id'] for r in staged.values() if r.get('uri') == staged[RAW_ID]['uri']] == [RAW_ID]
    # The dual signer alone can grant a fresh table start.
    endpoint = 'public-mcp-endpoint'
    hook = staged[endpoint]['plugins']['serverless-post-function']['functions'][2]
    assert 'tableMandate=table_mandate' in hook
    before = v2.without_binding_guard(staged[endpoint])
    before['plugins']['serverless-post-function']['functions'][2] = signed[endpoint]['plugins']['serverless-post-function']['functions'][2]
    guards = before['plugins']['serverless-post-function']['functions']
    assert '["semantic.discovery.assess"]="ouf.semantic.discovery"' in guards[0]
    guards[0] = guards[0].replace('["semantic.discovery.assess"]="ouf.semantic.discovery"',
                                  '["semantic.discovery.assess"]="ouf.semantic.search"')
    assert before == signed[endpoint]
    unsigned = gw.release_routes(tmp_path_factory, False, False, v2=True, batch=False, exchange=True)
    assert unsigned.keys() == staged.keys()
    assert v2.without_binding_guard(unsigned[endpoint]) == off[endpoint]
    assert all(unsigned[k] == staged[k] for k in staged if k != 'public-mcp-endpoint')


def test_signed_api_issue_expire_and_listener_audit(profiles, tmp_path):
    plan = dict(mode='BATCH_V1', commandKey=gw.uid(), unitProfileRef=gw.UNIT, **gw.PAIR)
    peers = gw.Peers(plan)
    path = tmp_path / 'audit.sqlite'
    with sqlite3.connect(path) as db:
        db.execute('create table gateway_operational_incident(id integer primary key)')
    db.close()
    peers.api.audit = BatchMandateAudit(path, 'fixture')
    proof = gw.sign((None, profiles[-1]), plan)
    assert gw.verify_binding(proof, peers.settings.start_key, gw.START_DOMAIN, 'bad')['plan'] == plan
    pending = peers.request('prepare', dict(startProof=proof))
    issue = dict(mandateRef=pending['mandateRef'], startBinding=pending['startBinding'], generation=1,
                 commandKey=plan['commandKey'], analysisId=gw.BATCH, policyEpoch=gw.EPOCH)
    active = peers.request('issue', dict(issue, startProof=proof))
    peers.now += 3 * 3600_000
    peers.restart()
    peers.api.audit = BatchMandateAudit(path, 'fixture')
    peers.request('prepare', dict(startProof=proof), 403)
    assert peers.request('issue', issue) == active
    peers.phase = 'CANCELLED'
    handle = {k: active[k] for k in ('mandateRef', 'generation', 'mandateBinding')}
    peers.request('expire', dict(handle, expectedVersion=1))
    first, replay, last = (q for _, q in peers.calls)
    for k in ('analysisId', *gw.PAIR):
        assert first[k] == replay[k] == last[k]
    assert first['unitProfileRef'] == plan['unitProfileRef'] and first['issueKey'] == plan['commandKey']
    with sqlite3.connect(path) as db:
        rows = db.execute('select event from analysis_batch_audit_v1 order by sequence').fetchall()
        assert [json.loads(data)['action'] for data, in rows].count('issue') == 2
        assert all(proof.encode() not in data and b'Bearer' not in data for data, in rows)
    db.close()


@pytest.mark.parametrize('version,name', [(version, p.stem) for version, root in
                         [(1, gw.CONTRACT), (2, v2.ROOT)] for p in sorted((root / 'casi-riferimento').glob('*.json'))])
def test_giro25_transport(profiles, version, name):
    root = [gw.CONTRACT, v2.ROOT][version-1]
    case = gw.V1['read'](root / 'casi-riferimento' / (name + '.json'))
    model = deepcopy(case['model'])
    manifest = gw.V1['read'](root / 'catalogo.json')
    assert v2.H(manifest) == model['catalog']['hash']
    result = model.pop('result')
    expected = case['expected']['verification']
    if 'approval' in result:
        result.pop('approval')  # THS happens after the Semantic exchange
        if result['status'] == 'ATTESA_LOTTO':
            result['status'] = 'VERIFICATO_SU_SCHEMA'
    assert result['status'] == expected
    ids = dict(practiceRef=v2.vector('intento')['propose']['practiceRef'],
               analysisId=model['analysisId'], expectedVersion=model['revision'])
    for profile in profiles[2:]:
        for action, doc in [('assess', dict(ids, basis=model)),
                            ('attest', dict(ids, model=dict(model, result=result), manifest=manifest, generation='1'))]:
            route = profile['row-model-' + action]
            labels = route['labels']
            claims = dict(workload(), tenant_id=model['tenant'], source_id=model['source']['sourceId'], scope=labels['ouf-capability'],
                          azp=labels['ouf-' + labels['ouf-caller'] + '-workload'])
            raw = json.dumps(doc, ensure_ascii=False, indent=2).encode() + b'\n'
            if version == 2 and profile is profiles[2]:
                with pytest.raises(Denied):
                    gw.mediate(route, claims, doc, {}, raw=raw)
            else:
                assert gw.mediate(route, claims, doc, {}, raw=raw).body == raw


PINS = {
    'row-model-exchange': '48460bbf05efaa2f89b14a0f5e748b798601f51b0a5288d2c09c9e5dc99ffc65',
    'open-data': '45869aeb15c8f0a10316111693a0c29bc137b66d836653664f00ef9f2c9ecde3',
    'visibility': '8dab22411314e924ef3422b085ee0c389a59b624fcb8c688e6c6c087d240325a',
    'withdrawals': '2d1b3d08e8be7723e24301f7aedde01ac3909989ce89cac43eef3be0cad9c38b',
    'lot-control': 'edae37df0bc824bedebcb1478cc7983f3d3c16e5093015903e6abeee8178e9e1',
    'ths-api': '7fd05c34cdbbe375b432066819929259581ceee7ad6c3368e6691ddde58acbe6',
}


def vectors(name='row-model-exchange'):
    root = Path(os.environ.get('OUF_ROW_MODEL_VECTORS', Path(__file__).parent / 'fixtures'))
    data = gw.V1['read'](root / (name + '.json'))
    assert v2.H(data) == 'sha256:' + PINS[name]
    return data


def test_channels(profiles):
    from tests.release_bundle_fixture import CODELIST_IDS
    added = profiles[-1].keys() - profiles[3].keys()
    assert len([key for key in added if key.startswith('row-model-')]) == 29
    assert {key for key in added if not key.startswith('row-model-')} == {
        'onboarding-managed-file-read-own', 'mcp-generic-recovery'} | CODELIST_IDS
    assert_channels(profiles[-1])


@pytest.fixture(scope='module')
def published(tmp_path_factory):
    return gw.release_routes(tmp_path_factory, True, False, v2=True, batch=False, exchange=True, published_data=True)


def test_published_channels(profiles, published):
    original = profiles[-1]
    assert published.keys() - original.keys() == {
        'trusted-human-published-data', 'trusted-human-published-data-post', 'ths-published-data-read',
        'row-model-udp-onboarding-visibility', 'row-model-udp-onboarding-visibility-lookup'}
    assert all(published[k] == route for k, route in original.items())
    assert_channels(published, visibility=True)


@pytest.fixture(scope='module')
def opened(tmp_path_factory):
    return gw.release_routes(tmp_path_factory, True, False, v2=True, batch=False, exchange=True,
                             published_data=True, open_data=True)


def test_open_data_channels(published, opened):
    assert opened.keys() - published.keys() == {
        'public-open-data', 'trusted-human-open-data', 'trusted-human-open-data-post', 'ths-open-data-preview',
        'row-model-families', 'row-model-udp-onboarding-open-data', 'row-model-udp-onboarding-open-data-lookup'}
    assert all(opened[k] == route for k, route in published.items())
    assert not any('/ingestion/row-model/onboarding/open-data' in r.get('uri', '') for r in opened.values())
    assert_channels(opened, visibility=True, open_data=True)


def assert_channels(profile, *, visibility=False, open_data=False):
    expected = vectors()['channels']
    assert len(expected) == 48
    if not open_data:
        expected = [c for c in expected if '/open-data' not in c['uri'] and not c['uri'].endswith('/families')]
    if not visibility:
        expected = [c for c in expected if c['scope'] != 'ouf.udp.onboarding.visibility.write']
    routes = [r for k, r in profile.items() if k.startswith('row-model-') or k == RAW_ID]
    # The frozen wave-4 vector predates the private CSV extensions.
    additions = {'row-model-pin', 'row-model-source', 'row-model-terms', 'row-model-discovery-assess',
                 'row-model-lot-candidate', 'row-model-lot-run',
                 'row-model-create', 'row-model-adopt', 'row-model-get',
                 'row-model-ingestion-quarantines', 'row-model-udp-lot-quarantine-onboarding',
                 'row-model-lot-grant', 'row-model-lot-preflight', 'row-model-udp-installed-authorization',
                 'row-model-udp-installed-onboarding', 'row-model-udp-lot-head-onboarding',
                 'row-model-udp-lot-head-authorization', 'row-model-udp-lot-head-ingestion'}
    assert additions <= {r['id'] for r in routes}
    routes = [r for r in routes if r['id'] not in additions]
    assert len(routes) == len(expected) == 43 + 2 * visibility + 3 * open_data
    for channel in expected:
        uri = channel['uri'].replace('{sourceId}/active', '*').replace('{handoffId}', '*')
        route, = (r for r in routes if r['uri'] == uri)
        routes.remove(route)
        plugins, labels = route['plugins'], route['labels']
        assert route['methods'] == [channel['method']]
        gw.assert_private_host(route)
        assert route['upstream']['retries'] == 0 and route['upstream']['scheme'] == 'https'
        assert plugins['response-rewrite'] == {'headers': {'set': {'Cache-Control': 'no-store'}}}
        proposal = route['id'] == 'row-model-propose'
        assert plugins['client-control']['max_body_size'] == (2**21 if proposal else channel['maxRequestBytes'])
        assert not any('grant' in key.lower() for key in labels)
        guards = ''.join(code for phase in ('serverless-pre-function', 'serverless-post-function')
                         for code in plugins[phase]['functions'])
        # Exercise header separation on every generated route before body dispatch.
        forbidden = 'X-OUF-File-Hash' if 'lotHeader' in channel else 'X-OUF-Lake-Receipt'
        with pytest.raises(Denied, match='400'):
            gw.mediate(route, workload(), None, {forbidden: 'ouf.raw-receipt.v2'})
        with pytest.raises(Denied, match='400'):
            gw.mediate(route, workload(), None, {'Content-Type': ['application/json']*2})
        if channel['caller'] == 'mcp+HUMAN':
            schema = plugins['request-validation']['body_schema']
            fields = (schema['oneOf'][0] if 'ouf-csv-scope' in labels else schema)['properties']
            assert fields['CapabilityID']['const'] == channel['scope']
            assert labels['ouf-mcp-workload'] == gw.MCP and 'ouf-delegation-key-env' in labels
            assert ([labels['ouf-original-scope']] if 'ouf-original-scope' in labels else []) == channel.get('alsoRequire', [])
            if 'maxResponseBytes' in channel:
                assert fields['MaxResultBytes']['maximum'] == channel['maxResponseBytes']
        else:
            caller = labels['ouf-caller']
            assert (caller.split('-or-') if '-or-' in caller else caller) == (
                'human' if channel['caller'] == 'HUMAN' else channel['caller'])
            assert plugins['openid-connect']['required_scopes'] == [channel['scope']] == [labels['ouf-capability']]
            if 'maxResponseBytes' in channel:
                assert int(labels['ouf-owner-response-limit']) == channel['maxResponseBytes']
            if 'identityKey' in channel:
                field = 'handoffId' if 'csvOnlyHeader' in channel else channel['identityKey']
                assert 'idempotency-key' in guards and field in guards
            if 'lotHeader' in channel:
                assert channel['lotHeader'] == {'X-OUF-Lake-Receipt': 'ouf.raw-receipt.v2'}
                assert 'ouf.raw-receipt.v2' in guards
            if 'csvOnlyHeader' in channel:
                assert channel['csvOnlyHeader'].lower() in guards
            if 'cookie' in channel:
                assert labels['ouf-xsrf-cookie'] == channel['cookie'] and channel['sameOrigin']
                assert all(channel[k].lower() in guards for k in ('equalHeader', 'denyHeader'))
    assert not routes


def ci_package(root, run_id, *, signed='', v2='', exchange='', batch_v3='', local_key='', codelist_v2='', codelist_v3='',
               meaning_review='', reader_proofs='', lot_bulk='', csv_version='', csv_max_rows='', csv_concurrency='',
               open_data='', open_prefix='', open_stem='', object_url=''):
    """Run the actual packaging step with synthetic Actions variables and no inherited opt-ins."""
    workflow = Path('.github/workflows/ci.yml')
    steps = yaml.safe_load(workflow.read_bytes())['jobs']['config-contract']['steps']
    step, = (s for s in steps if 'tools.gateway_release_bundle' in s.get('run', ''))
    env = dict(os.environ, RUNNER_TEMP=root.as_posix(), GITHUB_RUN_ID=run_id, PYTHON=sys.executable)
    for key, expression in step['env'].items():
        assert expression == '${{ vars.' + key + ' }}'
        env[key] = ''
    settings = {'OUF_GATEWAY_INCLUDE_ROW_MODEL': signed, 'OUF_GATEWAY_INCLUDE_ROW_MODEL_V2': v2,
                'OUF_GATEWAY_INCLUDE_ROW_MODEL_EXCHANGE': exchange,
                'OUF_GATEWAY_INCLUDE_OPEN_DATA_OBJECT_URL': object_url,
                'OUF_GATEWAY_INCLUDE_OPEN_DATA': open_data, 'OUF_GATEWAY_OPEN_DATA_PREFIX': open_prefix,
                'OUF_GATEWAY_OPEN_DATA_FILE_STEM': open_stem,
                'OUF_GATEWAY_INCLUDE_CODELIST_V2': codelist_v2, 'OUF_GATEWAY_INCLUDE_LOT_BULK': lot_bulk,
                'OUF_GATEWAY_INCLUDE_CSV_VERSION': csv_version,
                'OUF_GATEWAY_CSV_MAX_ROWS': csv_max_rows, 'OUF_GATEWAY_CSV_CONCURRENCY': csv_concurrency,
                'OUF_GATEWAY_INCLUDE_CODELIST_V3': codelist_v3,
                'OUF_GATEWAY_CSV_MEANING_REVIEW': meaning_review, 'OUF_GATEWAY_CSV_READER_PROOFS': reader_proofs,
                'OUF_GATEWAY_INCLUDE_ANALYSIS_BATCH_V3': batch_v3, 'OUF_GATEWAY_INCLUDE_CSV_LOCAL_KEY': local_key}
    assert settings.keys() <= step['env'].keys()
    env.update(settings)
    # Git Bash on Windows may not have a python3 alias.
    script = 'python3() { echo "python3 $1 $2" >&2; "$PYTHON" "$@"; }\n' + step['run']
    return subprocess.run([shutil.which('bash'), '-e', '-c', script], env=env, capture_output=True, text=True)


@pytest.mark.parametrize('literal', ['true', 'TRUE', '1'])
def test_ci_open_data(tmp_path, literal):
    result = ci_package(tmp_path, '554', open_data=literal, open_prefix='/public/export', open_stem='table')
    assert result.returncode == 0, result.stderr
    options = json.loads((tmp_path / 'gateway-release-options.json').read_bytes())['options']
    expected = ['--open-data', '--open-data-prefix', '/public/export', '--open-data-file-stem', 'table']
    assert options == ['--include-analysis-batch-start'] + (expected if literal == 'true' else [])
    release = json.loads((tmp_path / 'gateway-release-bundle/bundle.json').read_bytes())
    rows = [r for r in release['resources'] if r['id'] == 'public-open-data']
    assert bool(rows) == (literal == 'true')
    if rows:
        assert rows[0]['body']['uri'] == '/public/export/*'
        assert '/table' in rows[0]['body']['vars'][0][2]


@pytest.mark.parametrize('batch_v3,local_key,v2', [
    ('', '', ''), ('true', '', ''), ('', 'true', 'true'), ('true', 'true', 'true'),
    ('TRUE', '1', 'true'), ('1', 'true ', 'true'),
])
def test_ci_batch_v3_and_csv_local_key(tmp_path, batch_v3, local_key, v2):
    result = ci_package(tmp_path, '754', v2=v2, batch_v3=batch_v3, local_key=local_key)
    assert result.returncode == 0, result.stderr
    assert 'python3 -m tools.gateway_release_bundle' in result.stderr

    options = ['--include-analysis-batch-start']
    expected = dict(include_analysis_batch_start=True)
    if batch_v3 == 'true':
        expected['analysis_batch_contract'] = 'ouf.analysis.batch.installation.v3'
        options.extend(['--analysis-batch-contract', expected['analysis_batch_contract']])
    if v2 == 'true':
        expected['include_row_model_v2'] = True
        options.append('--include-row-model-v2')
    if local_key == 'true':
        expected['csv_local_key'] = True
        options.append('--csv-local-key')
    manifest = json.loads((tmp_path / 'gateway-release-options.json').read_bytes())
    assert manifest['options'] == options
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    gw.generate(tmp_path / 'expected', commit, '.github/workflows/ci.yml', '754', **expected)
    bundle = tmp_path / 'gateway-release-bundle'
    assert {p.name for p in bundle.iterdir()} == {'bundle.json', 'manifest.json', 'SHA256SUMS'}
    for path in bundle.iterdir():
        assert path.read_bytes() == (tmp_path / 'expected' / path.name).read_bytes()

    original = json.loads((bundle / 'bundle.json').read_bytes())
    probe = live.source_bundle_options(original, conversation=True, schema_change=False)
    auxiliary = tmp_path / 'source-release'
    gw.generate(auxiliary, commit, manifest['workflowPath'], manifest['runId'], **probe)
    candidate = json.loads((auxiliary / 'bundle.json').read_bytes())['resources']
    ids = {row['id'] for row in original['resources']}
    from tests.release_bundle_fixture import without_source_pages
    def comparable(rows):
        return [dict(row, body=without_source_pages(row['body'])) if row['id'] == 'trusted-human-onboarding-review'
                else row for row in rows if row['id'] in ids]
    assert comparable(candidate) == comparable(original['resources'])


@pytest.mark.parametrize('literal', ['true', 'TRUE', '1'])
def test_ci_csv_meaning_review_and_reader_proofs(tmp_path, literal):
    enabled = literal == 'true'
    options = dict(meaning_review=literal, reader_proofs=literal)
    result = ci_package(tmp_path, '384', v2='true', exchange='true', codelist_v3='true', **options)
    assert result.returncode == 0, result.stderr
    chosen = json.loads((tmp_path / 'gateway-release-options.json').read_bytes())['options']
    assert [o for o in ('--csv-meaning-review', '--csv-reader-proofs') if o in chosen] == (
        ['--csv-meaning-review', '--csv-reader-proofs'] if enabled else [])
    raw = (tmp_path / 'gateway-release-bundle/bundle.json').read_bytes()
    assert (b'ouf.csv-meaning-offers.v1' in raw) == enabled
    if enabled:
        failed = ci_package(tmp_path / 'missing', '384', **options)
        assert failed.returncode == 2 and '--include-row-model-v2' in failed.stderr


@pytest.mark.parametrize('contract', [live.INSTALLATION_V2, live.INSTALLATION_V3])
def test_apisix_batch_start_without_regeneration(tmp_path, contract):
    args = ('1' * 40, '.github/workflows/ci.yml', '756')
    gw.generate(tmp_path, *args, include_analysis_batch_start=True, analysis_batch_contract=contract,
                include_source_api_conversation=True, include_handoff_outcome_read=True)
    bundle = json.loads((tmp_path / 'bundle.json').read_bytes())
    probe = live.source_bundle_options(bundle, conversation=True, schema_change=False)
    routes = gw.resolve_routes(tmp_path, args, v2=False, exchange=False, overrides=RATE_PROFILE)
    installation = dict(gw.lua.INSTALL, installationId='fixture')

    def token(actor='HUMAN', **claims):
        return dict(human(), ouf_actor_type=actor, **claims)

    def request(method, path, rpc, claims=None, **kwargs):
        if not claims:
            return 401, b''
        if claims['ouf_actor_type'] == 'SERVICE':
            return 403, b''
        plan = rpc['params']['arguments']
        if plan['mode'] == 'INTERACTIVE':
            return 200, b'{}'
        try:
            proof = gw.sign([routes], plan, enabled=False, claims=claims)
        except Denied as exc:
            return int(str(exc)), b''
        return 200, json.dumps(dict(request=rpc, batchStart=proof))

    with patch.object(live, 'time') as clock:
        clock.time.return_value = 1000
        clock.time_ns.return_value = 10**12
        live.check_batch_start_http(request, token, installation, gw.lua.KEY, contract=probe['analysis_batch_contract'])


@pytest.mark.parametrize('v2,batch_v3', [('', ''), ('TRUE', 'true')])
def test_ci_csv_local_key_requires_v2(tmp_path, v2, batch_v3):
    failed = ci_package(tmp_path, '755', signed='true', v2=v2, batch_v3=batch_v3, local_key='true')
    assert failed.returncode == 2 and '--csv-local-key requires --include-row-model-v2' in failed.stderr
    assert 'python3 -m tools.gateway_release_bundle' not in failed.stderr
    assert not list(tmp_path.iterdir())


def test_ci_exchange_requires_v2_and_literal_true(tmp_path):
    failed = ci_package(tmp_path, '750', exchange='true')
    assert failed.returncode == 2 and '--include-row-model-exchange requires --include-row-model-v2' in failed.stderr
    assert not list(tmp_path.iterdir())
    default = ci_package(tmp_path, '751', exchange='TRUE')
    assert default.returncode == 0, default.stderr
    manifest = json.loads((tmp_path / 'gateway-release-options.json').read_bytes())
    assert manifest['options'] == ['--include-analysis-batch-start']


@pytest.mark.parametrize('version', ['v2', 'v3'])
def test_ci_codelist(tmp_path, version):
    flag = '--codelist-' + version
    option = 'codelist_' + version
    failed = ci_package(tmp_path, '359', v2='true', **{option: 'true'})
    assert failed.returncode == 2 and flag + ' requires --include-row-model-exchange' in failed.stderr
    for literal in ('TRUE', 'true'):
        root = tmp_path / ('on' if literal == 'true' else 'off')
        result = ci_package(root, '359', v2='true', exchange='true', **{option: literal})
        assert result.returncode == 0, result.stderr
        options = json.loads((root / 'gateway-release-options.json').read_bytes())['options']
        raw = (root / 'gateway-release-bundle/bundle.json').read_bytes()
        assert (flag in options) == (literal == 'true')
        assert (('ouf.codelist-exchange.' + version).encode() in raw) == (literal == 'true')


def test_ci_exchange_variants(tmp_path):
    workflow = '.github/workflows/ci.yml'
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    private = []
    digests = set()
    for run_id, literal in [('752', 'false'), ('753', 'true')]:
        root = tmp_path / run_id
        result = ci_package(root, run_id, signed=literal, v2='true', exchange='true')
        assert result.returncode == 0, result.stderr
        bundle = root / 'gateway-release-bundle'
        manifest = json.loads((root / 'gateway-release-options.json').read_bytes())
        release = json.loads((bundle / 'manifest.json').read_bytes())
        for key in ('runId', 'sourceCommit', 'workflowPath', 'bundleSha256'):
            assert manifest[key] == release[key]
        digests.add(manifest['bundleSha256'])
        options = ['--include-analysis-batch-start', '--include-row-model-v2', '--include-row-model-exchange']
        if literal == 'true':
            options.append('--include-row-model')
        assert sorted(manifest['options']) == sorted(options)
        routes = gw.resolve_routes(bundle, (commit, workflow, run_id), v2=True, exchange=True)
        assert HISTORIC_READ not in routes and 'row-model-handoff-read' in routes
        endpoint = routes.pop('public-mcp-endpoint')
        hooks = endpoint['plugins']['serverless-post-function']['functions']
        assert [line for hook in hooks for line in hook.splitlines() if 'local ROW_MODEL =' in line] == [
            'local ROW_MODEL = ' + literal]
        assert_channels(routes)
        private.append(routes)
    assert private[0] == private[1]
    assert len(digests) == 2


def handoff_get_routes(routes):
    """Include even broader prefixes and literals anywhere under handoffs/."""
    for route in routes.values():
        if not route.get('status', 1) or 'GET' not in route.get('methods', ['GET']):
            continue
        for uri in route.get('uris') or [route['uri']]:
            if uri.startswith(v2.POINT) or (uri.endswith('*') and v2.POINT.startswith(uri[:-1])):
                yield route['id']
                break


def handoff_matches(routes, host, suffix, method='GET'):
    """Evaluate every candidate before priority. APISIX uri is the decoded path."""
    path = unquote(v2.POINT + suffix)
    matches = []
    for route in routes.values():
        if not route.get('status', 1) or method not in route.get('methods', [method]):
            continue
        patterns = route.get('uris') or [route['uri']]
        if not any(path.startswith(p[:-1]) if p.endswith('*') else path == p for p in patterns):
            continue
        if host not in route.get('hosts', [route.get('host', host)]):
            continue
        for field, op, value in route.get('vars', []):
            if (field, op) == ('uri', '~~'):
                if not re.search(value, path):
                    break
            elif (field, op) == ('host', '~='):
                if host == value:
                    break
            else:
                pytest.fail(f'Unhandled handoff selector {field} {op}')
        else:
            matches.append(route['id'])
    return matches


@pytest.mark.parametrize('signed,dual,exchange,historical', product([False, True], repeat=4))
def test_handoff_read_hosts(tmp_path, signed, dual, exchange, historical):
    args = ('1' * 40, '.github/workflows/ci.yml', '75')
    private = 'row-model-handoff-read'
    internal_host = 'private-host'
    exchange_host = 'exchange.invalid'

    def release(name, v2_enabled, exchange_enabled, *, gate=False):
        root = tmp_path / name
        gw.generate(root, *args, include_analysis_batch_start=True, include_source_api=gate,
                    include_source_api_conversation=gate, include_handoff_outcome_read=historical or gate,
                    include_row_model=signed, include_row_model_v2=v2_enabled,
                    include_row_model_exchange=exchange_enabled)
        return gw.resolve_routes(root, args, v2=v2_enabled, exchange=exchange_enabled,
                                 overrides=RATE_PROFILE if historical or gate else None)

    if exchange and not dual:
        with pytest.raises(ValueError, match='requires --include-row-model-v2'):
            release('candidate', dual, exchange)
        assert not (tmp_path / 'candidate').exists()
        return

    routes = release('candidate', dual, exchange)
    expected_reads = ({HISTORIC_READ} if historical else set()) | ({private} if dual else set())
    assert set(handoff_get_routes(routes)) == expected_reads
    for name in expected_reads:
        assert routes[name]['methods'] == ['GET'] and routes[name]['uri'] == v2.POINT + '*'
        assert 'hosts' not in routes[name]
    api_id = handoff_id('R1')
    valid_api = [api_id, api_id.replace(':', '%3A')]
    legacy = ['legacy-handoff', 'outcomes-1', 'api:', 'api:bad', 'api:' + 'A' * 64, api_id[:-1], api_id + '0']
    for host in (internal_host, 'legacy.invalid', exchange_host):
        for suffix in legacy + valid_api:
            expected = [HISTORIC_READ] if historical else []
            if dual and host == exchange_host:
                expected = [private] if suffix in valid_api else []
            assert handoff_matches(routes, host, suffix) == expected, (host, suffix)
        for suffix in ('', 'outcomes', 'item;ignored', api_id + '/history', 'item%2Fchild'):
            assert handoff_matches(routes, host, suffix) == [], (host, suffix)
        assert handoff_matches(routes, host, api_id, 'POST') == []

    if not dual:
        return
    assert routes[private]['host'] == exchange_host
    # Compare the entire historical policy for every ID, including the gate
    # which adds R2B even when the release did not request it.
    gate = release('gate', True, exchange, gate=True)
    assert set(handoff_get_routes(gate)) == {private, HISTORIC_READ}
    assert gate[private] == routes[private]
    if historical:
        assert gate[HISTORIC_READ] == routes[HISTORIC_READ]
    previous = release('baseline', False, False, gate=not historical)[HISTORIC_READ]
    assert 'host' not in previous and 'hosts' not in previous
    assert v2.without_binding_guard(gate[HISTORIC_READ]) == dict(
        previous, vars=previous['vars'] + [['host', '~=', exchange_host]])
    target = v2.POINT + api_id
    v2.forward((None, routes), 'handoff-read', target=target)
    for options in (dict(mtls=False), dict(certificate='udp')):
        with pytest.raises(Denied, match='403'):
            v2.forward((None, routes), 'handoff-read', target=target, **options)
    with pytest.raises(Denied, match='400'):
        v2.forward((None, routes), 'handoff-read', target=target, headers={'Idempotency-Key': 'idem'})
    with pytest.raises(Denied, match='400'):
        v2.forward((None, routes), 'handoff-read', target=target.replace(':', '%3A'))


def test_handoff_read_coincident_hosts_fail_closed(tmp_path):
    args = ('1' * 40, '.github/workflows/ci.yml', '75')
    gw.generate(tmp_path, *args, include_row_model_v2=True, include_handoff_outcome_read=True)
    routes = gw.resolve_routes(tmp_path, args, v2=True, exchange=False,
                               overrides={**RATE_PROFILE, 'gateway.rowModel.exchangeHost': 'private-host'})
    for suffix in ('legacy-handoff', handoff_id('R1')):
        assert handoff_matches(routes, 'private-host', suffix) == []
        assert handoff_matches(routes, 'legacy.invalid', suffix) == [HISTORIC_READ]


def candidate():
    doc = vectors('ths-api')
    del doc['evidence']['attestations']
    spec = vectors()['preflight']
    assert v2.H(doc) == spec['candidateHash']
    assert v2.H(doc['publication']) == spec['publicationHash']
    assert doc['mapping']['bundleHash'] == spec['bundleHash']
    assert v2.H(doc['evidence']['model']['source']) == spec['profileHash']
    assert v2.H(doc['evidence']) == spec['evidenceHash']
    return doc


def install():
    spec = vectors()['installation']
    doc = candidate()
    doc['evidence']['attestations'] = spec['attestations']
    result = dict(spec['fields'], candidate=doc)
    assert v2.H(result) == spec['bodyHash']
    return result


def event(kind='withdrawals', producer='onboarding'):
    return next(d['body'] for d in vectors('withdrawals')[kind]
                if d['body'].get('producer', 'ONBOARDING') == producer.upper())


def control(profile, action, doc, *, claims=None, headers=None, raw=None, **options):
    route = profile['row-model-' + action]
    labels = route['labels']
    token = dict(workload(), azp=labels['ouf-' + labels['ouf-caller'] + '-workload'],
                 scope=labels['ouf-capability'], tenant_id=doc['tenant'], source_id=doc['sourceId'])
    token.update(claims or {})
    key = doc['eventId']
    raw = raw or json.dumps(doc, indent=2).encode() + b'\n'
    engine = gw.mediate(route, token, doc, {'Idempotency-Key': key, **(headers or {})}, raw=raw, **options)
    assert engine.headers[b'idempotency-key'] == key.encode() and engine.body == raw
    return json.loads(engine.body)


def transmit(profile, recipient, doc, producer='onboarding'):
    kind = 'decisions' if 'producer' in doc else 'withdrawals'
    return control(profile, f'{recipient}-{producer}-{kind}', doc)


VISIBILITY = 'udp-onboarding-visibility'
OPEN_DATA = 'udp-onboarding-open-data'


def test_open_data_vectors(opened):
    data = vectors('open-data')
    assert vectors()['crossChecks']['openData'] == v2.H(data)
    for case in data['cases']:
        assert v2.H(case['body']) == case['bodyHash']
        for field, suffix in [('body', ''), ('lookup', '-lookup')]:
            doc = case[field]
            for claims in ({}, {'source_id': None}):
                assert control(opened, OPEN_DATA + suffix, doc, claims=claims) == doc
            for key in doc:
                with pytest.raises(Denied):
                    control(opened, OPEN_DATA + suffix, doc, raw=gw.wire({k: v for k, v in doc.items() if k != key}))


def test_open_data_rejections(opened):
    doc = vectors('open-data')['cases'][0]['body']
    for key in ('number', 'baseNumber'):
        for value in (1.0, 1.5, '1', -1, 2**53, True):
            with pytest.raises(Denied):
                control(opened, OPEN_DATA, dict(doc, **{key: value}))
        with pytest.raises(Denied):
            control(opened, OPEN_DATA, doc, raw=('{"' + key + '":1,').encode() + gw.wire(doc)[1:])
    rule = doc['rule']
    with pytest.raises(Denied, match='422'):
        control(opened, OPEN_DATA, dict(doc, rule=dict(rule, accepted=[dict(rule['accepted'][0], signal='TAX_CODE')])))
    for patch in (dict(unknown=True), dict(name='catalogo'), dict(title=''), dict(rows={}),
                  dict(columns=[]), dict(columns=rule['columns'] * 2),
                  dict(columns=[dict(rule['columns'][0], header='id')]),
                  dict(person=dict(rule['person'], answer='THINGS')),
                  dict(accepted=[dict(rule['accepted'][0], signal='UNKNOWN')]),
                  dict(rows=[dict(rule['rows'][0], extra=True)])):
        with pytest.raises(Denied):
            control(opened, OPEN_DATA, dict(doc, rule=dict(rule, **patch)))
    for patch in (dict(action='UNKNOWN'), dict(number=0), dict(action='APPROVE'), dict(rule=None),
                  dict(draftHash=doc['baseHash']), dict(action='STOP')):
        with pytest.raises(Denied):
            control(opened, OPEN_DATA, dict(doc, **patch))


def test_families(opened):
    from tests.test_csv_discovery_gateway import service, CSV
    route = opened['row-model-families']
    scope = 'ouf.semantic.row-model.read'
    doc = dict(catalog=CSV['catalog'], generation='test', terms=[f'urn:t:{i:03}' for i in range(512)],
               roots=[f'urn:r:{i:02}' for i in range(32)])
    assert json.loads(service(route, 'onboarding', scope, doc, source=None).body) == doc
    for field in ('terms', 'roots'):
        for items in (doc[field][::-1], ['urn:a'] * 2, ['relative'], doc[field] + ['urn:z']):
            with pytest.raises(Denied):
                service(route, 'onboarding', scope, dict(doc, **{field: items}), source=None)
    with pytest.raises(Denied):
        service(route, 'semantic', scope, doc, source=None)


def test_visibility_vectors(published):
    data = vectors('visibility')
    assert vectors()['crossChecks']['visibility'] == v2.H(data)
    for case in data['cases']:
        assert v2.H(case['body']) == case['bodyHash']
        for field, suffix in [('body', ''), ('lookup', '-lookup')]:
            doc = case[field]
            assert control(published, VISIBILITY + suffix, doc) == doc
            assert control(published, VISIBILITY + suffix, doc, claims={'source_id': None}) == doc
    lookup = data['start']['lookup']
    assert control(published, VISIBILITY + '-lookup', lookup) == lookup
    with pytest.raises(Denied):
        control(published, 'udp-onboarding-withdrawals-lookup', lookup)
    large = deepcopy(data['cases'][0]['ack'])
    large['state']['open']['columns'] = [f'urn:example:{i:0200}' for i in range(200)]
    for suffix in ('', '-lookup'):
        route = published['row-model-' + VISIBILITY + suffix]
        assert route['labels']['ouf-source-profile'] == 'dual'
        assert 4096 < len(gw.wire(large)) <= int(route['labels']['ouf-owner-response-limit'])
        assert route['plugins']['response-rewrite'] == {'headers': {'set': {'Cache-Control': 'no-store'}}}
        assert all(p.get('phase') not in ('body_filter', 'header_filter') for p in route['plugins'].values())


def test_visibility_invalid(published):
    case = vectors('visibility')['cases'][0]
    for field, suffix in [('body', ''), ('lookup', '-lookup')]:
        doc = case[field]
        for missing in doc:
            # Keep the original credentials and idempotency key.
            with pytest.raises(Denied):
                control(published, VISIBILITY + suffix, doc, raw=gw.wire(
                    {k: v for k, v in doc.items() if k != missing}))
    doc = case['body']
    for key, values in [('number', [0, 1.5, '1', 1.0]), ('baseNumber', [-1, 0.5, '0', 0.0]),
                        ('action', ['UNKNOWN'])]:
        for value in values:
            with pytest.raises(Denied):
                control(published, VISIBILITY, dict(doc, **{key: value}))
    for key in ('number', 'baseNumber'):
        with pytest.raises(Denied):
            control(published, VISIBILITY, doc, raw=('{"' + key + '":1,').encode() + gw.wire(doc)[1:])
    with pytest.raises(Denied):
        control(published, VISIBILITY, dict(doc, opened=doc['open']))
    doc = dict(doc, action='OPEN')
    for name in ('open', 'opened'):
        for field in ('columns', 'links'):
            for value in (['a', 'a'], ['b', 'a'], [1], {}):
                bad = dict(doc[name], **{field: value})
                with pytest.raises(Denied):
                    control(published, VISIBILITY, dict(doc, **{name: bad}))


def controls():
    for recipient in ('ingestion', 'udp'):
        for producer in ('onboarding', 'authorization'):
            for kind in (['withdrawals', 'decisions'] if producer == 'onboarding' else ['decisions']):
                yield f'{recipient}-{producer}-{kind}', event(kind, producer)
    yield 'udp-onboarding-install', install()
    yield 'udp-authorization-decision', vectors('lot-control')['resolution']['decisions'][0]['body']


@pytest.mark.parametrize('action,body', [*controls(), (VISIBILITY, vectors('visibility')['cases'][0]['body']),
                                        (OPEN_DATA, vectors('open-data')['cases'][0]['body'])])
@pytest.mark.parametrize('lookup', [False, True])
def test_exchange_isolation(published, opened, action, body, lookup):
    profile = opened if action == OPEN_DATA else published
    doc = body
    if lookup:
        doc = dict(eventId=body['eventId'], tenant=body['tenant'], sourceId=body['sourceId'], bodyHash=v2.H(body))
        if action in (VISIBILITY, OPEN_DATA):
            doc['bundleRef'] = body['bundleRef']
        original = profile['row-model-' + action]
        action += '-lookup'
        target = profile['row-model-' + action]
        assert target['uri'] == original['uri'] + '/lookup'
        for key in ('ouf-caller', 'ouf-capability'):
            assert target['labels'][key] == original['labels'][key]
    route = profile['row-model-' + action]
    limit = route['plugins']['client-control']['max_body_size']
    full = gw.wire(doc).ljust(limit)
    assert control(profile, action, doc, raw=full) == doc
    with pytest.raises(Denied, match='413'):
        control(profile, action, doc, raw=full+b' ')
    for changes in (dict(mtls=False), dict(tls=False), dict(certificate='udp'),
                    dict(uri=route['uri']+'?sourceId=other'), dict(claims=dict(tenant_id='other')),
                    dict(claims=dict(source_id='other')), dict(claims=dict(exp=1000)),
                    dict(claims=dict(azp=gw.MCP)), dict(claims=dict(client_id=gw.MCP)),
                    dict(claims=dict(tenant_id=None)), dict(claims=dict(source_id='')),
                    dict(claims=dict(scope=route['labels']['ouf-capability']+'.extra')),
                    dict(claims=dict(ouf_actor_type='HUMAN')), dict(headers={'Idempotency-Key': gw.uid()}),
                    dict(headers={'Authorization': ['a', 'b']}), dict(headers={'Idempotency-Key': [doc['eventId']]*2}),
                    dict(raw=b'{"sourceId":"spoof",' + full[1:].rstrip())):
        with pytest.raises(Denied):
            control(profile, action, doc, **changes)
    for extra in [dict(unknown=True), dict(version=2), dict(sequence=1.0), dict(authoritySequence=1),
                  dict(sourceSequence=1), dict(sequence=2**53), dict(authorityVersion=2**53),
                  dict(operation='wrong'), dict(producer='wrong'), dict(freshUntil='invalid')]:
        with pytest.raises(Denied):
            control(profile, action, dict(doc, **extra))


@pytest.mark.parametrize('owner', ['onboarding', 'authorization'])
def test_ingestion_decision(profiles, owner):
    check = vectors('withdrawals')['ingestionCheck']
    route = profiles[-1]['row-model-' + owner + '-ingestion-decision']
    labels = route['labels']
    answer, = (a for a in check['answers'] if a['producer'] == owner.upper())
    assert answer['grantHash'] == v2.H(check['grant'])
    token = dict(workload(), tenant_id=answer['scope']['tenant'], source_id=answer['scope']['sourceId'],
                 azp=labels['ouf-ingestion-workload'], scope=labels['ouf-capability'])
    uri = route['uri'] + '?scopeHash=' + check['scopeHash']
    assert not gw.mediate(route, token, None, {}, uri=uri).body
    for bad in [uri[:-1], uri+'f', uri+'&scopeHash='+check['scopeHash'], uri+'&x=1', uri[:-1]+'G']:
        with pytest.raises(Denied):
            gw.mediate(route, token, None, {}, uri=bad)
    for change in (dict(azp=labels['ouf-udp-workload']), dict(source_id=''), dict(scope='other')):
        with pytest.raises(Denied):
            gw.mediate(route, dict(token, **change), None, {}, uri=uri)


def test_queries_and_recursion(profiles):
    route = profiles[-1]['row-model-handoff-outcomes']
    q = v2.request('handoff-outcomes')['query']
    query = v2.urlencode(q)
    labels = route['labels']
    token = dict(workload(), azp=labels['ouf-ingestion-workload'], scope=labels['ouf-capability'], source_id=q['sourceId'])
    with pytest.raises(Denied):
        gw.mediate(route, dict(token, source_id='wrong'), None, {}, uri=route['uri'] + '?' + query)
    for bad in [query+'&', query.replace('after=0', 'after=00'), query.replace('after', '%61fter'),
                query.replace('after=0', 'after=9223372036854775808'), query.replace('&', '&&', 1),
                query+'&sourceId=other', query.replace('sourceId=', 'sourceId=x%26sourceId%3d')]:
        with pytest.raises(Denied):
            gw.mediate(route, token, None, {}, uri=route['uri'] + '?' + bad)
    with pytest.raises(Denied):
        gw.delegated((None, profiles[-1]), 'propose', dict(v2.vector('intento')['propose'],
                     Arguments=dict(CapabilityID='ouf.source.api.prepare')), scope=v2.RIGHTS)


def test_public_status_backend():
    from tools.compile_config import compile_config
    routes = compile_config(Path(__file__).resolve().parents[1] / 'ouf-config')['routes']
    selected = [r for r in routes if r['id'] in ('mcp-system-status', 'api-system-status')]
    assert len(selected) == 2
    for route in selected:
        assert route['plugins']['proxy-rewrite']['uri'] == '/api/internal/v1/mcp/operations/status'
        assert route['x-ouf-policy']['requiredScope'] == 'operations.status.read'


def test_zip_and_separate_listener(tmp_path):
    directory = tmp_path / 'bundle'
    gw.generate(directory, '1' * 40, '.github/workflows/ci.yml', '11',
                include_row_model=True, include_row_model_v2=True, include_row_model_exchange=True)
    with ZipFile(tmp_path / 'candidate.zip', 'w') as archive:
        for path in directory.iterdir():
            archive.write(path, path.name)
    with ZipFile(tmp_path / 'candidate.zip') as archive:
        assert set(archive.namelist()) == {'bundle.json', 'manifest.json', 'SHA256SUMS'}
        for line in archive.read('SHA256SUMS').decode().splitlines():
            digest, name = line.split()
            assert gw.digest(archive.read(name)) == digest
        assert json.loads(archive.read('manifest.json'))['bundleSha256'] == gw.digest(archive.read('bundle.json'))
        assert gw.BASE.encode() not in archive.read('bundle.json')


def test_response_boundary_and_unchanged_intent(profiles):
    dual = (None, profiles[3])
    intent = v2.vector('intento')
    model = v2.vector('esempi/attesa')
    sent = gw.delegated(dual, 'propose', intent['propose'], tenant=model['tenant'])
    lookup = gw.delegated(dual, 'reconcile', intent['reconcile'], tenant=model['tenant'], scope=v2.RIGHTS)
    assert lookup['requestHash'] == v2.H(['PROPOSE', sent])
    args = dict(contract=model['contract'], unitProfileRef=model['source']['unitProfileRef'], view='ROW_MODEL',
                **{k: sent[k] for k in ('analysisId', 'batchId', 'practiceRef')})
    limit = 1 << 20
    with pytest.raises(Denied):
        gw.delegated(dual, 'read', args, result_limit=limit+1)
    for bound in (limit-1, limit):
        assert gw.delegated(dual, 'read', args, result_limit=bound) == args


class Receiver:
    """One synthetic owner. Reopen SQLite each call to model loss of all volatile state."""
    def __init__(self, path):
        self.path = path
        with sqlite3.connect(path) as db:
            db.execute('create table if not exists effects(id text primary key, hash text, receipt text, '
                       'scope text, seq integer, version integer, bundle text, tenant text, source text, '
                       'unique(scope,seq))')
        db.close()

    def lookup(self, query):
        db = sqlite3.connect(self.path)
        try:
            row = db.execute('select hash,receipt,tenant,source from effects where id=?',
                             (query['eventId'],)).fetchone()
        finally:
            db.close()
        if row and row[2:] != (query['tenant'], query['sourceId']):
            raise PermissionError
        if row and row[0] != query['bodyHash']:
            raise ValueError('conflict')
        common = dict(eventId=query['eventId'], bodyHash=query['bodyHash'])
        return dict(common, receiptRef=row[1], duplicate=True) if row else dict(common, status='ABSENT')

    def accept(self, doc, *, now='2026-01-02T00:01:00Z', fault=None, authorized=True):
        if not authorized or doc['effectiveAt'] > now or (doc.get('allowed') and now >= doc['freshUntil']):
            raise PermissionError
        event_id, digest = doc['eventId'], v2.H(doc)
        authority = doc.get('producer')
        scope = v2.H([doc['tenant'], doc['sourceId'], authority, doc.get('scope')])
        seq = doc['sequence']
        version = doc.get('authorityVersion')
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute('begin immediate')
                prior = db.execute('select hash,receipt from effects where id=?', (event_id,)).fetchone()
                if prior:
                    if prior[0] != digest:
                        raise ValueError('conflict')
                    receipt = prior[1]
                else:
                    last = db.execute('select seq,version from effects where scope=? order by seq desc limit 1',
                                      (scope,)).fetchone() or (0, 0)
                    if seq != last[0]+1 or (authority and version <= last[1]):
                        raise PermissionError
                    receipt = gw.uid()
                    db.execute('insert into effects values(?,?,?,?,?,?,?,?,?)',
                               (event_id, digest, receipt, scope, seq, version, doc['bundleRef'],
                                doc['tenant'], doc['sourceId']))
                    if fault == 'before':
                        raise ConnectionError
            if fault == 'after':
                raise TimeoutError
            return dict(eventId=event_id, bodyHash=digest, receiptRef=receipt, duplicate=bool(prior))
        finally:
            db.close()


@pytest.mark.parametrize('recipient', ['ingestion', 'udp'])
def test_withdrawal_ack_and_order(profiles, tmp_path, recipient):
    def send(doc):
        return transmit(profiles[-1], recipient, doc)

    path = tmp_path / recipient
    owner = Receiver(path)
    first_case, second_case = vectors('withdrawals')['withdrawals']
    first, second = first_case['body'], second_case['body']

    def reconcile():
        query = control(profiles[-1], recipient + '-onboarding-withdrawals-lookup', first_case['lookup'])
        return Receiver(path).lookup(query)

    with pytest.raises(PermissionError):
        owner.accept(send(second))
    with pytest.raises(ConnectionError):
        owner.accept(send(first), fault='before')
    assert reconcile() == first_case['absent']
    with pytest.raises(TimeoutError):
        Receiver(path).accept(send(first), fault='after')
    owner = Receiver(path)
    ack = reconcile()
    assert ack['duplicate'] and ack['eventId'] == first['eventId'] and ack['bodyHash'] == v2.H(first)
    expected = first_case['acks']['UDP' if recipient == 'udp' else 'INGESTION_RUNTIME']
    assert dict(ack, receiptRef=expected['receiptRef'], duplicate=False) == expected
    assert owner.accept(send(first)) == ack
    with pytest.raises(ValueError, match='conflict'):
        owner.accept(send(dict(first, bundleRef='fixture:other')))
    assert not owner.accept(send(second))['duplicate']
    with pytest.raises(PermissionError):
        owner.accept(send(dict(first, eventId=gw.uid())))
    with pytest.raises(PermissionError):
        owner.accept(send(first), authorized=False)
    with sqlite3.connect(path) as db:
        assert db.execute('select count(*) from effects').fetchone() == (2,)
    db.close()


def test_independent_delivery_after_udp_timeout(profiles, tmp_path):
    profile = profiles[-1]
    case = vectors('withdrawals')['withdrawals'][0]
    ingestion = Receiver(tmp_path / 'ingestion')
    ack_i = ingestion.accept(transmit(profile, 'ingestion', case['body']))
    assert not ack_i['duplicate']
    with pytest.raises(TimeoutError):
        Receiver(tmp_path / 'udp').accept(transmit(profile, 'udp', case['body']), fault='after')
    udp = Receiver(tmp_path / 'udp')
    lookup = 'udp-onboarding-withdrawals-lookup'
    query = control(profile, lookup, case['lookup'])
    ack_u = udp.lookup(query)
    assert ack_u['duplicate'] and ack_u['receiptRef'] != ack_i['receiptRef']
    assert ack_u['bodyHash'] == ack_i['bodyHash'] == case['bodyHash']
    with pytest.raises(ValueError, match='conflict'):
        udp.lookup(control(profile, lookup, dict(query, bodyHash=v2.H('other'))))
    for selector in ('tenant', 'sourceId'):
        with pytest.raises(PermissionError):
            udp.lookup(control(profile, lookup, dict(query, **{selector: 'other'})))


@pytest.mark.parametrize('recipient', ['ingestion', 'udp'])
def test_independent_authorities(profiles, tmp_path, recipient):
    receiver = Receiver(tmp_path / recipient)
    cases = vectors('withdrawals')['decisions']
    for case in cases[:3]:
        doc = case['body']
        producer = doc['producer'].lower()

        def deliver(d, now='2026-01-01T22:15:00Z'):
            return receiver.accept(transmit(profiles[-1], recipient, d, producer), now=now)

        assert not deliver(doc)['duplicate']
        for seq, version in [(3, 8), (2, doc['authorityVersion']), (1, 8)]:
            with pytest.raises(PermissionError):
                deliver(dict(doc, eventId=gw.uid(), sequence=seq, authorityVersion=version))
        with pytest.raises(PermissionError):
            deliver(doc, doc['freshUntil'])
    veto = cases[3]['body']
    assert not veto['allowed']
    assert not receiver.accept(transmit(profiles[-1], recipient, veto, 'authorization'))['duplicate']
    prior = cases[1]
    result = receiver.lookup(control(profiles[-1], recipient + '-authorization-decisions-lookup', prior['lookup']))
    assert result['duplicate'] and result['bodyHash'] == prior['bodyHash']


@pytest.fixture
def raw_upload(profiles):
    route = profiles[-1][RAW_ID]
    raw = vectors('lot-control')['raw']
    doc, headers = raw['request'], raw['headers']
    assert v2.H(doc) == raw['requestHash']
    token = dict(workload(), tenant_id=event()['tenant'], source_id=doc['sourceId'], scope='datalake.write',
                 acr='1', azp=route['labels']['ouf-ingestion-workload'])

    def upload(body=doc, h=headers, claims=token, **options):
        engine = gw.mediate(route, claims, body, h, **options)
        assert engine.headers[b'idempotency-key'] == body['idempotencyKey'].encode()
        assert engine.headers[b'x-ouf-tenant-id'].decode() == token['tenant_id']
        return engine.headers.get(b'x-ouf-lake-receipt')

    return raw, token, upload


@pytest.mark.parametrize('object_id', ['sha256:example', 'sha256:' + '7' * 64])
def test_raw_api_object_id_is_opaque(raw_upload, object_id):
    raw, token, upload = raw_upload
    body = dict(raw['request'], sourceObjectId=object_id)
    assert object_id != 'sha256:' + body['idempotencyKey'][4:]
    assert upload(body) == b'ouf.raw-receipt.v2'
    assert upload(body, h={**raw['headers'], 'X-OUF-Source-Mode': 'CSV'}) == b'ouf.raw-receipt.v2'
    assert upload(dict(body, idempotencyKey='opaque'), h={'Idempotency-Key': 'opaque'}) is None


def test_raw_receipt_transport(raw_upload):
    raw, token, upload = raw_upload
    doc, headers = raw['request'], raw['headers']
    assert upload() == b'ouf.raw-receipt.v2'
    with pytest.raises(Denied):
        upload(h={'Idempotency-Key': doc['idempotencyKey']})
    for changes in (dict(azp='other'), dict(scope='other'), dict(client_id='wrong'), dict(source_id='other'),
                    dict(source_id=''), dict(ouf_actor_type='HUMAN')):
        with pytest.raises(Denied):
            upload(claims=dict(token, **changes))
    for extra in ({'Idempotency-Key': 'other'}, {'X-OUF-Lake-Receipt': 'unsupported'},
                  {'X-OUF-Lake-Receipt': ['ouf.raw-receipt.v2']*2}, {'X-OUF-File-Hash': doc['contentHash']}):
        with pytest.raises(Denied):
            upload(h={**headers, **extra})
    for change in (dict(zone='other'), dict(unknown=True)):
        with pytest.raises(Denied):
            upload(body=dict(doc, **change))
    for key in ('opaque', 'raw:short', 'raw:' + 'a' * 63, 'raw:' + 'g' * 64):
        with pytest.raises(Denied, match='400'):
            upload(dict(doc, idempotencyKey=key), h={**headers, 'Idempotency-Key': key})
    # Fill the encoded JSON envelope, not the decoded RAW object.
    limit = 10 * 1024 * 1024
    capacity = (limit - len(gw.wire(dict(doc, contentBase64='')))) // 4 * 3
    content = b'x' * capacity
    big = dict(doc, contentBase64=base64.b64encode(content).decode(), contentHash='sha256:' + gw.digest(content))
    encoded = gw.wire(big).ljust(limit)
    assert upload(big, raw=encoded) == b'ouf.raw-receipt.v2'
    with pytest.raises(Denied, match='413'):
        upload(big, raw=encoded + b' ')
    proof = raw['packProof']
    pack = base64.b64decode(proof['packBase64'])
    assert len(pack) == proof['packSize'] and 'sha256:' + gw.digest(pack) == proof['packHash']
    segment = pack[proof['offset']:proof['offset'] + proof['length']]
    assert segment == base64.b64decode(doc['contentBase64']) and len(segment) == proof['length']
    assert 'sha256:' + gw.digest(segment) == proof['segmentHash'] == doc['contentHash']
    for state in ('VERIFIED', 'COMPACTED'):
        assert raw[state.lower()] == dict(raw['withoutHeader'], typeCode=doc['typeCode'], state=state)


def test_lot_headers_and_conclusions(profiles):
    profile = (None, profiles[-1])
    lot = vectors('lot-control')
    handoff = lot['handoff']
    doc, headers = handoff['body'], handoff['headers']
    assert v2.H(doc) == handoff['bodyHash']
    full = gw.wire(doc).ljust(2 << 20)
    assert v2.forward(profile, 'lot-handoffs', doc, headers=headers, raw=full).body == full
    with pytest.raises(Denied, match='413'):
        v2.forward(profile, 'lot-handoffs', doc, headers=headers, raw=full+b' ')
    for extra in (lot['csvHeaders'], {'Idempotency-Key': 'wrong'}, {'X-OUF-Lake-Receipt': 'ouf.raw-receipt.v2'}):
        with pytest.raises(Denied):
            v2.forward(profile, 'lot-handoffs', doc, headers={**headers, **extra})
    csv = lot['csvRows'][0]
    payload = dict(lotOccurrence=csv['lotOccurrence'], handoffId=gw.uid(), sourceIdentity=dict(
        sourceId=csv['lot']['scope']['sourceId'], sourceObjectId=csv['sourceObjectId']))
    csv_doc = dict(doc, lot=csv['lot'], payload=payload, item=dict(doc['item'], handoffId=payload['handoffId'],
                   sourceObjectId=csv['sourceObjectId'], payloadHash=v2.H(payload)))
    csv_headers = dict(lot['csvHeaders'], **{'Idempotency-Key': 'handoff:' + csv['sourceObjectId'][7:]})
    claims = dict(source_id=csv['lot']['scope']['sourceId'])
    forwarded = v2.forward(profile, 'lot-handoffs', csv_doc, headers=csv_headers, claims=claims)
    assert forwarded.headers[b'x-ouf-file-hash'].decode() == 'sha256:' + gw.digest(lot['csvUtf8'].encode())
    for bad in (None, 'bad', [lot['asset']['fileHash']]*2):
        with pytest.raises(Denied):
            v2.forward(profile, 'lot-handoffs', csv_doc, claims=claims, headers={**csv_headers, 'X-OUF-File-Hash': bad})
    for key in ('handoff:' + '0'*64, payload['handoffId']):
        with pytest.raises(Denied):
            v2.forward(profile, 'lot-handoffs', csv_doc, claims=claims, headers={**csv_headers, 'Idempotency-Key': key})
    outcome = lot['outcomeExchange']['body']
    for action in ('udp-lot-outcomes', 'onboarding-lot-outcomes'):
        sent = v2.forward(profile, action, outcome)
        assert sent.headers[b'idempotency-key'].decode() == outcome['outcomeHash']
        with pytest.raises(Denied):
            v2.forward(profile, action, outcome, headers={'Idempotency-Key': 'wrong'})
    cases = lot['resolution']['decisions']
    for case in cases:
        command = control(profiles[-1], 'udp-authorization-decision', case['body'])
        assert case['audit']['evidence_hash'] == v2.H({k: v for k, v in command.items() if k != 'eventId'})
        assert case['ack']['bodyHash'] == v2.H(command)
        with pytest.raises(Denied):
            control(profiles[-1], 'udp-authorization-decisions', command)
    for branch in lot['resolution']['branches']:
        response = branch['response']
        v2.forward(profile, 'handoff-read', target=v2.POINT + response['handoff_id'])
        assert response['conclusions'] == [cases[i]['entry'] for i in branch['after']]
        assert sum(cases[i]['terminal'] for i in branch['after']) == int(branch['terminal'])


def test_closed_preflight(profiles):
    for action in ['udp-mapping-compatibility', 'ingestion-mapping-compatibility']:
        body = candidate()
        v2.forward((None, profiles[-1]), action, body)
        for part in ('publication.source', 'publication.extractionProfile', 'mapping.scope',
                     'evidence.scope', 'evidence.model.source'):
            changed = deepcopy(body)
            target = changed
            for key in part.split('.'):
                target = target[key]
            target['sourceId'] = 'other'
            with pytest.raises(Denied):
                v2.forward((None, profiles[-1]), action, changed)
        for field in ('version', 'configurationHash'):
            changed = deepcopy(body)
            del changed['evidence']['thsApproval'][field]
            with pytest.raises(Denied):
                v2.forward((None, profiles[-1]), action, changed)
        for bad in [vectors('ths-api'), dict(body, extra=True), dict(body, evidence=dict(body['evidence'], approved=True)),
                    dict(body, evidence=dict(body['evidence'], thsProof={})),
                    dict(body, mapping=dict(body['mapping'], contract='ouf.mapping-bundle.v2')),
                    dict(body, evidence={k: v for k, v in body['evidence'].items() if k != 'nativeDecision'})]:
            with pytest.raises(Denied):
                v2.forward((None, profiles[-1]), action, bad)


def test_install_proofs_and_csv_ths(profiles):
    profile = profiles[-1]
    command = install()
    proofs = command['candidate']['evidence']['attestations']
    for invalid in ([], proofs[:1], [proofs[0]] * 2, [proofs[0], dict(proofs[1], compatible=False)],
                    [proofs[0], dict(proofs[1], configRevision=42)]):
        changed = deepcopy(command)
        changed['candidate']['evidence']['attestations'] = invalid
        with pytest.raises(Denied):
            control(profile, 'udp-onboarding-install', changed)
    with pytest.raises(Denied):
        control(profile, 'udp-onboarding-install', dict(command, asset=vectors('lot-control')['asset']))
    # Synthetic CSV shape only. No native file proof or installation.
    doc = candidate()
    doc['mapping']['source']['mode'] = doc['evidence']['model']['source']['mode'] = 'CSV'
    approval = doc['evidence']['thsApproval']
    native = doc['evidence']['nativeDecision']
    approval.update({field: native[field] for field in ('decisionId', 'configurationHash')})
    del approval['version']
    # Contract vector for convention 20. The legacy producer lacks this proof.
    asset = vectors('lot-control')['asset']
    doc['asset'] = dict(asset, rowGroups=[row['lotOccurrence']['group'] for row in vectors('lot-control')['csvRows']])
    source = doc['evidence']['model']['source']
    source.update(unitProfileRef=asset['unitProfileRef'], observed=dict(
        fileHash=asset['fileHash'], rowCount=len(asset['rowHashes'])))
    doc['mapping']['source']['unitProfileRef'] = asset['unitProfileRef']
    for action in ('udp-mapping-compatibility', 'ingestion-mapping-compatibility'):
        v2.forward((None, profile), action, doc)
        for bad in (None, asset, dict(doc['asset'], rowGroups=[])):
            changed = deepcopy(doc)
            if bad is None:
                del changed['asset']
            else:
                changed['asset'] = bad
            with pytest.raises(Denied):
                v2.forward((None, profile), action, changed)
        for changes in (dict(version=1), dict(decisionId=gw.uid()), dict(configurationHash=v2.H('other'))):
            changed = deepcopy(doc)
            changed['evidence']['thsApproval'].update(changes)
            with pytest.raises(Denied):
                v2.forward((None, profile), action, changed)
    doc['evidence']['attestations'] = proofs
    command['candidate'] = doc
    with pytest.raises(Denied):
        control(profile, 'udp-onboarding-install', command)
    control(profile, 'udp-onboarding-install', dict(command, asset=doc['asset']))
    with pytest.raises(Denied):
        control(profile, 'udp-onboarding-install', dict(command, asset=dict(doc['asset'], rowGroups=['other']*2)))


def test_decision_shape_and_opaque_lookup(profiles):
    profile = profiles[-1]
    token = profile['row-model-udp-authorization-decisions']['labels']['ouf-authorization-workload']
    doc = event('decisions', 'authorization')
    action = 'udp-authorization-decisions'
    control(profile, action, doc, claims=dict(azp=None, client_id=token))
    for changes in (dict(scope='PUBLISH:' + doc['bundleRef']), dict(operation='PUBLISH'),
                    dict(scope='["MAPPING_READ","wrong","reader"]'), dict(authorityVersion=1.0),
                    dict(sequence=0), dict(withdrawalHead=-1), dict(version=1), dict(allowed='true')):
        with pytest.raises(Denied):
            control(profile, action, dict(doc, **changes))
    with pytest.raises(Denied):
        control(profile, 'udp-authorization-decision', doc)
    lookup = vectors('withdrawals')['decisions'][1]['lookup']
    assert lookup['bodyHash'] == v2.H(doc)
    for name in ('ingestion', 'udp'):
        query = control(profile, name + '-authorization-decisions-lookup', lookup)
        assert query == lookup


def test_no_implicit_grant_or_shared_pin(profiles):
    profile = profiles[-1]
    doc = event()
    key = 'row-model-ingestion-onboarding-withdrawals'
    route = profile[key]
    labels = route['labels']
    token = dict(workload(), tenant_id=doc['tenant'], source_id=doc['sourceId'],
                 azp=labels['ouf-onboarding-workload'])
    headers = {'Idempotency-Key': doc['eventId']}
    with pytest.raises(Denied, match='403'):
        gw.mediate(route, token, doc, {**headers, 'X-OUF-Granted-Scopes': labels['ouf-capability']})
    token['scope'] = labels['ouf-capability']
    for suffix in ('workload', 'cert'):
        changed = deepcopy(route)
        changed['labels']['ouf-authorization-' + suffix] = labels['ouf-onboarding-' + suffix]
        with pytest.raises(Denied, match='503'):
            gw.mediate(changed, token, doc, headers)


def test_mock_schema_39():
    examples = vectors()['mockSchema']['examples']
    assert examples[0]['nativeHash'] == examples[1]['nativeHash']
    assert examples[0]['fieldsSha256'] == examples[1]['fieldsSha256']
    assert examples[0]['projectionHash'] != examples[1]['projectionHash']
    root = Path(os.environ.get('OUF_ROW_MODEL_SCHEMA_DIR', Path(__file__).parent / 'fixtures'))
    if 'OUF_ROW_MODEL_SCHEMA_DIR' not in os.environ and not (root / 'schema-v5.json').exists():
        pytest.skip('39 requires the two pinned SCHEMA exports')
    fixture = source.CustodyConversation()
    fixture.setUp()
    fixture.config.credential_present.return_value = True
    for sample in examples:
        path = root / Path(sample['file']).name
        doc = gw.V1['read'](path)
        assert v2.H(doc) == sample['bodyHash']
        raw = path.read_bytes()
        assert doc['fieldsSha256'] == sample['fieldsSha256']
        collection = doc['collection']
        fixture.entry['collections'] = [collection]
        fixture.entry['limits']['maxPageBytes'] = 1 << 20
        fixture.config.registry.return_value = source.load_registry(fixture.entry)
        args = dict(bindingRef=fixture.ref, parameters=dict(resource='SCHEMA', collection=collection),
                    correlationId=gw.uid())
        body, headers = fixture.service_request(adapter.FETCH_PATH, args)
        response = adapter.Upstream(200, {'Content-Type': ['application/json'],
                                           'X-Schema-Version': [doc['schemaVersion']]}, raw)
        with patch.object(adapter, 'exchange', return_value=response) as upstream:
            result = adapter.dispatch(fixture.config, 'POST', adapter.FETCH_PATH, headers, body,
                                         limiter=Mock(admit=lambda _: nullcontext()), now=source.NOW)
            assert result.body == raw and upstream.call_count == 1
    fixture.config.publication.assert_not_called()


def test_no_read_on_revoked_resume(profiles):
    # The synthetic owner records reads only after current authorization.
    profile = (None, profiles[-1])
    doc = v2.request('handoff-outcomes')
    granted = {'ingestion'}
    reads = []

    def resume():
        received = v2.forward(profile, 'handoff-outcomes', **doc)
        if 'ingestion' not in granted:
            raise PermissionError
        reads.append(received.body)

    resume()
    granted.clear()
    with pytest.raises(PermissionError):
        resume()
    assert reads == [b'']


def test_schema_metadata_only(profiles):
    original = gw.V1['read'](gw.CONTRACT / 'esempi/no-osservazione.json')
    for profile in profiles[2:]:
        for model in [original, dict(gw.MODELS[0], unknown=True),
                      dict(gw.MODELS[0], source=dict(gw.MODELS[0]['source'], observed={})),
                      dict(gw.MODELS[0], source=dict(gw.MODELS[0]['source'], projection=dict(records=[])))]:
            doc = dict(practiceRef=gw.uid(), analysisId=model['analysisId'], expectedVersion=1,
                       basis={key: value for key, value in model.items() if key != 'result'})
            with pytest.raises(Denied):
                gw.service((None, profile), 'assess', doc)


def test_external_issuer_and_separate_hosts(tmp_path_factory):
    owners = ['ouf-onboarding', 'ouf-semantic-registry', 'ouf-ingestion-runtime', 'ouf-udp-object-resolution']
    issuer = 'https://identity.invalid/realms/synthetic'
    discovery = 'https://discovery.invalid/synthetic/openid-configuration'
    bindings = {name: (name + '.invalid', 31000+i) for i, name in enumerate(owners)}
    overrides = {'gateway.issuerUrl': issuer, 'caddy.oidcDiscoveryUrl': discovery,
                 'gateway.sourceApi.internalHost': 'mediation.invalid',
                 'gateway.rowModel.exchangeHost': 'exchange-alt.invalid',
                 'gateway.rowModel.semanticOriginUrl': 'https://trusted-alt.invalid:9999',
                 **{'services.bindings.'+k: h for k, (h, _) in bindings.items()},
                 **{'services.ports.'+k: p for k, (_, p) in bindings.items()}}
    routes = gw.release_routes(tmp_path_factory, False, False, v2=True, batch=False, exchange=True,
                               overrides=overrides)
    seen = set()
    for name, route in routes.items():
        if not name.startswith('row-model-') and name != RAW_ID:
            continue
        config = route['plugins']['openid-connect']
        assert config['claim_validator']['issuer']['valid_issuers'] == [issuer]
        assert config['discovery'] == discovery
        gw.assert_private_host(route, 'mediation.invalid', 'exchange-alt.invalid')
        node, = route['upstream']['nodes']
        assert route['upstream']['upstream_host'] == node['host']
        seen.add((node['host'], node['port']))
    assert seen == set(bindings.values())
    assert routes['row-model-catalog-changed-retry']['desc'] == 'https://trusted-alt.invalid:9999'


def test_ci_object_url(tmp_path):
    result = ci_package(tmp_path, '1243', open_data='true', object_url='true')
    assert result.returncode == 0, result.stderr
    options = json.loads((tmp_path / 'gateway-release-options.json').read_bytes())['options']
    assert '--open-data-object-url' in options
    release = json.loads((tmp_path / 'gateway-release-bundle/bundle.json').read_bytes())
    public = next(r['body'] for r in release['resources'] if r['id'] == 'public-open-data')
    assert '/oggetti/' in public['vars'][0][2]
