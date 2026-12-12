"""Offline qualification. Production bundle, Lua and listener with synthetic peers."""
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
from zipfile import ZipFile

import pytest

from tests import test_row_model_gateway as gw, test_row_model_v2_gateway as v2
from tests.test_execute_delegation import Denied, Engine, human, workload
from tools.analysis_batch_store import BatchMandateAudit
from tools.mcp_dispatch_contract import MANIFEST
from tools.release_family_row_model import exchange_resources


@pytest.fixture(scope='module', autouse=True)
def pins():
    hashes = v2.vector('impronte')
    assert len(hashes) == 51
    assert hashes == {p.relative_to(v2.ROOT).as_posix(): v2.H(gw.V1['read'](p))
                      for p in v2.ROOT.rglob('*.json') if p.name != 'impronte.json'}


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
    assert all(dual[k] == off[k] for k in off)
    for profile, count, key in zip(profiles, [0, 0, 7, 24, 30], [False, True, True, False, True]):
        rows = [r for k, r in profile.items() if k.startswith('row-model-')]
        assert len(rows) == count
        endpoint = profile['public-mcp-endpoint']
        assert ('ouf-analysis-start-key-env' in endpoint['labels']) == key
        oidc = endpoint['plugins']['openid-connect']
        assert oidc['unauth_action'] == 'deny' and oidc['required_scopes'] == ['mcp.connect']
        engine = Engine(human(), body=dict(method='tools/call', params=dict(name='ouf.system.status', arguments={})))
        del engine.headers[b'authorization']
        engine.lua.globals()[b'ngx'][b'var'][b'http_authorization'] = None
        with pytest.raises(Denied, match='401'):
            gw.execute(engine, endpoint, ('serverless-post-function',))
        for r in rows:
            assert r['host'] == 'private-host' and r['labels']['ouf-exposure'] == 'internal'
            assert not any(x in r['uri'].lower() for x in ('/items', '/runs', '/mcp'))
            assert r['upstream']['scheme'] == 'https' and r['upstream']['retries'] == 0
            assert r['upstream']['upstream_host'] != r['host']
    assert batch['r4a-udp-runtime-lake-write'] == staged['r4a-udp-runtime-lake-write']
    assert signed['public-mcp-endpoint'] == staged['public-mcp-endpoint']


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
            claims = dict(workload(), tenant_id=model['tenant'], scope=labels['ouf-capability'],
                          azp=labels['ouf-' + labels['ouf-caller'] + '-workload'])
            raw = json.dumps(doc, ensure_ascii=False, indent=2).encode() + b'\n'
            if version == 2 and profile is profiles[2]:
                with pytest.raises(Denied):
                    gw.mediate(route, claims, doc, {}, raw=raw)
            else:
                assert gw.mediate(route, claims, doc, {}, raw=raw).body == raw


def vectors():
    data = gw.V1['read'](Path(__file__).parent / 'fixtures' / 'row-model-exchange.json')
    assert v2.H(data) == 'sha256:82ab2d2cfbd1cb4e1ad8f57e67c1a3da7e609f3ab12efc46d2e4493a798eb2b5'
    return data


def event(kind='withdrawals', producer='onboarding'):
    return next(d for d in vectors()[kind] if d.get('authority', 'onboarding') == producer)


def transmit(profile, recipient, doc, producer='onboarding', *, claims=None, headers=None, raw=None, **options):
    kind = 'decisions' if 'authority' in doc else 'withdrawals'
    route = profile[f'row-model-{recipient}-{producer}-{kind}']
    assert route['uri'] == f'/api/internal/v1/{recipient}/row-model/{producer}/{kind}'
    scope = f'ouf.{recipient}.{producer}.{kind}.write'
    assert route['plugins']['openid-connect']['required_scopes'] == [scope]
    token = dict(workload(), azp=route['labels']['ouf-' + producer + '-workload'], scope=scope,
                 tenant_id=doc['tenant'], source_id=doc['sourceId'])
    token.update(claims or {})
    key = doc['eventId']
    raw = raw or json.dumps(doc, indent=2).encode() + b'\n'
    engine = gw.mediate(route, token, doc, {'Idempotency-Key': key, **(headers or {})}, raw=raw, **options)
    assert engine.headers[b'idempotency-key'] == key.encode() and engine.body == raw
    return json.loads(engine.body)


@pytest.mark.parametrize('action', [name for name, _, _ in exchange_resources()])
def test_exchange_isolation(profiles, action):
    recipient, producer, kind = action.split('-')
    doc = event(kind, producer)
    profile = profiles[-1]
    other = 'authorization' if producer == 'onboarding' else 'onboarding'
    route = profile['row-model-' + action]
    full = gw.wire(doc).ljust(65536)
    assert transmit(profile, recipient, doc, producer, raw=full) == doc
    for changes in (dict(mtls=False), dict(tls=False), dict(raw=full+b' '),
                    dict(uri=route['uri']+'?sourceId=other'), dict(claims=dict(tenant_id='other')),
                    dict(claims=dict(source_id='other')), dict(claims=dict(exp=1000)),
                    dict(claims=dict(azp=route['labels']['ouf-' + other + '-workload'])),
                    dict(claims=dict(scope='other')), dict(claims=dict(ouf_actor_type='HUMAN')),
                    dict(headers={'Idempotency-Key': gw.uid()}),
                    dict(headers={'Authorization': ['a', 'b']}),
                    dict(headers={'Idempotency-Key': [doc['eventId']]*2}),
                    dict(raw=b'{"sourceId":"spoof",' + full[1:].rstrip())):
        with pytest.raises(Denied):
            transmit(profile, recipient, doc, producer, **changes)
    for extra in [dict(unknown=True), dict(version=2), dict(sequence=1.0), dict(authority=other)]:
        with pytest.raises(Denied):
            transmit(profile, recipient, dict(doc, **extra), producer)


def test_queries_and_recursion(profiles):
    route = profiles[-1]['row-model-handoff-outcomes']
    q = v2.request('handoff-outcomes')['query']
    query = v2.urlencode(q)
    labels = route['labels']
    token = dict(workload(), azp=labels['ouf-ingestion-workload'], scope=labels['ouf-capability'])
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
                       'scope text, seq integer, version integer, bundle text, unique(scope,seq))')
        db.close()

    def accept(self, doc, *, now='2030-01-01T00:00:01Z', fault=None, authorized=True):
        if not authorized or not doc['effectiveAt'] <= now < doc.get('expiresAt', '2030-01-01T00:01:00Z'):
            raise PermissionError
        event_id, digest = doc['eventId'], v2.H(doc)
        authority = doc.get('authority')
        scope = v2.H([doc['tenant'], doc['sourceId'], authority,
                      doc['bundleRef'] if authority else None, doc.get('occurrenceRef')])
        seq = doc['authoritySequence'] if authority else doc['sequence']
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
                    db.execute('insert into effects values(?,?,?,?,?,?,?)',
                               (event_id, digest, receipt, scope, seq, version, doc['bundleRef']))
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
    first, second = vectors()['withdrawals']
    with pytest.raises(PermissionError):
        owner.accept(send(second))
    with pytest.raises(ConnectionError):
        owner.accept(send(first), fault='before')
    with pytest.raises(TimeoutError):
        Receiver(path).accept(send(first), fault='after')
    owner = Receiver(path)
    ack = owner.accept(send(first))
    assert ack['duplicate'] and ack['eventId'] == first['eventId'] and ack['bodyHash'] == v2.H(first)
    expected = vectors()['acks'][recipient]
    assert dict(ack, receiptRef=expected['receiptRef'], duplicate=False) == expected
    assert owner.accept(send(first)) == ack
    with pytest.raises(ValueError, match='conflict'):
        owner.accept(send(dict(first, bundleRef='fixture:other')))
    assert not owner.accept(send(second))['duplicate']
    with pytest.raises(PermissionError):
        owner.accept(send(dict(first, eventId=gw.uid())))
    with pytest.raises(PermissionError):
        owner.accept(send(first), now='2030-01-02T00:00:00Z')
    with pytest.raises(PermissionError):
        owner.accept(send(first), authorized=False)
    with sqlite3.connect(path) as db:
        assert db.execute('select count(*) from effects').fetchone() == (2,)
    db.close()


def test_independent_authorities(profiles, tmp_path):
    receiver = Receiver(tmp_path / 'owner')
    for producer in ('authorization', 'onboarding'):
        doc = event('decisions', producer)

        def deliver(d):
            return receiver.accept(transmit(profiles[-1], 'udp', d, producer))

        assert not deliver(doc)['duplicate']
        for seq, version in [(3, 8), (2, 6), (1, 8)]:
            with pytest.raises(PermissionError):
                deliver(dict(doc, eventId=gw.uid(), authoritySequence=seq, authorityVersion=version))
        assert not deliver(dict(doc, eventId=gw.uid(), authoritySequence=2, authorityVersion=9))['duplicate']


def test_raw_receipt_transport(profiles):
    route = profiles[-1]['r4a-udp-runtime-lake-write']
    assert route['upstream']['retries'] == 0
    scope = v2.vector('esempi/esito')['lot']['scope']
    payload = (v2.ROOT / 'lotto-sintetico.json').read_bytes()

    def upload(**changes):
        claims = dict(workload(), tenant_id=scope['tenant'], scope='datalake.write', acr='1',
                      azp=route['labels']['ouf-ingestion-workload'])
        claims.update(changes)
        engine = Engine(claims, {'Idempotency-Key': 'fixture:raw'})
        engine.body = payload
        decoded = engine.modules[b'cjson.safe'][b'decode'](gw.wire(dict(valid=True, payload=claims)))
        engine.modules[b'resty.jwt'] = engine.lua.table_from({b'load_jwt': lambda *_: decoded})
        gw.execute(engine, route, ('serverless-pre-function', 'serverless-post-function'))
        assert engine.headers[b'idempotency-key'] == b'fixture:raw' and engine.body == payload
        assert engine.headers[b'x-ouf-tenant-id'].decode() == scope['tenant']
        return engine.body

    raw = upload()
    for change in (dict(azp='other'), dict(scope='other'), dict(ouf_actor_type='HUMAN')):
        with pytest.raises(Denied):
            upload(**change)
    # Proposed 35 -> 34 extension only. No claim of an owner commit.
    legacy = dict(objectRef='fixture:raw', contentHash=gw.digest(raw), durable=True)
    receipt = dict(legacy, typeCode=scope['typeCode'], state='VERIFIED')
    assert {k: receipt[k] for k in legacy} == legacy
    assert receipt['contentHash'] == gw.digest(payload)


def test_closed_preflight(profiles):
    for action in ['udp-mapping-compatibility', 'ingestion-mapping-compatibility']:
        body = v2.request(action)['body']
        v2.forward((None, profiles[-1]), action, body)
        for bad in [dict(body, extra=True), dict(body, evidence=dict(body['evidence'], approved=True)),
                    dict(body, evidence=dict(body['evidence'], thsProof={})),
                    dict(body, mapping=dict(body['mapping'], contract='ouf.mapping-bundle.v2')),
                    dict(body, evidence={k: v for k, v in body['evidence'].items() if k != 'nativeDecision'})]:
            with pytest.raises(Denied):
                v2.forward((None, profiles[-1]), action, bad)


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
                 'gateway.rowModel.semanticSessionCookie': '__Host-test-sem-alt',
                 **{'services.bindings.'+k: h for k, (h, _) in bindings.items()},
                 **{'services.ports.'+k: p for k, (_, p) in bindings.items()}}
    routes = gw.release_routes(tmp_path_factory, False, False, v2=True, batch=False, exchange=True,
                               overrides=overrides)
    seen = set()
    for name, route in routes.items():
        if not name.startswith('row-model-'):
            continue
        config = route['plugins']['openid-connect']
        assert config['claim_validator']['issuer']['valid_issuers'] == [issuer]
        assert config['discovery'] == discovery and route['host'] == 'mediation.invalid'
        node, = route['upstream']['nodes']
        assert route['upstream']['upstream_host'] == node['host']
        seen.add((node['host'], node['port']))
    assert seen == set(bindings.values())
    assert routes['row-model-catalog-changed-retry']['labels']['ouf-session-cookie'] == '__Host-test-sem-alt'
