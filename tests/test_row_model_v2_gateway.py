"""Wave 2. Simulated owners, real private release routes, schemas and Lua."""
import csv
import io
import json
from urllib.parse import urlencode

import pytest

from tests import test_execute_delegation as lua
from tests import test_row_model_gateway as gw

ROOT = gw.CONTRACT.with_name('ouf.row-model.v2')
H = gw.V1['H']
READ = 'ouf.source.api.read'
RIGHTS = READ + ' ouf.source.api.prepare'
UDP = '/api/internal/v1/udp/'
ONB = '/api/internal/v1/onboarding/'
RESOLVE = 'ouf.onboarding.configuration.read'
BORDERS = {
    'codelist': (gw.SEMANTIC + 'codelist', 'onboarding', 'ouf.semantic.row-model.assess'),
    'csv-evidence': (gw.ONBOARDING + 'csv-evidence', 'semantic', 'ouf.onboarding.row-model.evidence.read'),
    'publication': ('/api/onboarding/v1/runtime/publications/resolve', 'ingestion', RESOLVE),
    'mapping-bundle': (ONB + 'mapping-bundles/resolve', 'udp', RESOLVE),
    'udp-lot-outcomes': (UDP + 'lot-outcomes', 'ingestion', 'ouf.udp.lot-outcome.write'),
    'onboarding-lot-outcomes': (ONB + 'lot-outcomes', 'ingestion', 'ouf.onboarding.lot-outcome.write'),
    'lot-handoffs': (UDP + 'lot-handoffs', 'ingestion', 'udp.candidate.write'),
    'handoff-outcomes': ('/api/internal/v1/handoff-outcomes', 'ingestion', 'udp.candidate.write'),
}


def vector(name):
    return gw.V1['read'](ROOT / (name + '.json'))


@pytest.fixture(scope='module', autouse=True)
def inventory():
    assert vector('impronte') == {p.relative_to(ROOT).as_posix(): H(gw.V1['read'](p))
                                  for p in ROOT.rglob('*.json') if p.name != 'impronte.json'}


@pytest.fixture(scope='module')
def routes(tmp_path_factory, inventory):
    off = gw.release_routes(tmp_path_factory, False, conversation=False)
    first = gw.release_routes(tmp_path_factory, True, conversation=False)
    staged = gw.release_routes(tmp_path_factory, False, conversation=False, v2=True)
    enabled = gw.release_routes(tmp_path_factory, True, conversation=False, v2=True)
    new = {'row-model-' + name for name in (*BORDERS, 'catalog-changed-retry', 'reconcile')}
    assert enabled.keys() - first.keys() == new
    assert not off.keys() & new
    for name in off:
        assert staged[name] == off[name]
        assert enabled[name] == first[name]
    for name in enabled.keys() - off.keys():
        assert enabled[name] == staged[name]
        assert enabled[name]['plugins']['response-rewrite']['headers']['set']['Cache-Control'] == 'no-store'
    assert all('items' not in r['uri'].lower() and '/runs' not in r['uri'] for k, r in staged.items()
               if k not in off)
    return first, enabled


def forward(routes, action, body=None, *, caller=None, query=None, headers=None, claims=None, **options):
    route = routes[1]['row-model-' + action]
    path, owner, scope = BORDERS[action]
    assert route['uri'] == path and route['methods'] == (['GET'] if query is not None else ['POST'])
    assert route['plugins']['openid-connect']['required_scopes'] == [scope]
    token = dict(lua.workload(), azp=route['labels']['ouf-' + (caller or owner) + '-workload'],
                 tenant_id=vector('esempi/attesa')['tenant'], scope=scope)
    token.update(claims or {})
    uri = path if query is None else path + '?' + urlencode(query, doseq=True)
    engine = gw.mediate(route, token, body, {'X-OUF-Source-Api-Receipt': 'forged', **(headers or {})},
                        uri=uri, **options)
    assert b'authorization' in engine.headers and b'x-ouf-source-api-receipt' not in engine.headers
    return engine


def request(action):
    outcome = vector('esempi/esito')
    lot = outcome['lot']
    model = vector('esempi/attesa')
    source = model['source']
    if action == 'codelist':
        leaf = next(x for x in model['plan']['leaves'] if 'codelist' in x)
        codes = source['projection']['document']['properties']['tono']['enum']
        return dict(body=dict(analysisId=model['analysisId'], sourceId=source['sourceId'], profileHash=H(source),
                              catalog=model['catalog'], generation=vector('esempi/bundle-attesa')['generation'],
                              field=leaf['field'], values=[dict(code=x) for x in codes],
                              **{k: leaf['codelist'][k] for k in ('criterion', 'propertyIri', 'period')}))
    if action == 'csv-evidence':
        csv_model = vector('esempi/liste')
        return dict(body=dict(practiceRef=gw.uid(), analysisId=csv_model['analysisId'], expectedVersion=1,
                              profileHash=H(csv_model['source']), offset=0, limit=1))
    if action in ('mapping-bundle', 'publication'):
        return dict(query=dict(bundleRef=lot['scope']['bundleRef']))
    if action == 'handoff-outcomes':
        return dict(query=dict(sourceId=source['sourceId'], ingestionRunId=lot['ingestionRunId'], after='0', limit=4))
    if action == 'lot-handoffs':
        return dict(body=next(handoffs('sintetico', outcome)))
    return dict(body=outcome)


def handoffs(name, outcome):
    sample = vector('lotto-' + name)
    bundle = vector('esempi/bundle-attesa')
    assert H(sample['manifest']) == outcome['handoffsHash']
    for item in sample['manifest']:
        # The contract uses a reduced pair for the hash. Wrap these data as a mock native object.
        pair, = ([r, p] for r in sample['records'] for p in bundle['projections'] if H([r, p]) == item['payloadHash'])
        yield dict(contract='ouf.lot-handoff.v1', lot=outcome['lot'], item=item,
                   payload=dict(record=pair[0], projection=pair[1]))


@pytest.mark.parametrize('action', BORDERS)
def test_service_admission(routes, action):
    valid = request(action)
    forward(routes, action, **valid)
    for invalid in [dict(claims={'scope': RESOLVE + '.extra'}), dict(claims={'azp': gw.MCP}),
                    dict(claims={'client_id': gw.MCP}), dict(claims={'ouf_actor_type': 'HUMAN'}),
                    dict(claims={'tenant_id': ''}), dict(mtls=False), dict(tls=False)]:
        with pytest.raises(lua.Denied):
            forward(routes, action, **valid, **invalid)
    if 'body' in valid:
        with pytest.raises(lua.Denied):
            forward(routes, action, dict(valid['body'], extra=True))
        if 'lot' in valid['body']:
            with pytest.raises(lua.Denied):
                forward(routes, action, **valid, claims={'tenant_id': 'other'})
    else:
        query = valid['query']
        key = next(iter(query))
        for bad in (dict(query, extra='x'), dict(query, **{key: [query[key]] * 2}),
                    {k: v for k, v in query.items() if k != key}):
            with pytest.raises(lua.Denied):
                forward(routes, action, query=bad)
        with pytest.raises(lua.Denied):
            forward(routes, action, body={}, query=query)


def test_same_contract_across_assess_attest_and_private_read(routes):
    intent = vector('intento')['propose']
    practice = intent['practiceRef']
    manifest = vector('catalogo')
    assert routes[1]['row-model-catalog']['methods'] == ['POST']
    assert gw.service(routes, 'catalog', None) is None
    with pytest.raises(lua.Denied):
        gw.service(routes, 'catalog', {})
    tenant = vector('esempi/attesa')['tenant']
    generation = vector('esempi/bundle-attesa')['generation']
    receipts = {}

    def onboarding(doc):
        received = gw.service(routes, 'attest', doc, tenant_id=tenant)
        if received['generation'] != generation:
            raise PermissionError
        key = (received['analysisId'], received['expectedVersion'])
        return receipts.setdefault(key, dict(version=key[1] + 1, state=received['model']['result']['status'],
                                             receiptRef=gw.uid(), next='REVIEW'))

    for name in ('prima', 'rettifica', 'attesa', 'array', 'array-errore', 'liste', 'decimali', 'csv', 'csv-errore'):
        model = vector('casi-riferimento/' + name)['model']
        assert H(manifest) == model['catalog']['hash']
        ids = dict(practiceRef=practice, analysisId=model['analysisId'], expectedVersion=model['revision'])
        base = {k: v for k, v in model.items() if k != 'result'}
        request_body = dict(ids, basis=base)
        assert gw.service(routes, 'assess', request_body, tenant_id=tenant) == request_body
        with pytest.raises(lua.Denied):
            gw.service((None, routes[0]), 'assess', request_body, tenant_id=tenant)
        result = dict(model['result'])
        if result.pop('approval', None) and result['status'] == 'ATTESA_LOTTO':
            result['status'] = 'VERIFICATO_SU_SCHEMA'
        attest = dict(ids, manifest=manifest, model=dict(base, result=result), generation=generation)
        receipt = onboarding(attest)
        assert onboarding(attest) == receipt
        assert set(receipt) == {'version', 'state', 'receiptRef', 'next'} and receipt['next']
        assessment = {k: receipt[k] for k in ('version', 'state', 'receiptRef')}
        assert assessment['state'] == result['status']
        with pytest.raises(PermissionError):
            onboarding(dict(attest, generation='stale'))
        with pytest.raises(lua.Denied):
            gw.service(routes, 'attest', dict(attest, model=dict(model, tenant='other')), tenant_id=tenant)
    # The v1 candidate and delegated read remain valid in the dual profile.
    gw.service(routes, 'assess', dict(ids, analysisId=gw.MODELS[0]['analysisId'],
                                       basis={k: v for k, v in gw.MODELS[0].items() if k != 'result'}))
    read = dict(batchId=intent['batchId'], analysisId=intent['analysisId'], practiceRef=practice,
                unitProfileRef=gw.UNIT, contract='ouf.row-model.v2', view='ROW_MODEL')
    assert gw.delegated(routes, 'read', read, tenant=tenant) == read
    legacy = dict(read, contract='ouf.row-model.v1')
    assert gw.delegated(routes, 'read', legacy) == legacy
    with pytest.raises(lua.Denied):
        gw.delegated(routes, 'read', read, result_limit=1048577)
    with pytest.raises(lua.Denied):
        gw.delegated(routes, 'read', read, raw=b' ' * 65537)
    with pytest.raises(lua.Denied):
        gw.delegated(routes, 'read', dict(read, contract='ouf.row-model.v3'))


@pytest.mark.parametrize('operation', ['PROJECT', 'PROPOSE'])
def test_lost_reply_resume_conflict_and_revocation(routes, operation):
    intent = vector('intento')
    args = intent['propose']
    if operation == 'PROJECT':
        args = dict(batchId=args['batchId'], analysisId=args['analysisId'], unitProfileRef=gw.UNIT, expectedVersion=0)
    key = args.get('commandKey', args['analysisId'])
    lookup = dict(batchId=args['batchId'], analysisId=args['analysisId'], operation=operation,
                  commandKey=key, requestHash=H([operation, args]))
    if operation == 'PROPOSE':
        assert lookup == intent['reconcile']
    journal = {}
    tenant = vector('esempi/attesa')['tenant']
    sent = gw.delegated(routes, operation.lower(), args, tenant=tenant)

    # Timeout after dispatch. Only the original command and fresh signed reads cross the boundary.
    def reconcile(query):
        q = gw.delegated(routes, 'reconcile', query, scope=RIGHTS, tenant=tenant)
        entry = journal.get((q['operation'], q['commandKey']))
        if not entry:
            return 'UNKNOWN'
        return entry[1] if entry[0] == q['requestHash'] else 'IDEMPOTENCY_KEY_REUSE'

    assert reconcile(lookup) == 'UNKNOWN'
    for status in ('PENDING', 'SUCCEEDED'):
        journal[operation, key] = H([operation, sent]), status
        assert reconcile(lookup) == status
    assert reconcile(dict(lookup, requestHash=H([]))) == 'IDEMPOTENCY_KEY_REUSE'
    for opts in (dict(scope=READ), dict(scope='ouf.source.api.prepare'), dict(scope=RIGHTS, corrupt=True),
                 dict(scope=RIGHTS, mtls=False)):
        with pytest.raises(lua.Denied):
            gw.delegated(routes, 'reconcile', lookup, **opts)
    for bad in [dict(lookup, operation='READ'), dict(lookup, requestHash=lookup['requestHash'][7:]),
                dict(lookup, arguments=args), dict(lookup, operation='PROJECT', commandKey=gw.uid())]:
        with pytest.raises(lua.Denied):
            reconcile(bad)



def test_catalog_retry_human_csrf_and_event_identity(routes):
    route = routes[1]['row-model-catalog-changed-retry']
    assert route['uri'] == '/trusted-human/v1/semantic/row-model/catalog-changed/retry'
    assert route['methods'] == ['POST']
    scope = 'ouf.semantic.row-model.retry'
    assert route['plugins']['openid-connect']['required_scopes'] == [scope]
    token = dict(lua.human(), scope=scope)
    headers = {'Cookie': 'session=fixture', 'X-CSRF-TOKEN': 'fixture', 'X-OUF-Principal-ID': 'forged'}
    event = dict(eventId=gw.uid(), reason='Ripresa dopo verifica')
    engine = gw.mediate(route, token, event, headers, mtls=False)
    assert b'x-ouf-principal-id' not in engine.headers
    assert engine.headers[b'x-csrf-token'] == b'fixture' and engine.headers[b'cookie'] == b'session=fixture'
    assert json.loads(engine.body) == event
    for claims, body, session in [(dict(lua.workload(), scope=scope), event, headers),
                                  (lua.human(), event, headers), (token, event, {}),
                                  (token, event, {'Cookie': 'session=fixture'}),
                                  (token, dict(event, reason=' '), headers),
                                  (token, dict(event, budget=0), headers)]:
        with pytest.raises(lua.Denied):
            gw.mediate(route, claims, body, session)


def test_snapshot_pages_and_codelist(routes):
    case = vector('casi-riferimento/liste')
    model = case['model']
    rows = list(csv.DictReader(io.StringIO(case['input']['csv']), delimiter=';'))
    args = request('csv-evidence')['body']

    def owner(query, snapshot, authorized):
        q = json.loads(forward(routes, 'csv-evidence', query).body)
        if (not authorized or snapshot['source']['mode'] != 'CSV' or q['analysisId'] != snapshot['analysisId']
                or q['profileHash'] != H(snapshot['source'])):
            raise PermissionError
        start = q['offset']
        end = start + q['limit']
        return dict(profileHash=q['profileHash'], offset=start, nextOffset=end if end < len(rows) else None,
                    columns={k: [r[k] for r in rows[start:end]] for k in ('lista', 'voce')})

    page = owner(args, model, True)
    second = owner(dict(args, offset=page['nextOffset']), model, True)
    assert second['nextOffset'] is None
    assert page['columns']['lista'] + second['columns']['lista'] == ['A', 'B']
    with pytest.raises(PermissionError):
        owner(args, model, False)
    schema = vector('esempi/attesa')
    with pytest.raises(PermissionError):
        owner(dict(args, analysisId=schema['analysisId'], profileHash=H(schema['source'])), schema, True)
    for bad in [dict(args, offset=-1), dict(args, limit=0), dict(args, sourceId='other')]:
        with pytest.raises(lua.Denied):
            forward(routes, 'csv-evidence', bad)
    check = request('codelist')['body']
    for values in (check['values'], [dict(code='B', count=1), dict(code=' Z ', count=1)]):
        body = dict(check, values=values)
        assert json.loads(forward(routes, 'codelist', body).body) == body
        with pytest.raises(lua.Denied):
            gw.service(routes, 'assess', body, tenant_id=schema['tenant'])
    for bad in [dict(check, values=[dict(code='B', count=-1)]), dict(check, criterion='UNKNOWN'),
                dict(check, values=[dict(code='B', originalRef='raw')])]:
        with pytest.raises(lua.Denied):
            forward(routes, 'codelist', bad)


def test_resume_lists_and_comparison_from_another_chat(routes):
    intent = vector('intento')['propose']
    for name in ('liste', 'prima'):
        model = vector('casi-riferimento/' + name)['model']
        read = dict(batchId=intent['batchId'], analysisId=model['analysisId'], practiceRef=intent['practiceRef'],
                    unitProfileRef=model['source']['unitProfileRef'], contract=model['contract'], view='ROW_MODEL')
        for _ in range(2):
            assert gw.delegated(routes, 'read', read, tenant=model['tenant']) == read
        leaves = model['plan']['leaves']
        if name == 'liste':
            assert {x['nativeList']['kind'] for x in leaves if 'nativeList' in x} == {'LIST', 'CONCEPT'}
            with pytest.raises(lua.Denied):
                gw.delegated(routes, 'read', dict(read, contract='ouf.row-model.v1'))
        else:
            changed = [[x['field'], x['alternatives'][0]] for x in leaves if x['alternatives']]
            assert H([model['result']['binding']['basisHash'], 0, changed]) == intent['readingHash']
        with pytest.raises(lua.Denied):
            gw.delegated(routes, 'read', dict(read, view='COMPARE', offset=0))


def test_pair_and_scoped_resolution(routes):
    for name in ('attesa', 'esclusione', 'decimali', 'liste'):
        bundle = vector('esempi/bundle-' + name)
        query = dict(bundleRef=bundle['scope']['bundleRef'])
        assert H({k: v for k, v in bundle.items() if k != 'bundleHash'}) == bundle['bundleHash']
        for target in ('publication', 'mapping-bundle'):
            for caller in ('ingestion', 'udp'):
                forward(routes, target, query=query, caller=caller)
            with pytest.raises(lua.Denied):
                forward(routes, target, query=query, caller='onboarding')


@pytest.mark.parametrize('lot,event', [('sintetico', 'esito'), ('duplicato', 'esito-bloccato')])
def test_same_outcome_before_handoffs_and_lost_ack(routes, lot, event):
    outcome = vector('esempi/' + event)
    durable = {}
    for name in (event, 'esito-list_changed', 'esito-list_missing'):
        body = vector('esempi/' + name)
        assert forward(routes, 'onboarding-lot-outcomes', body).body == forward(routes, 'udp-lot-outcomes', body).body
    for handoff in handoffs(lot, outcome):
        ident = handoff['item']['handoffId']
        for duplicate in (False, True):
            forwarded = forward(routes, 'lot-handoffs', handoff, headers={'Idempotency-Key': ident})
            assert forwarded.headers[b'idempotency-key'] == ident.encode()
            assert (ident in durable) == duplicate
            assert durable.setdefault(ident, forwarded.body) == forwarded.body
    assert len(durable) == outcome['handoffCount']
    assert H([json.loads(durable[key])['item'] for key in sorted(durable)]) == outcome['handoffsHash']
    with pytest.raises(lua.Denied):
        forward(routes, 'udp-lot-outcomes', dict(outcome, contract='ouf.lot-handoff.v1'))
    with pytest.raises(lua.Denied):
        forward(routes, 'lot-handoffs', outcome)
    with pytest.raises(lua.Denied):
        forward(routes, 'handoff-outcomes', **request('handoff-outcomes'), caller='udp')


def test_native_source_and_run_rights_checked_on_each_delivery(routes):
    # The source/run grants live at the target, independent of the Gateway's route scope.
    expected = vector('esempi/esito')['lot']
    source = expected['scope']['sourceId']
    grants = {(source, expected['ingestionRunId'])}

    def deliver(action, body):
        received = json.loads(forward(routes, action, body).body)
        lot = received['lot']
        if (lot['scope']['sourceId'], lot['ingestionRunId']) not in grants:
            raise PermissionError
        return received

    for action in ('udp-lot-outcomes', 'onboarding-lot-outcomes', 'lot-handoffs'):
        body = request(action)['body']
        assert deliver(action, body) == body
        for lot in (dict(expected, scope=dict(expected['scope'], sourceId='other')),
                    dict(expected, ingestionRunId=gw.uid())):
            with pytest.raises(PermissionError):
                deliver(action, dict(body, lot=lot))
    grants.clear()
    with pytest.raises(PermissionError):
        deliver('lot-handoffs', request('lot-handoffs')['body'])


def test_service_wire_limits_and_duplicate_members(routes):
    doc = request('codelist')['body']
    data = json.dumps(doc).encode()
    full = data.ljust(2 * 1024 * 1024)
    assert forward(routes, 'codelist', doc, raw=full).body == full
    for raw in (full + b' ', b'{"sourceId":"other",' + data[1:]):
        with pytest.raises(lua.Denied):
            forward(routes, 'codelist', doc, raw=raw)
    for name in ('read', 'reconcile', 'project', 'propose'):
        plugins = routes[1]['row-model-' + name]['plugins']
        assert plugins['client-control']['max_body_size'] == plugins['request-validation']['max_req_body_size'] == 65536
    with pytest.raises(lua.Denied):
        forward(routes, 'handoff-outcomes', query=dict(request('handoff-outcomes')['query'], limit='0'))
