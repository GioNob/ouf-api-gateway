"""Wave 2. Simulated owners, real private release routes, schemas and Lua."""
import csv
from copy import deepcopy
import io
import json
from hashlib import sha256
from urllib.parse import urlencode

import pytest

from tests import test_execute_delegation as lua
from tests import test_row_model_gateway as gw
from tests.release_bundle_fixture import HUMAN_COMMAND_IDS, historical_ths_bundle, row_model_profile
from tests.test_onboarding_review import request as review_request
from tools.mcp_dispatch_contract import MANIFEST

ROOT = gw.CONTRACT.with_name('ouf.row-model.v2')
H = gw.V1['H']
READ = 'ouf.source.api.read'
RIGHTS = READ + ' ouf.source.api.prepare'
UDP = '/api/internal/v1/udp/'
ONB = '/api/internal/v1/onboarding/'
RESOLVE = 'ouf.onboarding.configuration.read'
ING = '/api/internal/v1/ingestion/'
MANAGED = 'row-model-managed-review-prepare'
ACTIVE = '/api/onboarding/v1/runtime/publications/'
POINT = '/api/internal/v1/handoffs/'
BORDERS = {
    'codelist': (gw.SEMANTIC + 'codelist', 'onboarding', 'ouf.semantic.row-model.assess'),
    'csv-evidence': (gw.ONBOARDING + 'csv-evidence', 'semantic', 'ouf.onboarding.row-model.evidence.read'),
    'publication': ('/api/onboarding/v1/runtime/publications/resolve', 'ingestion', RESOLVE),
    'mapping-bundle': (ONB + 'mapping-bundles/resolve', 'udp', RESOLVE),
    'publication-active': (ACTIVE + '*', 'ingestion', RESOLVE),
    'mapping-evidence': (ONB + 'mapping-evidence/resolve', 'ingestion', 'ouf.onboarding.mapping-evidence.read'),
    'ingestion-mapping-compatibility': (ING + 'mapping-compatibility', 'onboarding', 'ouf.ingestion.mapping.check'),
    'udp-mapping-compatibility': (UDP + 'mapping-compatibility', 'onboarding', 'ouf.udp.mapping.check'),
    'lot-distinct': (ING + 'lot-distinct/resolve', 'onboarding', 'ouf.ingestion.lot-distinct.read'),
    'udp-lot-outcomes': (UDP + 'lot-outcomes', 'ingestion', 'ouf.udp.lot-outcome.write'),
    'onboarding-lot-outcomes': (ONB + 'lot-outcomes', 'ingestion', 'ouf.onboarding.lot-outcome.write'),
    'lot-handoffs': (UDP + 'lot-handoffs', 'ingestion', 'udp.candidate.write'),
    'handoff-outcomes': ('/api/internal/v1/handoff-outcomes', 'ingestion', 'udp.candidate.write'),
    'handoff-read': (POINT + '*', 'ingestion', 'udp.candidate.write'),
}


def historical_inventory():
    extra = json.loads((ROOT / 'csv-130/impronte.json').read_bytes())
    additions = {name if name.endswith('.schema.json') else 'csv-130/' + name for name in extra}
    additions.add('csv-130/impronte.json')
    return {p.relative_to(ROOT).as_posix(): H(gw.V1['read'](p)) for p in ROOT.rglob('*.json')
            if p.relative_to(ROOT).as_posix() not in additions | {'impronte.json'}}


def vector(name):
    return gw.V1['read'](ROOT / (name + '.json'))


@pytest.fixture(scope='module', autouse=True)
def inventory():
    assert vector('impronte') == historical_inventory()


def pre_csv_access_route(route_id, body):
    """Restore the pre-CSV envelope before comparing the two release profiles."""
    from tools.materialize_trusted_human_onboarding_runtime import (
        ACCESS_OWNER_GUARD, ACCESS_PAGE_GUARD, ACCESS_PAGE_RESTORE,
    )

    if route_id == 'mcp-related-search':
        fields = body['plugins']['request-validation']['body_schema']['properties']
        fields['Arguments'], publication = fields['Arguments']['oneOf']
        assert publication['additionalProperties'] is False
        assert set(publication['required']) == publication['properties'].keys() == {
            'sourceId', 'canonicalType', 'practiceRef', 'publicationRef'}
    elif route_id == 'mcp-semantic-search-batch':
        fields = body['plugins']['request-validation']['body_schema']['properties']['Arguments']['properties']
        assert fields.pop('publicationSetId') == {
            'type': 'string', 'format': 'uuid', 'maxLength': 36,
            'pattern': '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$',
        }
    elif route_id == 'trusted-human-onboarding-review':
        guards = body['plugins']['serverless-pre-function']['functions']
        assert guards.pop() == ACCESS_PAGE_RESTORE
        guards.remove(ACCESS_PAGE_GUARD)
    elif route_id == 'trusted-human-onboarding-approvals-post':
        assert body['labels'].pop('ouf-ths-client-id') == 'cometa-ths_2.demo'
        guards = body['plugins']['serverless-post-function']['functions']
        assert guards[0].count(ACCESS_OWNER_GUARD) == 1
        guards[0] = guards[0].replace(ACCESS_OWNER_GUARD, '', 1)
    return body


def without_binding_guard(route, *, rows=False):
    """Undo the reserved header gate and the narrow CSV access additions for legacy comparison."""
    route = deepcopy(route)
    plugins = route['plugins']
    key = 'serverless-pre-function'
    if plugins[key]['phase'] in ('header_filter', 'body_filter'):
        key = 'serverless-post-function'
    assert 'x-ouf-source-binding' in plugins[key]['functions'].pop(0)
    if not plugins[key]['functions']:
        assert plugins.pop(key) == {'phase': 'rewrite', 'functions': []}
    if route['id'] == 'trusted-human-onboarding-review':
        from tools.ths_browser import onboarding_selector, session_guard
        assert route['vars'] == onboarding_selector(csv=True)
        route['vars'] = onboarding_selector(rows=rows)
        hooks = plugins[key]['functions']
        hooks[hooks.index(session_guard(csv=True))] = session_guard(rows=rows)
    if route['id'] in HUMAN_COMMAND_IDS:
        assert route['labels'].pop('ouf-ths-client-id') == row_model_profile(v2=True, exchange=False)['iam.thsClientId']
    return pre_csv_access_route(route['id'], route)


@pytest.fixture(scope='module')
def routes(tmp_path_factory, inventory):
    off = gw.release_routes(tmp_path_factory, False, conversation=False)
    first = gw.release_routes(tmp_path_factory, True, conversation=False)
    staged = gw.release_routes(tmp_path_factory, False, conversation=False, v2=True)
    enabled = gw.release_routes(tmp_path_factory, True, conversation=False, v2=True)
    new = {MANAGED, 'row-model-pin', 'row-model-source', 'row-model-terms', 'row-model-discovery-assess',
            'row-model-create', 'row-model-get', 'row-model-adopt'} | {'row-model-' + name for name in (*BORDERS, 'catalog-changed-retry', 'reconcile')}
    assert enabled.keys() - first.keys() == new
    assert not off.keys() & new
    for name in off:
        if name == 'execute-urban-object-search':
            assert staged[name] == enabled[name]
            assert staged[name] != off[name] == first[name]
            continue
        assert without_binding_guard(staged[name]) == off[name]
        if name != 'public-mcp-endpoint':
            assert without_binding_guard(enabled[name], rows=True) == first[name]
    for name in enabled.keys() - off.keys():
        assert enabled[name] == staged[name]
        assert enabled[name]['plugins']['response-rewrite']['headers']['set']['Cache-Control'] == 'no-store'
    assert all('items' not in r['uri'].lower() and '/runs' not in r['uri'] for k, r in staged.items()
               if k not in off)
    return first, enabled


def test_v2_only_has_no_signed_start_or_public_extension(tmp_path_factory, routes):
    baseline = gw.release_routes(tmp_path_factory, False, conversation=False, batch=False)
    private = gw.release_routes(tmp_path_factory, False, conversation=False, v2=True, batch=False)
    assert {key for key in baseline if without_binding_guard(private[key]) != baseline[key]} == {'execute-urban-object-search'}
    for k in private.keys() - baseline.keys():
        gw.assert_private_host(private[k])
    assert sha256(MANIFEST.read_bytes()).hexdigest() == '9973171034251963ad5314c3565653fdbe9f6a533abf869499b28d15f1286aee'
    assert b'rowModelBinding' not in MANIFEST.read_bytes()
    batch = gw.release_routes(tmp_path_factory, False, conversation=False)
    row = gw.release_routes(tmp_path_factory, True, conversation=False, batch=False)
    assert row == routes[0]
    plan = dict(mode='BATCH_V1', unitProfileRef=gw.UNIT, commandKey=gw.uid(), **gw.PAIR)
    for profile in (baseline, private):
        endpoint, = (r for r in profile.values() if r.get('uri') == '/mcp')
        assert 'ouf-analysis-start-key-env' not in endpoint['labels']
    with pytest.raises(lua.Denied):
        gw.sign((None, batch), plan)
    assert gw.sign((None, row), plan)


def test_csv_binding_and_owner_receipt(routes):
    route = routes[1][MANAGED]
    legacy = routes[0]['mcp-managed-file-review-prepare']
    assert route['uri'] == legacy['uri'] == '/internal/capabilities/v1/execute/managed.file/review-prepare'
    assert route['priority'] > legacy['priority']
    model = vector('esempi/liste')
    source = model['source']
    binding = dict(contract='ouf.row-model.v2', batchId='a' * 64, analysisId='40cc7fc7-786a-4c7a-89ac-43651d3cc7bf')
    envelope = review_request()
    args = dict(envelope['Arguments'], sourceId=source['sourceId'], unitProfileRef=source['unitProfileRef'],
                rowModelBinding=binding)
    capability = 'ouf.managed-source.onboarding.review.prepare'
    old_schema = legacy['plugins']['request-validation']['body_schema']['properties']['Arguments']
    assert gw.Draft7Validator(old_schema).is_valid(envelope['Arguments'])
    assert not gw.Draft7Validator(old_schema).is_valid(args)
    assert legacy['plugins']['client-control']['max_body_size'] == 3145728
    saved = {}

    def prepare(arguments, scope=capability, corrupt=False, claims=None, **options):
        body = dict(envelope, Arguments=arguments, RequestHash=gw.digest(gw.wire(arguments)))
        proof = lua.proof(dict(lua.human(), scope=scope))
        headers = {'X-OUF-Delegation': proof + 'x' if corrupt else proof, 'X-OUF-Managed-File-Receipt': 'forged',
                   'X-Correlation-ID': body['CorrelationID'], 'Idempotency-Key': body['IdempotencyKey'],
                   'X-Tool-Attempt-ID': body['AttemptID']}
        sent = gw.mediate(route, dict(claims or lua.workload(), source_id=source['sourceId'], scope=capability),
                          body, headers, **options)
        receipt = gw.verify_binding(sent.headers[b'x-ouf-managed-file-receipt'].decode(), gw.OWNER_KEY.encode(),
                                    'ouf-managed-file-owner-v1', 'bad')
        assert receipt['path'] == route['plugins']['proxy-rewrite']['uri'] == ONB + 'managed-file-mcp/review-prepare'
        assert receipt['bodyHash'] == gw.digest(sent.body) and receipt['capability'] == capability
        assert receipt['idempotencyKey'] == arguments['commandKey']
        assert not {b'authorization', b'x-ouf-delegation'} & sent.headers.keys()
        received = json.loads(sent.body)['Arguments']
        if received['sourceId'] != source['sourceId']:
            return 403
        pin = (receipt['tenant'], receipt['issuer'], receipt['subject'], received['rowModelBinding']['batchId'],
               received['onboardingVersionId'], H(received['unitProfileRef']))
        return 200 if saved.setdefault(pin, received) == received else 409

    assert prepare(args) == prepare(args) == 200 and len(saved) == 1
    assert prepare(dict(args, rowModelBinding=dict(binding, analysisId=gw.uid()))) == 409
    with pytest.raises(lua.Denied):
        prepare(dict(args, sourceId='wrong'))
    for invalid in [envelope['Arguments'], dict(args, rowModelBinding=dict(binding, batchId='bad')),
                    dict(args, rowModelBinding=dict(binding, analysisId='bad')), dict(args, csv='raw'),
                    dict(args, rowModelBinding=dict(binding, contract='ouf.row-model.v1')),
                    dict(args, rowModelBinding=dict(binding, extra=True)), dict(args, commandKey='other'),
                    dict(args, unitProfileRef=gw.UNIT), dict(args, unitProfileRef=dict(source['unitProfileRef'], unitRef='table:1'))]:
        with pytest.raises(lua.Denied):
            prepare(invalid)
    raw = json.dumps(dict(envelope, Arguments=args)).encode().ljust(65536)
    assert prepare(args, raw=raw) == 200
    for options in (dict(raw=raw + b' '), dict(mtls=False), dict(tls=False), dict(corrupt=True),
                    dict(claims=dict(lua.workload(), azp='other')), dict(claims=dict(lua.workload(), client_id='other')),
                    dict(scope='ouf.source.api.prepare'), dict(raw=b'{"Arguments":{},' + raw.rstrip()[1:])):
        with pytest.raises(lua.Denied):
            prepare(args, **options)


def forward(routes, action, body=None, *, caller=None, query=None, headers=None, claims=None, target=None, **options):
    route = routes[1]['row-model-' + action]
    path, owner, scope = BORDERS[action]
    assert route['uri'] == path and route['methods'] == (['GET'] if query is not None or target else ['POST'])
    assert route['plugins']['openid-connect']['required_scopes'] == [scope]
    token = dict(lua.workload(), azp=route['labels']['ouf-' + (caller or owner) + '-workload'],
                 tenant_id=vector('esempi/attesa')['tenant'], scope=scope,
                 source_id=vector('esempi/liste' if action == 'csv-evidence' else 'esempi/attesa')['source']['sourceId'])
    if action.endswith('-lot-outcomes') and headers is None:
        headers = {'Idempotency-Key': body['outcomeHash']}
    token.update(claims or {})
    uri = target or (path if query is None else path + '?' + urlencode(query, doseq=True))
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
    if action in ('mapping-bundle', 'publication', 'mapping-evidence'):
        return dict(query=dict(bundleRef=lot['scope']['bundleRef']))
    if action == 'publication-active':
        return dict(target=ACTIVE + source['sourceId'] + '/active')
    if action == 'handoff-read':
        return dict(target=POINT + 'api:' + 'a' * 64)
    if action.endswith('mapping-compatibility'):
        bundle = vector('esempi/bundle-attesa')
        evidence = {k: bundle[k] for k in ('scope', 'bundleHash', 'onboardingVersionId', 'configRevision',
                                            'configurationHash', 'generation', 'authorityPolicyRef',
                                            'changeRepresentationProfile')}
        decision = '31b9c723-15be-427f-ad37-4b00937cf5a3'
        receipt = 'ths:row-model:' + decision
        pins = {k: bundle[k] for k in ('configurationHash', 'configRevision', 'onboardingVersionId')}
        evidence.update(model=model, manifest=vector('catalogo'), receiptRef=receipt,
                        contracts=['ouf.row-model.v2', 'ouf.mapping-bundle.v1', 'ouf.lot-outcome.v1'],
                        sourceSchemaRef=bundle['source']['sourceSchemaRef'],
                        thsApproval=dict(channel='THS', decisionId=decision, receiptRef=receipt, version=1,
                                         configurationHash=pins['configurationHash']),
                        nativeDecision=dict(decisionId=decision, decision='APPROVE', challengeId=gw.uid(), **pins))
        scope = bundle['scope']
        publication = dict(scope=scope, source=dict(sourceId=scope['sourceId']),
                           semanticMapping=dict(sourceType=dict(typeCode=scope['typeCode'])),
                           objectTypes=[dict(typeCode=scope['typeCode'], schemaRef=evidence['sourceSchemaRef'])], **pins)
        return dict(body=dict(publication=publication, mapping=bundle, evidence=evidence))
    if action == 'lot-distinct':
        review, = outcome['reviews']
        check = request('codelist')['body']
        return dict(body=dict(lot=lot, outcomeHash=outcome['outcomeHash'], criterion=check['criterion'],
                              period=check['period'], **{k: review[k] for k in ('field', 'distinctRef', 'distinctHash')}))
    if action == 'handoff-outcomes':
        return dict(query=dict(sourceId=source['sourceId'], ingestionRunId=lot['ingestionRunId'], after='0', limit=4))
    if action == 'lot-handoffs':
        doc = next(handoffs('sintetico', outcome))
        return dict(body=doc, headers={'Idempotency-Key': doc['item']['handoffId']})
    if action.endswith('-lot-outcomes'):
        return dict(body=outcome, headers={'Idempotency-Key': outcome['outcomeHash']})
    return dict(body=outcome)


def handoffs(name, outcome):
    sample = vector('lotto-' + name)
    bundle = vector('esempi/bundle-attesa')
    assert H(sample['manifest']) == outcome['handoffsHash']
    for item in sample['manifest']:
        # Check the reduced fixture first, then hash the negotiated payload including occurrence.
        ordinal, = (i for i in range(len(sample['records'])) if str(i) + item['typeCode'] == item['sourceObjectId'])
        projection, = (p for p in bundle['projections'] if p['typeCode'] == item['typeCode'])
        record = sample['records'][ordinal]
        assert H([record, projection]) == item['payloadHash']
        occurrence = dict(ordinal=ordinal, group='record', indices=[], node=projection['node'], step=projection['step'])
        payload = dict(record=record, projection=projection, lotOccurrence=occurrence)
        yield dict(contract='ouf.lot-handoff.v1', lot=outcome['lot'], item=dict(item, payloadHash=H(payload)),
                   payload=payload)


@pytest.mark.parametrize('action', BORDERS)
def test_service_admission(routes, action):
    valid = request(action)
    forward(routes, action, **valid)
    if action != 'csv-evidence':
        with pytest.raises(lua.Denied):
            forward(routes, action, **valid, claims={'source_id': None})
    for invalid in [dict(claims={'scope': RESOLVE + '.extra'}), dict(claims={'azp': gw.MCP}),
                    dict(claims={'client_id': gw.MCP}), dict(claims={'ouf_actor_type': 'HUMAN'}),
                    dict(claims={'tenant_id': ''}), dict(claims={'source_id': ''}), dict(certificate='mcp'), dict(mtls=False), dict(tls=False)]:
        with pytest.raises(lua.Denied):
            forward(routes, action, **valid, **invalid)
    if 'body' in valid:
        with pytest.raises(lua.Denied):
            forward(routes, action, **dict(valid, body=dict(valid['body'], approval=True)))
        if 'lot' in valid['body']:
            with pytest.raises(lua.Denied):
                forward(routes, action, **valid, claims={'tenant_id': 'other'})
    elif 'target' in valid:
        for bad in (valid['target'] + '?extra=x', valid['target'] + '/extra', valid['target'].replace('/', '//', 1)):
            with pytest.raises(lua.Denied):
                forward(routes, action, target=bad)
        with pytest.raises(lua.Denied):
            forward(routes, action, body={}, **valid)
    else:
        query = valid['query']
        key = next(iter(query))
        for bad in (dict(query, extra='x'), dict(query, **{key: [query[key]] * 2}),
                    {k: v for k, v in query.items() if k != key}):
            with pytest.raises(lua.Denied):
                forward(routes, action, query=bad)
        with pytest.raises(lua.Denied):
            forward(routes, action, body={}, query=query)


@pytest.mark.parametrize('action', ['assess', 'attest'])
def test_d147_model_requires_csv_unit_or_source_claim(routes, action):
    def send(model, claim=None):
        body = dict(practiceRef=gw.uid(), analysisId=model['analysisId'], expectedVersion=1)
        if action == 'assess':
            body['basis'] = {k: v for k, v in model.items() if k != 'result'}
        else:
            result = {k: v for k, v in model['result'].items() if k != 'approval'}
            body.update(model=dict(model, result=result), manifest=vector('catalogo'), generation='1')
        return gw.service(routes, action, body, tenant_id=model['tenant'], source_id=claim)

    api, csv_model = vector('casi-riferimento/prima')['model'], vector('esempi/liste')
    source = csv_model['source']
    assert send(api, api['source']['sourceId'])['analysisId'] == api['analysisId']
    with pytest.raises(lua.Denied, match='403'):
        send(api)
    with pytest.raises(lua.Denied):
        send(dict(csv_model, source=dict(source, unitProfileRef=gw.UNIT)))
    with pytest.raises(lua.Denied):
        send(csv_model, gw.uid())
    with pytest.raises(lua.Denied):
        send(csv_model, ' ')
    assert send(csv_model)['analysisId'] == csv_model['analysisId']


@pytest.mark.parametrize('action', ['csv-evidence', 'codelist'])
def test_d147_opaque_profile_preserved_for_current_owner_decision(routes, action):
    model = vector('esempi/liste')
    body = request(action)['body']
    if action == 'codelist':
        body.update(analysisId=model['analysisId'], sourceId=model['source']['sourceId'],
                    profileHash=H(model['source']), values=[dict(item, count=1) for item in body['values']])
        with pytest.raises(lua.Denied):
            forward(routes, action, body, claims=dict(source_id=gw.uid()))
    sent = forward(routes, action, body, claims=dict(source_id=None, tenant_id=model['tenant']))
    assert json.loads(sent.body) == body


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
            onboarding(dict(attest, generation=1))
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
                dict(lookup, operation='PROPOSE', commandKey=args['analysisId']),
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
    # The trusted Semantic GET issues the XSRF pair. A front-end session stays local.
    csrf = gw.uid()
    cookie = '__Host-OUF-SEM-XSRF=' + csrf
    headers = {'Cookie': 'session=x; ' + cookie, 'X-XSRF-TOKEN': csrf, 'Origin': route['desc'], 'X-OUF-Principal-ID': 'forged'}
    event = dict(eventId='19fb02c1-b3ea-4bc4-8fb3-842b0b95c1ce', reason='Dipendenza ripristinata e verificata.')
    engine = gw.mediate(route, token, event, headers, mtls=False)
    assert b'x-ouf-principal-id' not in engine.headers
    assert engine.headers[b'x-xsrf-token'] == csrf.encode() and engine.headers[b'cookie'] == cookie.encode()
    assert json.loads(engine.body) == event
    exhausted = {event['eventId']}

    def semantic(request):
        body = json.loads(request.body)
        if (request.headers[b'cookie'] != cookie.encode() or request.headers[b'x-xsrf-token'] != csrf.encode()
                or body['eventId'] not in exhausted):
            return 403
        exhausted.remove(body['eventId'])
        return 204

    assert semantic(engine) == 204
    assert semantic(gw.mediate(route, token, event, headers)) == 403
    for changed in [{'X-CSRF-TOKEN': csrf}, {'X-XSRF-TOKEN': [csrf, csrf]},
                    {'X-XSRF-TOKEN': 'different'}, {'Cookie': cookie + 'x'}, {'Origin': 'https://other.invalid'},
                    {'Origin': ''}, {'X-XSRF-TOKEN': ''},
                    {'Cookie': cookie + '; ' + cookie}, {'Cookie': [cookie, cookie]}, {'Cookie': 'session=' + csrf},
                    {'X-CSRF-TOKEN': ''}]:
        with pytest.raises(lua.Denied):
            gw.mediate(route, token, event, {**headers, **changed})
    full = json.dumps(dict(event, reason='è' * 512)).encode().ljust(8192)
    assert gw.mediate(route, token, event, headers, raw=full).body == full
    with pytest.raises(lua.Denied):
        gw.mediate(route, token, event, headers, raw=full + b' ')
    for claims, body, session in [(dict(lua.workload(), scope=scope), event, headers),
                                  (lua.human(), event, headers), (token, event, {}),
                                  (token, event, {'Cookie': cookie}), (token, event, {'X-CSRF-TOKEN': csrf}),
                                  (token, event, {'Cookie': cookie, 'X-XSRF-TOKEN': csrf}),
                                  (token, dict(event, eventId='other'), headers),
                                  (token, dict(event, reason='x' * 513), headers),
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
        source = model['source']
        csv_source = source['sourceId'] if source['mode'] == 'CSV' else None
        for _ in range(2):
            assert gw.delegated(routes, 'read', read, tenant=model['tenant'], csv_source=csv_source) == read
        leaves = model['plan']['leaves']
        if name == 'liste':
            assert {x['nativeList']['kind'] for x in leaves if 'nativeList' in x} == {'LIST', 'CONCEPT'}
            with pytest.raises(lua.Denied):
                gw.delegated(routes, 'read', dict(read, contract='ouf.row-model.v1'), csv_source=csv_source)
        else:
            changed = [[x['field'], x['alternatives'][0]] for x in leaves if x['alternatives']]
            assert H([model['result']['binding']['basisHash'], 0, changed]) == intent['readingHash']
        with pytest.raises(lua.Denied):
            gw.delegated(routes, 'read', dict(read, view='COMPARE', offset=0), csv_source=csv_source)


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
    # Keep the reduced fixtures intact. Adding lotOccurrence binds new payload and manifest hashes.
    deliveries = list(handoffs(lot, outcome))
    negotiated = dict(outcome, handoffsHash=H([d['item'] for d in deliveries]))
    negotiated['outcomeHash'] = H({k: v for k, v in negotiated.items() if k != 'outcomeHash'})
    sent = forward(routes, 'udp-lot-outcomes', negotiated)
    assert sent.body == forward(routes, 'onboarding-lot-outcomes', negotiated).body
    for handoff in deliveries:
        ident = handoff['item']['handoffId']
        for duplicate in (False, True):
            forwarded = forward(routes, 'lot-handoffs', handoff, headers={'Idempotency-Key': ident})
            assert forwarded.headers[b'idempotency-key'] == ident.encode()
            assert (ident in durable) == duplicate
            assert durable.setdefault(ident, forwarded.body) == forwarded.body
    assert len(durable) == outcome['handoffCount']
    manifest = [json.loads(durable[key])['item'] for key in sorted(durable)]
    assert H(manifest) == json.loads(sent.body)['handoffsHash']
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
        received = json.loads(forward(routes, action, **dict(request(action), body=body)).body)
        lot = received['lot']
        if (lot['scope']['sourceId'], lot['ingestionRunId']) not in grants:
            raise PermissionError
        return received

    for action in ('udp-lot-outcomes', 'onboarding-lot-outcomes', 'lot-handoffs', 'lot-distinct'):
        body = request(action)['body']
        assert deliver(action, body) == body
        for lot in (dict(expected, scope=dict(expected['scope'], sourceId='other')),
                    dict(expected, ingestionRunId=gw.uid())):
            with pytest.raises(lua.Denied if lot['scope'] != expected['scope'] else PermissionError):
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
        expected = 2**21 if name == 'propose' else 65536
        assert plugins['client-control']['max_body_size'] == plugins['request-validation']['max_req_body_size'] == expected
    with pytest.raises(lua.Denied):
        forward(routes, 'handoff-outcomes', query=dict(request('handoff-outcomes')['query'], limit='0'))


def test_compatibility_and_segregated_archive(routes):
    proofs = {}
    source = vector('esempi/attesa')['source']['sourceId']

    def attest(action, candidate):
        body = json.loads(forward(routes, action, candidate).body)
        bundle = body['mapping']
        if bundle['scope']['sourceId'] != source or body['publication']['scope'] != bundle['scope']:
            raise PermissionError
        assert H({k: v for k, v in bundle.items() if k != 'bundleHash'}) == bundle['bundleHash']
        assert H(body['evidence']['manifest']) == bundle['model']['catalog']['hash']
        consumer = 'UDP' if action.startswith('udp-') else 'INGESTION_RUNTIME'
        return proofs.setdefault(consumer, dict(consumer=consumer, attestationRef=gw.uid(),
                                  configurationHash=body['publication']['configurationHash'],
                                  configRevision=body['publication']['configRevision'],
                                  bundleHash=bundle['bundleHash'], compatible=True, expiresAt='2030-01-01T00:00:00Z'))

    for action in ('ingestion-mapping-compatibility', 'udp-mapping-compatibility'):
        doc = request(action)['body']
        assert attest(action, doc) == attest(action, doc)
        with pytest.raises(lua.Denied):
            forward(routes, action, doc, claims={'tenant_id': 'other'})
        changed = dict(doc['mapping'], scope=dict(doc['mapping']['scope'], sourceId='wrong'))
        with pytest.raises(lua.Denied):
            attest(action, dict(doc, mapping=changed))
        with pytest.raises(lua.Denied):
            attest(action, dict(doc, mapping=changed, publication=dict(doc['publication'], scope=changed['scope']),
                                    evidence=dict(doc['evidence'], scope=changed['scope'])))
    assert set(proofs) == {'INGESTION_RUNTIME', 'UDP'}
    assert len({(p['configurationHash'], p['bundleHash'], p['configRevision']) for p in proofs.values()}) == 1
    for caller in ('ingestion', 'udp'):
        forward(routes, 'publication-active', caller=caller, **request('publication-active'))
    query = request('mapping-evidence')['query']
    assert query['bundleRef'] == doc['mapping']['scope']['bundleRef']
    for denied in [dict(caller='udp'), dict(claims={'scope': RESOLVE})]:
        with pytest.raises(lua.Denied):
            forward(routes, 'mapping-evidence', query=query, **denied)
    forward(routes, 'mapping-evidence', query=query)
    assert doc['evidence']['model']['result']['approval']['receiptRef'] == doc['mapping']['model']['approval']['receiptRef']


def test_distinct_codes_and_authorized_pair(routes):
    doc = request('lot-distinct')['body']
    q = json.loads(forward(routes, 'lot-distinct', doc).body)
    assert q['field'] == '/tono' and q['distinctRef'] == 'synthetic:distinct'
    assert q['distinctHash'] == H(['Z'])
    check = request('codelist')['body']
    for values in ([dict(code='Z', count=1)], [dict(code='01', description='Blu'), dict(code='02', description='Verde')]):
        criterion = 'PAIR' if 'description' in values[0] else 'NOTATION'
        command = dict(check, criterion=criterion, values=values)
        assert json.loads(forward(routes, 'codelist', command).body) == command
    for bad in (dict(command, descriptionField='/text'), dict(command, values=[dict(code='01')]),
                dict(command, values=[dict(values[0], count=1), values[1]])):
        with pytest.raises(lua.Denied):
            forward(routes, 'codelist', bad)


def test_feed_zero_cursor_point_read_and_grants(routes):
    query = dict(sourceId='prisma-gestione', ingestionRunId='bdfdcd04-809f-51d1-af67-eef88eb20adb', after='0', limit='100')
    item = dict(position=12, handoffId='api:' + 'a' * 64, outcome='APPLIED', sourceObjectId='r7',
                sourceRevision='3', urbanObjectId='b93f0906-42ed-4db4-bf76-775779464507')
    grants = {(query['sourceId'], query['ingestionRunId'])}

    def udp(q, point=False):
        if point:
            forward(routes, 'handoff-read', target=POINT + item['handoffId'])
        else:
            forward(routes, 'handoff-outcomes', query=q)
        if (q['sourceId'], q['ingestionRunId']) not in grants:
            raise PermissionError
        if point:
            return dict(conclusions=[])
        return dict(schema='ouf.udp-handoff-outcomes.v1', items=[item], hasMore=False, nextAfter=12)

    page = udp(query)
    assert page['nextAfter'] == page['items'][0]['position'] and 'conclusions' not in page
    assert udp(query, point=True) == {'conclusions': []}
    udp(dict(query, limit='200'))
    for invalid in [dict(after=v) for v in ('', '-1', '+1', '1e0', '1.0', 'x')] + [
            dict(limit='201'), dict(limit='0'), dict(limit='1.0'), dict(ingestionRunId='invalid')]:
        with pytest.raises(lua.Denied):
            udp(dict(query, **invalid))
    with pytest.raises(lua.Denied):
        udp(dict(query, sourceId='wrong'))
    with pytest.raises(PermissionError):
        udp(dict(query, ingestionRunId=gw.uid()))
    grants.clear()
    with pytest.raises(PermissionError):
        udp(query, point=True)
    for suffix in ('outcomes', 'api:ff', 'api:' + 'a' * 65, 'api:' + 'a' * 64 + '?sourceId=wrong'):
        with pytest.raises(lua.Denied):
            forward(routes, 'handoff-read', target=POINT + suffix)


def test_handoff_key_occurrence_and_durable_receipt(routes):
    doc = request('lot-handoffs')['body']
    for key in (None, '', ' ', 'a,b', ['a', 'b']):
        with pytest.raises(lua.Denied):
            forward(routes, 'lot-handoffs', doc, headers={} if key is None else {'Idempotency-Key': key})
    key = doc['item']['handoffId']
    saved = {}

    def udp(handoff):
        wire = forward(routes, 'lot-handoffs', handoff, headers={'Idempotency-Key': key})
        identity = wire.headers[b'idempotency-key']
        received = json.loads(wire.body)
        assert H(received['payload']) == received['item']['payloadHash']
        digest, ref = saved.setdefault(identity, (H(received), gw.uid()))
        return ref if digest == H(received) else 409

    assert udp(doc) == udp(doc)
    assert udp(dict(doc, item=dict(doc['item'], lineageId=gw.uid()))) == 409
    for payload in [dict(record={}), dict(doc['payload'], lotOccurrence={}),
                    dict(doc['payload'], lotOccurrence=dict(doc['payload']['lotOccurrence'], ordinal=-1))]:
        with pytest.raises(lua.Denied):
            udp(dict(doc, payload=payload))


@pytest.mark.parametrize('action', ['catalog', 'catalog-changed', 'assess', 'attest', 'csv-evidence',
                                    'codelist', 'lot-handoffs', 'onboarding-lot-outcomes', 'udp-lot-outcomes'])
def test_service_bounds_and_mtls(routes, action):
    route = routes[1]['row-model-' + action]
    labels = route['labels']
    model = vector('casi-riferimento/prima')['model']
    ids = dict(practiceRef=gw.uid(), analysisId=model['analysisId'], expectedVersion=1)
    doc = {'catalog': None, 'catalog-changed': dict(eventId=gw.uid(), catalog=model['catalog'], generation='1'),
           'assess': dict(ids, basis={k: v for k, v in model.items() if k != 'result'}),
           'attest': dict(ids, model=model, manifest=vector('catalogo'), generation='1')}.get(action)
    data = request(action) if action in BORDERS else dict(body=doc)
    claims = dict(lua.workload(), tenant_id=model['tenant'], scope=labels['ouf-capability'],
                  azp=labels['ouf-' + labels['ouf-caller'] + '-workload'])
    claims['source_id'] = model['source']['sourceId']
    headers = data.get('headers', {})
    limit = 65536 if action in ('catalog-changed', 'csv-evidence') else 2 * 1024 * 1024
    assert route['plugins']['client-control']['max_body_size'] == (0 if action == 'catalog' else limit)
    if action != 'catalog':
        full = json.dumps(data['body']).encode().ljust(limit)
        assert gw.mediate(route, claims, data['body'], headers, raw=full).body == full
        with pytest.raises(lua.Denied):
            gw.mediate(route, claims, data['body'], headers, raw=full + b' ')
    for token, mtls in ((claims, False), (dict(claims, scope='wrong'), True), (dict(claims, azp='wrong'), True)):
        with pytest.raises(lua.Denied):
            gw.mediate(route, token, data['body'], headers, mtls=mtls)


@pytest.mark.parametrize('action', ['project', 'propose', 'read', 'reconcile'])
def test_v2_delegation_on_each_route(routes, action):
    intent = vector('intento')
    model = vector('casi-riferimento/prima')['model']
    common = dict(batchId=intent['propose']['batchId'], analysisId=model['analysisId'],
                  unitProfileRef=model['source']['unitProfileRef'])
    args = dict(intent, project=dict(common, expectedVersion=0),
                read=dict(common, practiceRef=intent['propose']['practiceRef'], contract=model['contract'],
                          view='ROW_MODEL'))[action]
    for options in (dict(client='other'), dict(corrupt=True), dict(mtls=False), dict(scope='other'),
                    dict(uri=gw.ONBOARDING + action + '?sourceId=wrong')):
        with pytest.raises(lua.Denied):
            gw.delegated(routes, action, args, tenant=model['tenant'], **{'scope': RIGHTS, **options})
    with pytest.raises(lua.Denied):
        gw.delegated(routes, action, dict(args, sourceId='wrong'), scope=RIGHTS)


def test_source_grants_are_rechecked_by_the_owner(routes):
    model = vector('esempi/attesa')
    source = model['source']['sourceId']
    bundle = vector('esempi/bundle-attesa')
    other = vector('esempi/bundle-liste')
    registry = {b['scope']['bundleRef']: b['scope']['sourceId'] for b in (bundle, other)}
    grants = {source}

    def owner(action, **options):
        sent = forward(routes, action, **options)
        if action == 'codelist':
            command = json.loads(sent.body)
            actual = command['sourceId']
            if command['profileHash'] != H(model['source']) or actual != source:
                raise PermissionError
        elif action == 'publication-active':
            actual = options['target'].removeprefix(ACTIVE).removesuffix('/active')
        else:
            actual = registry[options['query']['bundleRef']]
        if actual not in grants:
            raise PermissionError
        return actual

    for action in ('mapping-bundle', 'publication', 'mapping-evidence', 'publication-active', 'codelist'):
        assert owner(action, **request(action)) == source
        wrong = other['scope']['sourceId']
        if action == 'publication-active':
            invalid = dict(target=ACTIVE + wrong + '/active')
        elif action == 'codelist':
            invalid = dict(body=dict(request(action)['body'], sourceId=wrong))
        else:
            invalid = dict(query=dict(bundleRef=other['scope']['bundleRef']))
        with pytest.raises(lua.Denied if action in ('publication-active', 'codelist') else PermissionError):
            owner(action, **invalid)
    grants.clear()
    with pytest.raises(PermissionError):
        owner('mapping-evidence', **request('mapping-evidence'))


def test_reader_vectors():
    root = ROOT.with_name('ouf.csv-reader-proofs.v1')
    raw = (root / '01.json').read_bytes()
    assert sha256(raw).hexdigest() == 'eafa90c6a3246340dbf78dd7cf2b416c8816c97ef710c0481bcd984eb1e5f2cd'
    v = json.loads(raw)
    hashes = json.loads((root / 'impronte.json').read_bytes())
    assert (root / 'vectors/01-intero-data.csv').read_bytes() == v['csv'].encode()
    for key in ('source', 'transport', 'proofs'):
        assert json.loads((root / f'vectors/01-{key}.json').read_bytes()) == v[key]
    p = v['proofs']
    assert hashes == dict(fileHash='sha256:' + sha256(v['csv'].encode()).hexdigest(),
                          schemaHash=H({k: v['source'][k] for k in ('schemaVersion', 'projection')}),
                          profileHash=H(v['source']), fullHash=H(p), proofHash=H(v['transport']),
                          columnHashes=[H([p['contract'], p['profileHash'], c]) for c in p['columns']],
                          bindingSchemaSha256='sha256:' + sha256((root / 'binding.schema.json').read_bytes()).hexdigest(),
                          bindingVectorSha256='sha256:' + sha256((root / 'vectors/02-binding.json').read_bytes()).hexdigest())
    assert hashes['proofHash'] == v['proofHash']


def test_reader_disabled_bundle(tmp_path):
    gw.generate(tmp_path, '1'*40, '.github/workflows/ci.yml', '11', include_analysis_batch_start=True,
                include_row_model=True, include_row_model_v2=True)
    assert sha256(historical_ths_bundle(tmp_path)['bundle.json']).hexdigest() == (
        'bea0057949ad4aa504ec148195f6881f041ccc5fb5f32857cef048308740502b')
