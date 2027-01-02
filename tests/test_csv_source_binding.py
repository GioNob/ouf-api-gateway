"""Convention 48. Real generated hooks, synthetic identities and owner boundary."""
import base64
from copy import deepcopy
import json
from pathlib import Path
from urllib.parse import urlencode

import pytest

from tests import test_csv_discovery_gateway as draft
from tests.test_csv_discovery_gateway import typed_routes
from tests import test_csv_execution_gateway as csv, test_row_model_gateway as gw
from tests import test_row_model_qualification as q, test_row_model_v2_gateway as v2
from tests.test_execute_delegation import Denied, Engine, human, proof, workload

FILE = 'onboarding-managed-file-read'
HEADER = 'X-OUF-Source-Binding'
BINDING = HEADER.lower().encode()
CONFIRM = {
    'lot-candidate': ('ingestion-or-udp', dict(scope=csv.SCOPE, candidateHash=csv.PREFLIGHT['candidateHash'],
                                        evidenceHash=csv.PREFLIGHT['evidenceHash'])),
    'lot-run': ('udp', dict(ingestionRunId=csv.LOT['ingestionRunId'], sourceId=csv.SCOPE['sourceId'], operation='RAW')),
}
OPAQUE = {'publication', 'mapping-bundle', 'mapping-evidence', 'file',
          'authorization-ingestion-decision', 'onboarding-ingestion-decision'}
API_ONLY = {'handoff-read', 'handoff-outcomes', 'lot-distinct', 'udp-authorization-decision',
            'udp-authorization-decision-lookup'}
OTHER = 'csv-other'


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    return gw.release_routes(tmp_path_factory, True, v2=True, exchange=True)


@pytest.mark.parametrize('exchange', [False, True])
@pytest.mark.parametrize('extensions', [False, True])
def test_reserved_header_entire_bundle(tmp_path, exchange, extensions):
    gw.generate(tmp_path, '1'*40, '.github/workflows/ci.yml', '11', include_analysis_batch_start=True,
                include_source_api_conversation=True, include_row_model=True, include_row_model_v2=True,
                include_row_model_exchange=exchange, include_schema_change=extensions,
                include_handoff_outcome_read=extensions)
    resources = json.loads((tmp_path / 'bundle.json').read_bytes())['resources']
    all_routes = {r['id']: r['body'] for r in resources if r['kind'] == 'routes'}
    assert {FILE, 'r4a-onboarding-ingestion-configuration-read'} <= all_routes.keys()
    engine = Engine(workload())
    mixed = b'X-oUf-SoUrCe-BiNdInG'
    duplicates = engine.lua.table_from([b'OWNER', b'other'])
    for name, route in all_routes.items():
        plugins = route['plugins']
        hook = plugins['serverless-pre-function']
        if hook['phase'] in ('header_filter', 'body_filter'):
            hook = plugins['serverless-post-function']
        assert hook['phase'] in ('rewrite', 'access') and not hook.get('_meta'), name
        # Execute the very first request function in isolation. An unrelated
        # authentication failure further down the chain must never pass this test.
        check = engine.lua.execute(hook['functions'][0].encode())
        engine.headers = {b'x-unrelated': b'OWNER'}
        assert check(None, None) is None, name
        for headers in ({mixed: b'OWNER'}, {BINDING: duplicates}, {mixed: b'', BINDING: b'OWNER'}):
            engine.headers = headers
            with pytest.raises(Denied, match='400'):
                check(None, None)


def candidate():
    doc = q.candidate()
    source = doc['mapping']['scope']['sourceId']
    pub = doc['publication']
    pub['source'].update(sourceKind='INTERNAL_MANAGED', acquisitionMode='MANAGED')
    pub['semanticMapping']['sourceType']['sourceId'] = source
    pub['extractionProfile']['runtime']['udp']['materialization']['properties'] = [
        dict(propertyIri=leaf['target']['propertyIri'], authorityOrder=[OTHER, source])
        for leaf in doc['mapping']['include']]
    pub['extractionProfile']['runtime']['execution'].update(
        sourceSchemaId=source, acquisitionMode='INTERNAL_MANAGED_CSV')
    evidence = doc['evidence']
    del evidence['thsApproval']['version']
    evidence['thsApproval'].update({k: evidence['nativeDecision'][k] for k in ('decisionId', 'configurationHash')})
    lot = q.vectors('lot-control')
    asset = doc['asset'] = dict(lot['asset'], rowGroups=[r['lotOccurrence']['group'] for r in lot['csvRows']])
    for part in (doc['mapping'], evidence['model']):
        part['source'].update(mode='CSV', unitProfileRef=asset['unitProfileRef'])
    evidence['model']['source']['observed'] = dict(fileHash=asset['fileHash'], rowCount=len(asset['rowHashes']))
    return doc


def samples():
    source = q.event()['sourceId']
    for action, (_, _, _, doc) in (csv.READS | csv.WRITES).items():
        yield action, (csv.SCOPE['sourceId'], doc, {}, '')
    for action, (_, doc) in CONFIRM.items():
        yield action, (csv.SCOPE['sourceId'], doc, {}, '')
    for action, doc in q.controls():
        if action == 'udp-onboarding-install':
            c = candidate()
            c['evidence']['attestations'] = doc['candidate']['evidence']['attestations']
            doc.update(candidate=c, asset=c['asset'])
        key = {'Idempotency-Key': doc['eventId']}
        yield action, (doc['sourceId'], doc, key, '')
        lookup = {name: doc[name] for name in ('eventId', 'tenant', 'sourceId')}
        yield action + '-lookup', (doc['sourceId'], dict(lookup, bodyHash=v2.H(doc)), key, '')
    for owner in ('onboarding', 'authorization'):
        yield owner + '-ingestion-decision', (source, None, {}, '?scopeHash=' + 'a'*64)
    for action in v2.BORDERS.keys() - {'csv-evidence', 'codelist', 'lot-handoffs'}:
        req = v2.request(action)
        uri = '?' + urlencode(req['query']) if 'query' in req else req.get('target', '')
        body = candidate() if action.endswith('-mapping-compatibility') else req.get('body')
        yield action, (source, body, req.get('headers', {}), uri)
    lot = q.vectors('lot-control')
    row = csv.ROW
    item = dict(lot['handoff']['body']['item'], handoffId=csv.ID, sourceObjectId=row['sourceObjectId'])
    payload = dict(handoffId=item['handoffId'], lotOccurrence=row['lotOccurrence'],
                   sourceIdentity=dict(sourceId=csv.SCOPE['sourceId'], sourceObjectId=row['sourceObjectId']),
                   ingestionRunId=csv.LOT['ingestionRunId'], publicationRef=csv.SCOPE['bundleRef'],
                   contractRefs=dict(bundleRef=csv.SCOPE['bundleRef']))
    item['payloadHash'] = v2.H(payload)
    body = dict(lot['handoff']['body'], lot=csv.LOT, item=item, payload=payload)
    key = {'Idempotency-Key': 'handoff:' + row['sourceObjectId'][7:]}
    yield 'lot-handoffs', (csv.SCOPE['sourceId'], body, {**lot['csvHeaders'], **key}, '')
    raw = lot['raw']
    yield 'raw', (source, raw['request'], raw['headers'], '')
    yield 'file', (source, None, {}, '?ref=object%3A%2F%2Fmanaged%2Ffile.csv')


CASES = dict(samples())


def route_id(action):
    return {'file': FILE, 'raw': q.RAW_ID}.get(action, 'row-model-' + action)


def send(routes, action, claim=None, *, extra=None, token=None, body=None, role=None, uri=None, **options):
    r = routes[route_id(action)]
    labels = r['labels']
    source, sample, headers, target = CASES[action]
    if claim == 'correct':
        claim = source
    role = role or labels['ouf-caller'].split('-or-')[0]
    claims = dict(workload(), tenant_id=csv.SCOPE['tenant'], source_id=claim, acr='1',
                  azp=labels['ouf-' + role + '-workload'], scope=r['plugins']['openid-connect']['required_scopes'][0])
    claims.update(token or {})
    body = sample if body is None else body
    if action == 'lot-preflight':
        body = dict(body, onboardingClient=labels['ouf-onboarding-workload'])
    if action in csv.WRITES:
        headers = {'Idempotency-Key': csv.digest(body)}
    target = target if target.startswith('/') else r['uri'] + target
    return gw.mediate(r, claims, body, {**headers, **(extra or {})}, uri=uri or target, **options)


@pytest.mark.parametrize('action', sorted(CASES))
def test_four_claims_and_spoofing(routes, action):
    for claim in ('correct', OTHER, None, 'bad claim', '', False, ['other'], '\u2003', 'a\u00a0b'):
        if claim is None:
            allowed = action not in API_ONLY
        else:
            allowed = action not in CONFIRM and (claim == 'correct' or (claim == OTHER and action in OPAQUE | {'handoff-read'}))
        if not allowed:
            with pytest.raises(Denied):
                send(routes, action, claim)
            continue
        result = send(routes, action, claim)
        assert result.headers.get(BINDING) == (b'OWNER' if claim is None else None)
        assert b'authorization' in result.headers
        with pytest.raises(Denied):
            send(routes, action, claim, extra={HEADER: 'OWNER'})


@pytest.mark.parametrize('action', sorted(CASES.keys() - API_ONLY))
def test_a04_a05_a06(routes, action):
    r = routes[route_id(action)]
    scope, = r['plugins']['openid-connect']['required_scopes']
    send(routes, action)
    for change in (dict(scope=scope+' extra'), dict(scope='other'), dict(aud='wrong'), dict(exp=999),
                   dict(client_id='wrong'), dict(iss='wrong'), dict(tenant_id=None)):
        with pytest.raises(Denied):
            send(routes, action, token=change)
    with pytest.raises(Denied):
        send(routes, action, certificate='semantic')
    # Ingestion takes only sourceId. The authenticated token supplies the tenant.
    if action not in OPAQUE | {'raw', 'publication-active', 'lot-run', 'ingestion-quarantines'}:
        with pytest.raises(Denied):
            send(routes, action, token=dict(tenant_id=gw.uid()))


def test_source_id_unicode_and_bytes(routes):
    for source in ('fonte-東京', 'é'*2048, '\U0001f600'*1024):
        assert BINDING not in send(routes, 'file', source).headers
    for bad in ('\x1c', '\x7f', '\x85', '\x9f', '\u1680', '\u2007', '\u2028', '\u2029',
                '\u202f', '\u205f', '\u3000', 'é'*2048):
        with pytest.raises(Denied):
            send(routes, 'file', 'a' + bad)
        with pytest.raises(Denied):
            send(routes, 'raw', body=dict(CASES['raw'][1], sourceId='a' + bad))
    # cjson may pass through invalid bytes. Exercise the same Lua predicate
    # directly because Python's JSON serializer emits valid UTF-8.
    engine = Engine(workload())
    code = Path(__file__).parents[1] / 'tools/lua/source_branch.lua'
    valid = engine.lua.execute(code.read_bytes() + b'\nreturn valid_source_id')
    for invalid in (b'\x80', b'\xc0\xaf', b'\xe2\x80', b'\xed\xa0\x80', b'\xf4\x90\x80\x80'):
        assert not valid(invalid)


@pytest.mark.parametrize('action', CONFIRM)
def test_confirmation(routes, action):
    caller, body = CONFIRM[action]
    route = routes[route_id(action)]
    assert route['uri'] == '/api/internal/v1/onboarding/' + action + 's/resolve'
    assert route['labels']['ouf-caller'] == caller
    assert route['plugins']['openid-connect']['required_scopes'] == ['ouf.onboarding.' + action + '.read']
    assert route['upstream']['timeout'] == routes['row-model-udp-lot-head-ingestion']['upstream']['timeout']
    assert route['plugins']['client-control']['max_body_size'] == 4096
    raw = gw.wire(body).ljust(4096)
    for role in ('ingestion', 'udp', 'onboarding', 'mcp', 'authorization', 'semantic'):
        if role not in caller.split('-or-'):
            with pytest.raises(Denied):
                send(routes, action, role=role, certificate=role)
            continue
        sent = send(routes, action, raw=raw, role=role, certificate=role)
        assert sent.body == raw and sent.headers[BINDING] == b'OWNER'
        assert bearer(sent)['azp'] == route['labels']['ouf-' + role + '-workload']
        other = 'udp' if role == 'ingestion' else 'ingestion'
        for change in (dict(certificate=other), dict(mtls=False), dict(claim='correct'),
                       dict(token=dict(client_id=route['labels']['ouf-' + other + '-workload']))):
            with pytest.raises(Denied):
                send(routes, action, role=role, **change)
    for changes in (dict(extra={'Idempotency-Key': 'bad'}), dict(body=dict(body, extra=0)), dict(raw=raw+b' '),
                    dict(body={}), dict(body=dict(body, operation='READ')), dict(uri=route['uri']+'?q=x')):
        with pytest.raises(Denied):
            send(routes, action, **changes)
    if action == 'lot-run':
        for operation in ('RAW', 'HANDOFF', 'OUTCOME', 'PROMOTE'):
            send(routes, action, body=dict(body, operation=operation))
    else:
        with pytest.raises(Denied):
            send(routes, action, body=dict(body, scope=dict(body['scope'], extra=True)))


def test_file(routes):
    r = routes[FILE]
    assert r['uri'] == '/internal/object-storage/v1/content'
    assert r['labels']['ouf-capability'] == 'ouf.object-storage.content.read'
    assert r['plugins']['openid-connect']['required_scopes'] == ['ouf.internal.object-storage.read']
    send(routes, 'file')
    assert BINDING not in send(routes, 'file', 'correct', role='onboarding').headers
    with pytest.raises(Denied):
        send(routes, 'file', token=dict(acr=None))
    for claim in (None, 'correct'):
        for scope in ('ouf.object-storage.content.read', 'ouf.internal.object-storage.read ouf.object-storage.content.read'):
            with pytest.raises(Denied):
                send(routes, 'file', claim, token=dict(scope=scope))
        for query in ('', '?ref=object://a&ref=object://b', '?ref=other', '?ref=object://a&x=1'):
            with pytest.raises(Denied):
                send(routes, 'file', claim, uri=r['uri']+query)
    with pytest.raises(Denied):
        send(routes, 'file', role='onboarding')


def test_a01_a02_a18(routes):
    for action in ('udp-onboarding-install', 'ingestion-mapping-compatibility', 'udp-mapping-compatibility'):
        for path in ('publication.source.sourceId', 'publication.semanticMapping.sourceType.sourceId',
                     'publication.extractionProfile.runtime.execution.sourceSchemaId',
                     'mapping.scope.tenant', 'mapping.scope.bundleVersion', 'mapping.scope.sourceId',
                     'evidence.scope.typeCode', 'evidence.scope.bundleRef', 'evidence.model.source.sourceId',
                     'evidence.nativeDecision.sourceId', 'mapping.model.sourceId'):
            doc = deepcopy(CASES[action][1])
            node = doc.get('candidate', doc)
            *keys, field = path.split('.')
            for k in keys:
                node = node[k]
            node[field] = OTHER
            for claim in (None, 'correct'):
                with pytest.raises(Denied):
                    send(routes, action, claim, body=doc)
    for field in ('sourceId', 'tenant', 'typeCode', 'bundleRef', 'bundleVersion'):
        base = dict(csv.BASE, scope=dict(csv.SCOPE, **{field: OTHER}))
        with pytest.raises(Denied):
            send(routes, 'lot-grant', body=dict(csv.GRANT, base=base))
    assert send(routes, 'lot-grant').body == send(routes, 'lot-grant').body
    with pytest.raises(Denied):
        send(routes, 'lot-grant', body=dict(csv.GRANT, publicationId=gw.uid()),
             extra={'Idempotency-Key': csv.digest(csv.GRANT)})
    for field in ('sourceId', 'ingestionRunId', 'publicationRef', 'lotId', 'partitionKey', 'tenant'):
        doc = deepcopy(CASES['lot-handoffs'][1])
        doc['payload'][field] = OTHER
        with pytest.raises(Denied):
            send(routes, 'lot-handoffs', body=doc)


@pytest.mark.parametrize('action', ['ingestion-mapping-compatibility', 'udp-mapping-compatibility',
                                    'udp-onboarding-install'])
@pytest.mark.parametrize('claim', [None, 'correct'])
def test_native_candidate_identity(routes, action, claim):
    doc = deepcopy(CASES[action][1])
    candidate_doc = doc.get('candidate', doc)
    source = candidate_doc['mapping']['scope']['sourceId']
    # Homonyms inside a column's data are never identity or authority evidence.
    column = dict(sourceId=OTHER, typeCode=OTHER, authorityOrder=[OTHER])
    candidate_doc['evidence']['model']['source']['projection']['document'] = {'properties': {'name': column}}
    sent = send(routes, action, claim, body=doc)
    assert json.loads(sent.body) == doc
    pub = candidate_doc['publication']
    extraction = pub['extractionProfile']
    rules = extraction['runtime']['udp']['materialization']['properties']
    assert len(rules) > 1
    for node, key, bad in (
        (pub['semanticMapping']['sourceType'], 'typeCode', OTHER),
        (pub['objectTypes'][0], 'typeCode', OTHER),
        (pub['objectTypes'][0], 'sourceId', OTHER),
        (pub['objectTypes'][0], 'schemaRef', OTHER),
        (candidate_doc['evidence'], 'sourceSchemaRef', OTHER),
        (extraction['runtime']['execution'], 'sourceSchemaRef', OTHER),
        (extraction['runtime']['execution'], 'authorityPolicyRef', OTHER),
        (extraction['runtime']['udp']['materialization'], 'policyRef', OTHER),
        (pub, 'authorityProfile', dict(authorityPolicyRef=candidate_doc['mapping']['authorityPolicyRef'],
                                       rules=[dict(schemaRef=OTHER)])),
        (pub, 'objectTypes', pub['objectTypes'] * 2),
        (pub, 'objectTypes', []),
        (extraction, 'projection', {OTHER: []}),
        (rules[0], 'authorityOrder', [OTHER]),
        (rules[-1], 'authorityOrder', [source + '-suffix']),
        (rules[-1], 'authorityOrder', [source, False]),
        (rules[-1], 'authorityOrder', {'1': source}),
        (rules[-1], 'authorityOrder', []),
        (rules[-1], 'authorityOrder', source),
    ):
        before = node.get(key)
        node[key] = bad
        with pytest.raises(Denied):
            send(routes, action, claim, body=doc)
        if before is None:
            del node[key]
        else:
            node[key] = before


def test_a07_a08_a15(routes):
    for action in ('udp-mapping-compatibility', 'ingestion-mapping-compatibility'):
        assert send(routes, action, body=candidate()).headers[BINDING] == b'OWNER'
        assert BINDING not in send(routes, action, 'correct', body=q.candidate()).headers
        with pytest.raises(Denied):
            send(routes, action, body=q.candidate())
        doc = candidate()
        doc['publication']['source']['sourceKind'] = 'EXTERNAL_API'
        with pytest.raises(Denied):
            send(routes, action, body=doc)
    api = q.vectors('lot-control')['handoff']
    assert send(routes, 'lot-handoffs').headers[BINDING] == b'OWNER'
    with pytest.raises(Denied):
        send(routes, 'lot-handoffs', body=api['body'], extra=api['headers'])
    raw = CASES['raw'][1]
    assert send(routes, 'raw', body=raw).headers[BINDING] == b'OWNER'
    with pytest.raises(Denied):
        send(routes, 'raw', body=dict(raw, runId='invented'))
    with pytest.raises(Denied):
        send(routes, 'raw', body=dict(raw, idempotencyKey='opaque'), extra={'Idempotency-Key': 'opaque'})


def bearer(sent):
    return json.loads(base64.urlsafe_b64decode(sent.headers[b'authorization'].split(b'.')[1] + b'==='))


def test_no_implicit_ths_rule_and_no_fallback(routes):
    # Simulated recipients. Authorization remains outside the Gateway.
    rules = set()

    def authorized(sent, action, mode, veto=False):
        claims = bearer(sent)
        rule = ('csv-execution-v2', claims['tenant_id'], claims['azp'], action)
        return (sent.headers.get(BINDING) == b'OWNER' and 'source_id' not in claims
                and mode == 'CSV' and rule in rules and not veto)

    for action in sorted(CASES.keys() - API_ONLY):
        sent = send(routes, action)
        token = bearer(sent)
        assert 'source_id' not in token
        key = (token['tenant_id'], token['azp'], action)
        rules.add(('csv-draft-v2', *key))
        assert not authorized(sent, action, 'CSV')
        rules.add(('csv-execution-v2', *key))
        assert authorized(sent, action, 'CSV')
        assert not authorized(sent, action, 'CSV', veto=True)
        assert not authorized(sent, action, 'API')
        rules.clear()
        assert not authorized(sent, action, 'CSV')


def test_a02_opaque_selection_at_owner(routes):
    for action in OPAQUE:
        path = routes[route_id(action)]['uri']
        query = CASES[action][3]
        other = ('?scopeHash=' + 'b'*64 if action.endswith('-decision') else
                 '?ref=object%3A%2F%2Fother' if action == 'file' else '?bundleRef=other')
        a = CASES[action][0]
        archive = {path + query: a, path + other: OTHER}
        for claim in (None, 'correct', OTHER):
            for target in archive:
                sent = send(routes, action, claim, uri=target)
                forwarded = sent.lua.globals()[b'ngx'][b'var'][b'request_uri'].decode()
                assert forwarded == target
                # The owner has assigned job A. A valid claim for B never selects OWNER.
                principal = bearer(sent)
                assert principal.get('source_id') == (a if claim == 'correct' else claim)
                allowed = archive[forwarded] == a and principal.get('source_id', a) == a
                assert allowed == (target == path + query and claim != OTHER)


def test_a15_a18_run_before_raw_effect(routes):
    # UDP simulation uses the forwarded run and bearer, then the actual confirmation route.
    raw = CASES['raw'][1]
    expired, wrong = gw.uid(), gw.uid()
    runs = {raw['runId']: (raw['sourceId'], 1030), expired: (raw['sourceId'], 999), wrong: (OTHER, 1030)}
    stored = {}

    def udp(doc):
        sent = send(routes, 'raw', body=doc)
        assert sent.headers[BINDING] == b'OWNER'
        request = json.loads(sent.body)
        lookup = dict(sourceId=request['sourceId'], ingestionRunId=request['runId'], operation='RAW')
        confirmation = send(routes, 'lot-run', body=lookup)
        assert bearer(confirmation)['tenant_id'] == bearer(sent)['tenant_id']
        check = json.loads(confirmation.body)
        source, deadline = runs.get(check['ingestionRunId'], (None, 0))
        if check != lookup or source != check['sourceId'] or deadline <= 1000:
            return 403
        key = sent.headers[b'idempotency-key']
        return 201 if stored.setdefault(key, sent.body) == sent.body else 409

    for run in (gw.uid(), expired, wrong):
        assert udp(dict(raw, runId=run)) == 403
    assert not stored
    assert udp(raw) == udp(raw) == 201
    assert udp(dict(raw, sourceObjectId='other')) == 409 and len(stored) == 1


PRIVATE = {a: (cap, args, ctx) for a, cap, args, ctx in draft.PRIVATE_CSV_CASES}
OTHER_V2 = set(PRIVATE) | {'project', 'catalog', 'terms', 'catalog-changed', 'catalog-changed-retry',
                           'pin', 'source', 'assess', 'attest', 'csv-evidence', 'codelist'}


def existing_call(routes, action, source):
    route = routes[route_id(action)]
    if action in PRIVATE:
        cap, args, context = PRIVATE[action]
        return draft.delegated(route, cap, args, context=context, source=source)
    if action == 'project':
        args = dict(batchId=gw.BATCH, analysisId=draft.CSV['analysisId'], unitProfileRef=gw.UNIT, expectedVersion=0)
        return draft.delegated(route, 'ouf.source.api.prepare', args, source=source)
    scope, = route['plugins']['openid-connect']['required_scopes']
    if action == 'catalog-changed-retry':
        headers = {'Cookie': '__Host-OUF-SEM-XSRF=abc', 'X-XSRF-TOKEN': 'abc', 'Origin': route['desc']}
        return gw.mediate(route, dict(human(), scope=scope, source_id=source),
                          dict(eventId=csv.ID, reason='retry'), headers)
    if action in ('pin', 'source'):
        headers = {'X-OUF-Delegation': proof(dict(human(), tenant_id=draft.TENANT, scope=draft.PREVIEW))}
        return draft.service(route, 'mcp', scope, source=source, uri=route['uri'] + draft.SELECTORS, headers=headers)
    catalog = draft.CSV['catalog']
    model = deepcopy(draft.CSV)
    model['result'].pop('approval', None)
    code = v2.request('codelist')['body']
    docs = {
        'catalog': None,
        'terms': dict(catalog=catalog, generation='test', terms=['urn:test']),
        'catalog-changed': dict(eventId=csv.ID, catalog=catalog, generation='test'),
        'assess': draft.ASSESSMENT,
        'attest': dict(draft.MODEL, model=model, manifest=v2.vector('catalogo'), generation='test'),
        'csv-evidence': v2.request('csv-evidence')['body'],
        'codelist': dict(code, sourceId=draft.SOURCE['sourceId'], values=[dict(x, count=1) for x in code['values']]),
    }
    return draft.service(route, route['labels']['ouf-caller'], scope, docs[action], source=source)


@pytest.mark.parametrize('action', sorted(OTHER_V2))
def test_existing_v2_outside_execution(routes, action):
    explicit = {'managed-review-prepare', 'propose', 'assess', 'attest', 'codelist'}
    for claim in (draft.SOURCE['sourceId'], OTHER, None, 'bad claim', '\u2003', 'a\u202fb'):
        if (claim in ('bad claim', '\u2003', 'a\u202fb') or (claim == OTHER and action in explicit)
                or (claim is None and action == 'project')):
            with pytest.raises(Denied):
                existing_call(routes, action, claim)
        else:
            assert BINDING not in existing_call(routes, action, claim).headers


def inventory(routes):
    selected = {k: r for k, r in routes.items() if r.get('labels', {}).get('ouf-mediation') == 'row-model-v2'}
    assert set(selected) == {route_id(a) for a in CASES.keys() | OTHER_V2}
    for action in sorted(CASES.keys() | OTHER_V2):
        route = selected[route_id(action)]
        labels = route['labels']
        profile = labels.get('ouf-source-profile')
        expected = ('csv' if action in CONFIRM else 'dual' if action in CASES.keys() - API_ONLY else None)
        assert profile == expected
        access = {'csv': 'CSV', 'dual': 'API + CSV'}.get(profile, 'API')
        if action in OTHER_V2 and action != 'project':
            access = 'D-147'
            if action in ('read', 'reconcile', 'propose', 'assess', 'attest', 'codelist'):
                access = 'API + D-147'
            if action in ('catalog', 'terms', 'catalog-changed'):
                access = 'Tenant'
            if action == 'catalog-changed-retry':
                access = 'HUMAN'
        caller = labels.get('ouf-caller', 'mcp').replace('-or-', ' / ')
        if action == 'file':
            caller = 'ingestion / onboarding (API)'
        scopes = route['plugins']['openid-connect'].get('required_scopes') or [labels['ouf-api-scope']]
        if labels.get('ouf-csv-scope'):
            scopes = scopes + [labels['ouf-csv-scope']]
        uri = route['uri']
        if action == 'publication-active':
            uri = uri.replace('*', '{sourceId}/active')
        if action == 'handoff-read':
            uri = uri.replace('*', '{handoffId}')
        oauth = '` / `'.join(scopes)
        yield f"| {access} | {route['methods'][0]} `{uri}` | {caller} | `{oauth}` |"


def test_route_inventory(routes):
    doc = Path(__file__).parents[1] / 'docs/ROW_MODEL_GATEWAY.md'
    table = doc.read_text(encoding='utf-8').split('<!-- source-branches -->')
    assert len(table) == 3
    assert table[1].strip().splitlines()[2:] == list(inventory(routes))



PIN_PRACTICE = gw.uid()


def reader_server(typed_routes, action, caller, *, search=False):
    """Run the owner response hook of a pin or source read on synthetic owner answers."""
    from jsonschema import Draft7Validator, FormatChecker
    route = deepcopy(typed_routes['row-model-' + action])
    post = route['plugins']['serverless-post-function']
    assert post['phase'] == 'access'
    assert route['plugins']['limit-count']['_meta']['priority'] > -2000
    response = post['functions'].pop()
    headers = {}
    if caller == 'mcp':
        headers['X-OUF-Delegation'] = proof(dict(human(), tenant_id=draft.TENANT, scope=draft.PREVIEW))
    unit = draft.VECTOR['transport']['unitProfileRef']
    target = route['uri'] + f"?profileId={unit['profileId']}&profileVersion={unit['profileVersion']}"
    if action == 'pin':
        unit = draft.VECTOR['transport']['unitProfileRef']
        target = route['uri'] + f"?profileId={unit['profileId']}&profileVersion={unit['profileVersion']}"
        if not search:
            target += f'&practiceRef={PIN_PRACTICE}&batchId={gw.BATCH}&analysisId={gw.uid()}&expectedRevision=0'
    engine = draft.service(route, caller, draft.PIN_READ, source=None, headers=headers, uri=target)
    with pytest.raises(Denied):
        draft.service(route, caller, draft.PIN_READ, source=None, headers={**headers, HEADER: 'forged'},
                      uri=target)
    lua = engine.lua
    guard = lua.execute(response.encode())
    ngx = lua.globals()[b'ngx']
    ctx = engine.request_context
    assert bool(ctx[b'ouf_technical_pin']) == (caller == 'semantic')
    encode = engine.modules[b'cjson.safe'][b'encode']
    def check(schema, doc):
        validator = Draft7Validator(json.loads(encode(schema)), format_checker=FormatChecker())
        return validator.is_valid(json.loads(encode(doc)))

    engine.modules[b'apisix.core'][b'schema'] = lua.table_from({b'check': check})
    logs = []
    ngx[b'log'] = lambda *args: logs.append(args)

    lua.globals()[b'os'][b'getenv'] = {b'OUF_CODELIST_CLIENT_CERT': b'cert', b'OUF_CODELIST_CLIENT_KEY': b'key'}.get
    def serve(raw, expected, *, status=200, **extra):
        output = []
        ngx[b'print'] = output.append
        ngx[b'header'] = lua.table()
        from io import BytesIO
        data = BytesIO(raw)
        def read(n):
            assert 0 < n <= 16384
            return data.read(min(n, 7) if data.tell() == 0 else n) or None
        def request(_, req):
            assert req[b'path'] == ngx[b'var'][b'request_uri']
            assert req[b'headers'][b'Authorization'] == engine.headers[b'authorization']
            assert bool(req[b'headers'][b'X-OUF-Source-Api-Receipt']) == (caller == 'mcp')
            h = {'Content-Length': str(len(raw)), **extra}
            return lua.table_from({b'status': status, b'body_reader': read,
                                   b'headers': lua.table_from({k.encode(): v.encode() for k,v in h.items() if v})})
        def connect(_, opts):
            assert opts[b'ssl_verify'] and opts[b'ssl_server_name'] == opts[b'host']
            assert (opts[b'ssl_cert'], opts[b'ssl_key']) == (b'cert', b'key')
            return True
        client = lua.table_from({b'connect': connect, b'request': request,
                                 b'set_timeouts': lambda *_: None, b'close': lambda *_: None})
        engine.modules[b'resty.http'] = lua.table_from({b'new': lambda: client})
        with pytest.raises(Denied, match=str(expected)):
            guard(None, ctx)
        assert ngx[b'status'] == expected and not logs
        assert len(output) == 1
        if expected == 200:
            assert output == [raw]
        else:
            if expected == 502 and status == 200:
                assert json.loads(output[0])['code'] == 'INVALID_OWNER_EVIDENCE'
                assert not ngx[b'header'][b'Retry-After']
            assert set(json.loads(output[0])) in ({'code'}, {'code', 'reason'}) and b'0012' not in output[0]

    return serve, ngx


@pytest.mark.parametrize('version', [1, 2])
@pytest.mark.parametrize('action,caller,limit', [
    ('pin', 'mcp', 65536), ('pin', 'semantic', 2**21), ('source', 'mcp', 2**21)])
def test_reader_response_limit(typed_routes, action, caller, limit, version):
    serve, ngx = reader_server(typed_routes, action, caller)
    vector = json.loads((draft.PROOFS.with_name(f'ouf.csv-reader-proofs.v{version}') / '01.json').read_bytes())
    transport = vector['transport']
    if action == 'pin':
        legacy = dict(tenant=draft.TENANT, sourceId=vector['source']['sourceId'], practiceRef=PIN_PRACTICE,
                      assetId=gw.uid(), profileHash=transport['profileHash'], fileHash=transport['fileHash'],
                      version=1, state='ACTIVE', eligibleFrom='2026-01-01T00:00:00Z',
                      unitProfileRef=transport['unitProfileRef'], classifications=[], sharedLists=[], points=[],
                      contracts=['ouf.row-model.v2','ouf.mapping-bundle.v1','ouf.lot-outcome.v1'],
                      generation='1', catalog=draft.CSV['catalog'])
        doc = dict(legacy, typedColumns=dict(contract=transport['contract'], proofHash=vector['proofHash']))
        if caller == 'semantic':
            doc['readerProofs'] = transport
        else:
            serve(draft.wire(dict(doc, readerProofs=transport)), 502)
        serve(draft.wire(dict(doc, typedColumns=dict(doc['typedColumns'], example='0012'))), 502)
    else:
        legacy = vector['source']
        doc = dict(contract=transport['contract'], source=legacy, readerProofs=transport)
        bad = deepcopy(doc)
        bad['source']['observed']['columns']['c0']['value'] = '0012'
        serve(draft.wire(bad), 502)
    serve(draft.wire(legacy), 502)
    if caller == 'mcp':
        from tests.csv_chat_vectors import project_documents
        serve(draft.wire(doc), 502)
        pin = doc if action == 'pin' else {'typedColumns': {}}
        src = dict(contract=transport['contract'], source=vector['source'], readerProofs=transport)
        pin, src = project_documents(pin, src)
        doc = pin if action == 'pin' else src
        if action == 'source':
            serve(draft.wire(src['source']), 200)
    raw = draft.wire(doc)
    serve(raw, 200)
    serve(raw.ljust(limit), 200)
    serve(draft.wire(dict(doc, example='0012')), 502)
    serve(b'{"example":"0012"}', 502)
    serve(b'{"unitProfileRef":"0012",' + raw[1:], 502)
    if 'readerProofs' in doc:
        for field in ('min','max','example','cell'):
            bad = deepcopy(doc)
            bad['readerProofs']['columns'][0].setdefault('INTEGER_V1', {})[field] = '0012'
            serve(draft.wire(bad), 502)
        serve(raw.replace(b'"ordinal":0', b'"ordinal":0.0'), 502)
        serve(raw.replace(b'"readerProofs":{', b'"readerProofs":{' + b' '*262144), 502)
    serve(b'', 502)
    serve(raw[:-1], 503, **{'Content-Length': str(len(raw))})
    assert ngx[b'header'][b'Retry-After'] == b'5'
    for length in (limit+1, None, 'invalid', len(raw)-1):
        serve(raw, 503, **{'Content-Length': str(length) if length else None})
    for header in ('Content-Encoding', 'Transfer-Encoding'):
        serve(raw, 503, **{header: 'gzip'})
    serve(b'{}', 502, status=502)
    assert ngx[b'header'][b'Retry-After'] == b'5'
    serve(b'0012', 429, status=429, **{'Retry-After': '3600'})
    assert ngx[b'header'][b'Retry-After'] == b'3600'


def recheck():
    digest = csv.PREFLIGHT['candidateHash']
    return dict(contract='ouf.lot-recheck.v1', effect='INSTALL', scope=csv.SCOPE,
                attestationRef=csv.LOT['lotId'], onboardingVersionId=csv.LOT['ingestionRunId'],
                candidateHash=digest, publicationHash=digest, configurationHash=digest,
                configRevision=1, bundleHash=digest)


def test_udp_recheck(routes):
    body = recheck()

    def post(doc, role='udp', **options):
        return send(routes, 'lot-candidate', body=doc, role=role, **options)

    for effect in ('INSTALL', 'PROMOTE:' + body['bundleHash']):
        raw = gw.wire(dict(body, effect=effect)).ljust(4096)
        assert post(body, raw=raw, certificate='udp').body == raw
        with pytest.raises(Denied):
            post(body, raw=raw + b' ')
    for options in (dict(role='ingestion', certificate='ingestion'), dict(certificate='ingestion'),
                    dict(token=dict(scope='ouf.onboarding.lot-run.read')), dict(claim='correct')):
        with pytest.raises(Denied):
            post(body, **options)
    for change in (dict(effect='PROMOTE'), dict(effect='PROMOTE:' + 'a'*64), dict(effect='INSTALL:x'),
                   dict(configRevision=0), dict(configRevision=2**53), dict(publicationHash='bad'),
                   dict(contract='ouf.lot-recheck.v2'), dict(evidenceHash=body['bundleHash']),
                   dict(scope=dict(csv.SCOPE, extra=True)), dict(scope=dict(csv.SCOPE, tenant=OTHER))):
        with pytest.raises(Denied):
            post(dict(body, **change))
    for key in body:
        with pytest.raises(Denied):
            post({k: v for k, v in body.items() if k != key})


@pytest.mark.parametrize('owner', ['onboarding', 'authorization'])
def test_renewal_contracts(owner):
    from jsonschema import Draft202012Validator
    from tools.release_family_row_model import decision_response, recheck_response

    now = 1800000000000
    utc = '2027-12-01T10:00:00.123Z'
    request = recheck()
    decision = dict(producer=owner.upper(), recipient='INGESTION_RUNTIME', scope=csv.SCOPE,
                    allowed=True, sequence=1, version=1, grantHash=request['bundleHash'],
                    effectiveAt=utc, expiresAt=utc)
    proof = dict(request=request, state='APPROVED', proofRef='12345678-1234-4123-a123-123456789abc',
                 validUntil=now + 30000)
    assert Draft202012Validator(decision_response(owner, csv.SCOPE, renewal=False)).is_valid(decision)
    renew = Draft202012Validator(decision_response(owner, csv.SCOPE, renewal=True)).is_valid
    check = Draft202012Validator(recheck_response(request, now)).is_valid
    assert renew(dict(decision, allowed=False))
    for valid, doc in ((renew, decision), (check, proof)):
        assert not valid(doc)
        for expiry in (None, utc):
            assert valid(dict(doc, consentExpiresAt=expiry))
        for expiry in (now, '', utc[:-1], 'null'):
            assert not valid(dict(doc, consentExpiresAt=expiry))
        assert not valid(dict(doc, consentExpiresAt=None, consentUntil=None))
    for change in (dict(producer='UDP'), dict(recipient='UDP'), dict(scope=dict(csv.SCOPE, tenant=OTHER))):
        assert not renew(dict(decision, consentExpiresAt=None, **change))
    for change in (dict(validUntil=now), dict(validUntil=now+30001), dict(proofRef='bad'),
                   dict(proofRef=request['attestationRef']), dict(request=dict(request, configRevision=2))):
        assert not check(dict(proof, consentExpiresAt=None, **change))
