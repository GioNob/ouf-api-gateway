"""HTTP documents reconstructed from the owner calls, before THS approval."""
import csv
import json
from collections import Counter
from copy import deepcopy
from pathlib import Path

import jsonschema
import pytest

from tests import test_row_model_gateway as gw
from tests import test_row_model_v2_gateway as v2
from tests.test_codelist_exchange import OWNER_CASES as CASES, digest, routes
from tests.test_csv_source_binding import send
from tests.test_execute_delegation import Denied, workload

CHECK = CASES['CHECK_I']['request']['body']
PROFILE = CHECK['evidence']['extensions']
TENANT = CHECK['evidence']['model']['tenant']
CHECKS = ('ingestion-mapping-compatibility', 'udp-mapping-compatibility')
OUTCOMES = ('udp-lot-outcomes', 'onboarding-lot-outcomes')
OUTCOME = json.loads((Path(__file__).parent / 'fixtures/codelist-lot-outcome.json').read_bytes())


def commands(mode='CSV'):
    # CodelistExchangeTest.csvCheckRecomputesBothBindingsAndPreflight and
    # RowModelRemote.callback. Only the subsequent THS decision adds approval.
    proof = CHECK['evidence']
    model = deepcopy(proof['model'])
    pin = CASES['PIN_CSV']['response']['body']
    ids = dict(practiceRef=pin['practiceRef'], analysisId=model['analysisId'],
               expectedVersion=CASES['PROPOSE']['response']['body']['version'], extensions=PROFILE)
    if mode == 'API':
        model = v2.vector('casi-riferimento/prima')['model']
        model['plan']['leaves'][1]['codelist'] = CASES['VERIFY']['response']['body']['candidate']
        ids.update(analysisId=model['analysisId'], practiceRef=CASES['PIN_API']['response']['body']['practiceRef'])
    if mode == 'MIXED':
        args = CASES['PROPOSE_MIXED']['request']['body']['Arguments']
        ids['expectedVersion'] = CASES['PROPOSE_MIXED']['response']['body']['version']
        ids.update({k: args[k] for k in ('batchId', 'expectedRevision', 'analysisId', 'practiceRef')})
        model = dict(deepcopy(args['basis']), result=model['result'])
        # RowCsvPractice restores RowCsv.prove's projection before CodelistPractice.verifyCsv.
        pin = CASES['PIN_CSV_MIXED']['response']['body']
        source = model['source']
        rows = list(csv.DictReader(CASES['PROPOSE_MIXED']['history']['csv'].splitlines(), delimiter=';'))
        source['observed']['fileHash'] = pin['fileHash']
        for field, column in source['projection']['columns'].items():
            column['description'] = field
            source['observed']['columns'][field]['frequenciesHash'] = digest(Counter(r[field] for r in rows))
        assert digest(source) == pin['profileHash']
        verified = CASES['VERIFY_MIXED']['response']['body']
        descriptor = verified['descriptor']
        model['plan']['leaves'][1].update(codelist=verified['candidate'], valueMapRef=descriptor['valueMapRef'])
        model['plan']['valueMaps'].append(descriptor)
    model['result'].pop('approval', None)
    basis = {k: v for k, v in model.items() if k != 'result'}
    model['result']['binding'] = dict(profileHash=digest(model['source']), planHash=digest(model['plan']),
                                      basisHash=digest(basis))
    return {
        'assess': dict(ids, basis=basis),
        'attest': dict(ids, model=model, manifest=deepcopy(proof['manifest']), generation=proof['generation']),
        # RowModelCsv.collect keeps the command selectors and removes basis.
        'csv-evidence': dict(ids, profileHash=model['result']['binding']['profileHash'], offset=0, limit=1),
    }


def forward(routes, action, doc, *, headers=None, **claims):
    route = routes['row-model-' + action]
    labels = route['labels']
    token = dict(workload(), tenant_id=TENANT, azp=labels['ouf-' + labels['ouf-caller'] + '-workload'],
                 scope=labels['ouf-capability'])
    supplied = headers or {}
    headers = {}
    if action in ('assess', 'attest'):
        model = doc.get('model', doc.get('basis'))
        token['tenant_id'] = model['tenant']
        if model['source']['mode'] == 'SCHEMA':
            token['source_id'] = model['source']['sourceId']
    if action == 'lot-preflight':
        headers['Idempotency-Key'] = digest(doc)
    if action in OUTCOMES:
        scope = doc['lot']['scope']
        token.update(tenant_id=scope['tenant'], source_id=scope['sourceId'])
        headers['Idempotency-Key'] = doc['outcomeHash']
    token.update(claims)
    return json.loads(gw.mediate(route, token, doc, headers | supplied).body)


@pytest.mark.parametrize('action', ['assess', 'attest', 'csv-evidence', 'lot-preflight', *OUTCOMES])
def test_negotiation(routes, action):
    if action in OUTCOMES:
        # Ingestion vector 02, exactly as its owner builds it.
        forward(routes, action, OUTCOME)
        for change in ({'pendingSummary': dict(OUTCOME['pendingSummary'], extra=0)},
                       {'pendingSummary': {'codes': 1}}, {'extensions': PROFILE}, {'values': ['x']}):
            doc = {k: v for k, v in (OUTCOME | change).items() if k != 'outcomeHash'}
            doc['outcomeHash'] = digest(doc)
            with pytest.raises(Denied):
                forward(routes, action, doc)
        return
    elif action == 'lot-preflight':
        doc = CASES['PREFLIGHT']['request']['body']
    else:
        doc = commands()[action]
    assert forward(routes, action, doc) == doc
    for wrong in ([], ['other'], PROFILE * 2, None, {}, PROFILE[0]):
        with pytest.raises(Denied):
            forward(routes, action, dict(doc, extensions=wrong))
    with pytest.raises(Denied):
        forward(routes, action, dict(doc, extra=True))
    historical = {k: v for k, v in doc.items() if k != 'extensions'}
    if action in ('lot-preflight', 'csv-evidence'):
        # These selectors without the profile are valid historical requests.
        assert forward(routes, action, historical) == historical
        if action == 'lot-preflight':
            with pytest.raises(Denied):
                forward(routes, action, doc, headers={'Idempotency-Key': digest(historical)})
    else:
        with pytest.raises(Denied):
            forward(routes, action, historical)


@pytest.mark.parametrize('name', ['ente-prova', 'Comune di Prova'])
def test_tenant_is_free_text(name):
    # Every other message of the package accepts a readable tenant: the preflight and the proof do too.
    schema = json.loads((Path(__file__).parents[1] / 'contracts/ouf.codelist-exchange.v1/exchange.schema.json').read_text(encoding='utf-8'))
    for part in ('preflight', 'proof'):
        tenant = schema['$defs'][part]['properties']['scope']['properties']['tenant']
        jsonschema.validate(name, tenant)
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate('', tenant)


@pytest.mark.parametrize('mode', ['CSV', 'API'])
@pytest.mark.parametrize('action', ['assess', 'attest'])
def test_verified_leaf(routes, mode, action):
    doc = commands(mode)[action]
    key = 'basis' if action == 'assess' else 'model'
    assert forward(routes, action, doc) == doc
    with pytest.raises(Denied):
        forward(routes, action, doc, source_id='other')
    if mode == 'API':
        with pytest.raises(Denied):
            forward(routes, action, doc, source_id=None)
    for field in ('rule', 'verification'):
        bad = deepcopy(doc)
        bad[key]['plan']['leaves'][1]['codelist'][field]['extra'] = True
        with pytest.raises(Denied):
            forward(routes, action, bad)
    if action == 'attest':
        bad = deepcopy(doc)
        bad['manifest']['valueMaps'][0]['extra'] = True
        with pytest.raises(Denied):
            forward(routes, action, bad)
        bad = deepcopy(doc)
        bad['model']['result']['approval'] = CHECK['evidence']['model']['result']['approval']
        with pytest.raises(Denied):
            forward(routes, action, bad)


@pytest.mark.parametrize('action', CHECKS)
def test_ordinary_check(routes, action):
    assert forward(routes, action, CHECK) == CHECK
    for target in ('mapping', 'model', 'proof', 'publication', 'both', 'partial', 'profile', 'only_model'):
        doc = deepcopy(CHECK)
        proof = doc['evidence']
        if target in ('both', 'partial'):
            del proof['extensions']
            if target == 'both':
                del doc['publication']['extensions']
        elif target == 'profile':
            proof['extensions'] = doc['publication']['extensions'] = PROFILE * 2
        elif target == 'only_model':
            del proof['extensions'], doc['publication']['extensions']
            del doc['mapping']['include'][1]['codelist']
        elif target == 'model':
            proof['model']['plan']['leaves'][1]['codelist']['rule']['extra'] = True
        elif target == 'proof':
            proof['extra'] = True
        else:
            doc[target]['extra'] = True
        with pytest.raises(Denied):
            forward(routes, action, doc)


@pytest.fixture(scope='module')
def mixed(tmp_path_factory):
    directory = tmp_path_factory.mktemp('mixed')
    args = ('1' * 40, '.github/workflows/ci.yml', '11')
    gw.generate(directory, *args, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, include_row_model_exchange=True,
                csv_local_key=True, csv_reader_proofs=True)
    return gw.resolve_routes(directory, args, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


@pytest.mark.parametrize('action', ['assess', 'attest', 'csv-evidence'])
def test_reader_selectors(mixed, routes, action):
    doc = commands('MIXED')[action]
    assert forward(mixed, action, doc) == doc
    with pytest.raises(Denied):
        forward(routes, action, doc)
    # Without the profile the evidence selectors are those of a typed file without vocabularies.
    for key in ('batchId', 'expectedRevision', *(['extensions'] if action != 'csv-evidence' else [])):
        with pytest.raises(Denied):
            forward(mixed, action, {k: v for k, v in doc.items() if k != key})


@pytest.mark.parametrize('action', ['assess', 'attest', 'csv-evidence'])
def test_typed_columns_without_vocabulary(mixed, routes, action):
    # RowCsvPractice sends the reader selectors whenever a column is typed, with or without vocabularies.
    doc = commands('MIXED')[action]
    del doc['extensions']
    model = doc.get('basis', doc.get('model'))
    if model:
        for leaf in model['plan']['leaves']:
            leaf.pop('codelist', None)
            leaf.pop('valueMapRef', None)
            if leaf.get('reader') == 'VALUE_MAP_V2':
                leaf['reader'] = 'IDENTITY'
        model['plan']['valueMaps'] = []
        assert any(e['id'] == 'csv-typed-v1' for e in model['evidence'])
    if 'manifest' in doc:
        doc['manifest']['valueMaps'] = [m for m in doc['manifest']['valueMaps'] if 'entries' in m['definition']]
    assert forward(mixed, action, doc) == doc
    with pytest.raises(Denied):
        forward(routes, action, doc)
    for change in ({'batchId': 'x'}, {'batchId': None}, {'expectedRevision': -1}, {'expectedRevision': 1.5}):
        with pytest.raises(Denied):
            forward(mixed, action, doc | change)
    for key in ('batchId', 'expectedRevision'):
        with pytest.raises(Denied):
            forward(mixed, action, {k: v for k, v in doc.items() if k != key})
    if model:
        model['evidence'] = [e for e in model['evidence'] if e['id'] != 'csv-typed-v1']
        with pytest.raises(Denied):
            forward(mixed, action, doc)


def use_local_key(plan):
    local = v2.vector('csv-130/128-01-local')['revision1']['reviewInput']['model']['plan']
    plan['leaves'][0] = local['leaves'][0]
    plan['roots'] = local['roots']
    plan['groups'][0]['key'] = [plan['leaves'][0]['field']]
    plan['leaves'][1]['policyRef'] = plan['leaves'][0]['policyRef']


@pytest.mark.parametrize('action', ['assess', 'attest'])
def test_local_key(mixed, routes, action):
    doc = commands()[action]
    plan = doc.get('basis', doc.get('model'))['plan']
    use_local_key(plan)
    assert forward(mixed, action, doc) == doc
    with pytest.raises(Denied):
        forward(routes, action, doc)
    del plan['leaves'][1]['policyRef']
    with pytest.raises(Denied):
        forward(mixed, action, doc)


def test_publication_with_local_key(mixed, routes):
    doc = deepcopy(CHECK)
    evidence, mapping = doc['evidence'], doc['mapping']
    plan = evidence['model']['plan']
    use_local_key(plan)
    mapping.update(groups=plan['groups'], roots=plan['roots'])
    mapping['include'][0] = deepcopy(plan['leaves'][0])
    mapping['include'][1]['policyRef'] = plan['leaves'][1]['policyRef']
    del mapping['bundleHash']
    evidence['bundleHash'] = mapping['bundleHash'] = digest(mapping)
    for action in CHECKS:
        assert forward(mixed, action, doc) == doc
        with pytest.raises(Denied):
            forward(routes, action, doc)
    proofs = [dict(CASES['CHECK_' + name]['response']['body'], bundleHash=mapping['bundleHash'])
              for name in ('I', 'U')]
    proofs[0]['attestationRef'] = 'ingestion:' + digest(doc)[7:]
    evidence['attestations'] = proofs
    install = dict(eventId=gw.uid(), candidate=doc, asset=doc['asset'],
                   **{k: mapping['scope'][k] for k in ('tenant', 'sourceId', 'bundleRef')})

    def dispatch():
        return send(mixed, 'udp-onboarding-install', body=install, token=dict(tenant_id=TENANT),
                    extra={'Idempotency-Key': install['eventId']})

    assert json.loads(dispatch().body) == install
    original = deepcopy(evidence['model'])
    evidence['model']['plan']['leaves'][1]['codelist']['verification']['extra'] = True
    with pytest.raises(Denied):
        dispatch()
    evidence['model'] = original
    for part in (doc['publication'], evidence, *proofs):
        del part['extensions']
    with pytest.raises(Denied):
        dispatch()


def test_legacy_release(tmp_path_factory):
    plain = gw.release_routes(tmp_path_factory, True, False, v2=True)
    for action, doc in commands().items():
        with pytest.raises(Denied):
            forward(plain, action, doc)
    for action in CHECKS:
        with pytest.raises(Denied):
            forward(plain, action, CHECK)


def test_historical_station(routes):
    model = v2.vector('casi-riferimento/prima')['model']
    original = dict(analysisId=model['analysisId'], practiceRef=gw.uid(), expectedVersion=1,
                    basis={k: v for k, v in model.items() if k != 'result'})
    assert forward(routes, 'assess', original) == original
    with pytest.raises(Denied):
        forward(routes, 'assess', dict(original, extensions=PROFILE))


def test_live_catalog_manifest(routes):
    """A live catalog publishes no turtle of its own: its terms are resolved by Semantic."""
    doc = commands()['attest']
    doc['manifest']['turtle'] = ''
    forward(routes, 'attest', doc)
