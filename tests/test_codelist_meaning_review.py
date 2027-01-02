"""Meaning cards on the private exchange host, with every vocabulary profile enabled."""
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest

from tests import test_codelist_dual as v2
from tests import test_codelist_exchange as old
from tests import test_row_model_gateway as gw
from tests.test_codelist_triple import CASES, PUBLISHED, published, triple
from tests.test_csv_meaning_review import VECTORS

EXAMPLE = Path(__file__).with_name('fixtures') / 'csv-proposal-typed.json'
PROFILES = {'v1': old.CASES, 'v2': v2.CASES, 'v3': CASES}
OPTIONS = dict(include_analysis_batch_start=True, include_row_model=True, include_row_model_v2=True,
               include_row_model_exchange=True)


@pytest.fixture(scope='module')
def review(tmp_path_factory):
    path = tmp_path_factory.mktemp('meaning')
    gw.generate(path, *v2.ARGS, **OPTIONS, codelist_v3=True, csv_meaning_review=True)
    return gw.resolve_routes(path, v2.ARGS, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


def seal(request):
    """Requests carry the hash of their exact arguments, as the MCP client computes it."""
    body = request['body']
    body['RequestHash'] = old.digest(body['Arguments'])[7:]
    return request


def option(leaf, **changes):
    content = dict(leaf=leaf, nodes=[], evidence=[])
    return dict(content, optionId=old.digest(content), label='Voce', definition='', path=['Voce'],
                reasons=['Coerente'], **changes)


def offers(basis):
    """One column for each field, offering the exact reading of the proposal."""
    columns = []
    for i, leaf in enumerate(basis['plan']['leaves']):
        key = leaf.get('target', {}).get('role') == 'IDENTITY'
        leaf = dict(deepcopy(leaf), dataAccessLabel='RESTRICTED')
        included = leaf['action'] == 'INCLUDE'
        columns.append(dict(ordinal=i, use='KEY' if key else 'VALUE', state='READY' if included else 'EMPTY',
                            complete=True, options=[option(leaf)] if included else []))
    return dict(contract='ouf.csv-meaning-offers.v1', publicationSetId=basis['catalog']['publicationSetId'],
                ruleVersion='v1', rowClassRef=basis['plan']['roots']['record'], columns=columns)


def proposal(name, cases, change=None):
    request = deepcopy(cases[name]['request'])
    args = request['body']['Arguments']
    args['meaningOffers'] = offers(args['basis'])
    if change:
        change(args['meaningOffers'])
    return seal(request)


@pytest.mark.parametrize('name', ['PROPOSE', 'PROPOSE_MIXED'])
@pytest.mark.parametrize('profile', PROFILES)
def test_offers(review, profile, name):
    cases = PROFILES[profile]
    request = proposal(name, cases)
    status, body, _, calls, _ = old.invoke(review, name, request=request, cases=cases)
    assert (status, body) == (200, old.wire(cases[name]['response']['body']))
    assert calls[0][b'body'] == old.wire(request['body'])
    # A proposal without the card keeps its previous form.
    assert old.invoke(review, name, cases=cases)[0] == 200


def test_offers_without_vocabularies(review):
    request = deepcopy(CASES['PROPOSE']['request'])
    basis = request['body']['Arguments']['basis']
    leaf = basis['plan']['leaves'][1]
    del leaf['codelist']
    leaf['reader'] = 'IDENTITY'
    leaf['target']['role'] = 'PROPERTY'
    request['body']['Arguments']['meaningOffers'] = offers(basis)
    assert old.invoke(review, 'PROPOSE', request=seal(request), cases=CASES)[0] == 200


@pytest.mark.parametrize('change', [
    lambda o: o.update(extra=True),
    lambda o: o.update(contract='other'),
    lambda o: o.update(columns=[]),
    lambda o: o['columns'].reverse(),
    lambda o: o['columns'][1].update(options=[]),
    lambda o: o['columns'][1].update(state='EMPTY'),
    lambda o: o['columns'][1].update(options=o['columns'][1]['options'] * 2),
    lambda o: o['columns'][0].update(options=[]),
    lambda o: o['columns'][1]['options'][0].update(value='PRIVATE'),
    lambda o: o['columns'][1]['options'][0]['leaf'].update(dataAccessLabel='OPEN'),
    lambda o: o['columns'][1]['options'][0]['leaf']['codelist'].update(value='PRIVATE'),
    lambda o: o['columns'][1]['options'][0]['leaf']['codelist'].update(contract='ouf.codelist.proposal.v2'),
    lambda o: o['columns'][1]['options'][0]['leaf']['codelist']['fields'][0].update(field='sigla'),
])
def test_closed_offers(review, change):
    status, _, _, calls, _ = old.invoke(review, 'PROPOSE', request=proposal('PROPOSE', CASES, change), cases=CASES)
    assert (status, calls) == (400, [])


def test_offer_bytes(review):
    def padded(size):
        def change(o):
            evidence = dict(id='nota', kind='OBSERVED', ref='table:0', detail='')
            target = o['columns'][1]['options'][0]
            target['evidence'] = [dict(evidence, id=f'nota-{i}', detail='a'*4000) for i in range(size)]
        return proposal('PROPOSE', CASES, change)

    assert old.invoke(review, 'PROPOSE', request=padded(200), cases=CASES)[0] == 200
    assert old.invoke(review, 'PROPOSE', request=padded(280), cases=CASES)[0] == 413


def test_disabled(triple):
    status, _, _, calls, _ = old.invoke(triple, 'PROPOSE', request=proposal('PROPOSE', CASES), cases=CASES)
    assert (status, calls) == (400, [])
    assert old.invoke(triple, 'SUMMARY', response=plain(), cases=CASES)[:2] == (502, old.INVALID)


def plain(status='PASS', **changes):
    """Onboarding's reduced model when the checked table holds no vocabulary."""
    answer = deepcopy(CASES['SUMMARY']['response'])
    body = answer['body']
    for key in ('codelistSummaries', 'basisHash', 'revision'):
        del body[key]
    analysis = CASES['SUMMARY']['request']['body']['Arguments']['analysisId']
    digest = 'sha256:' + '1'*64
    body.update(state=status, model=dict(contract='ouf.row-model.v2', analysisId=analysis, revision=2, result=dict(
        status=status, binding=dict(basisHash=digest, profileHash=digest))))
    body.update(changes)
    return answer


def test_model_without_vocabularies(review):
    def read(answer):
        return old.invoke(review, 'SUMMARY', response=answer, cases=CASES)[:2]

    for answer in (plain(), plain('BLOCKED'), *(plain(**published(case)) for case in PUBLISHED['answers'])):
        assert read(answer) == (200, old.wire(answer['body']))
    model = plain()['body']['model']
    for changes in (dict(codelists=[]), dict(model=dict(model, plan={})), dict(model={})):
        assert read(plain(**changes)) == (502, old.INVALID)
    # A complete answer about another table or with another verdict breaks the contract and says so.
    for changes in (dict(state='BLOCKED'), dict(analysisId='a'*64),
                    dict(model=dict(model, analysisId='10000000-0000-4000-8000-000000000099'))):
        assert read(plain(**changes)) == (
            502, b'{"code":"CODELIST_RESPONSE_INVALID","reason":"Riepilogo della pratica non conforme."}')
    assert read(CASES['SUMMARY']['response'])[0] == 200


def test_owner_offer_vectors(review):
    """The offers of the ordinary route have the same form here, with their nodes and readers."""
    request = deepcopy(CASES['PROPOSE']['request'])
    # One vector carries an already published vocabulary, never a proposal of this exchange.
    columns = [c for c in VECTORS['meaningOffers']['columns']
               if not any('codelist' in o['leaf'] for o in c['options'])]
    columns = [dict(c, ordinal=i) for i, c in enumerate(columns)]
    request['body']['Arguments']['meaningOffers'] = dict(VECTORS['meaningOffers'], columns=columns)
    assert old.invoke(review, 'PROPOSE', request=seal(request), cases=CASES)[0] == 200


@pytest.fixture(scope='module')
def readers(tmp_path_factory):
    path = tmp_path_factory.mktemp('meaning-readers')
    gw.generate(path, *v2.ARGS, **OPTIONS, codelist_v3=True, csv_meaning_review=True, csv_reader_proofs=True)
    return gw.resolve_routes(path, v2.ARGS, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


def chat_proposal(change=None):
    """The proposal as MCP really sends it. The private digests are absent and Onboarding fills them."""
    request = deepcopy(CASES['PROPOSE']['request'])
    args = json.loads(EXAMPLE.read_bytes())
    args['basis']['tenant'] = request['body']['Identity']['TenantID']
    if change:
        change(args)
    request['body']['Arguments'] = args
    request['body']['IdempotencyKey'] = args['commandKey']
    return seal(request)


def send(routes, request):
    # The token of MCP covers every source of the tenant.
    return old.invoke(routes, 'PROPOSE', request=request, cases=CASES, token={'source_id': old.ABSENT})


def test_chat_proposal(readers):
    request = chat_proposal()
    basis = request['body']['Arguments']['basis']
    assert {e['id'] for e in basis['evidence'] if 'detail' not in e} == {'file', 'csv-typed-v1', 'reader-2'}
    calls = send(readers, request)[3]
    assert [call[b'body'] for call in calls] == [old.wire(request['body'])]


def test_chat_proposal_same_example():
    root = os.getenv('OUF_MCP_CHECKOUT')
    if not root:
        pytest.skip('OUF_MCP_CHECKOUT is not available')
    owner = Path(root) / 'internal/testdata/chatbot/csv-proposal-typed.json'
    assert json.loads(owner.read_bytes()) == json.loads(EXAMPLE.read_bytes())


@pytest.mark.parametrize('position,change', [
    (0, dict(kind='DECLARED')), (0, dict(ref='table:1')), (0, dict(id='altro')), (0, dict(value='PRIVATE')),
    (1, dict(kind='OBSERVED')), (1, dict(ref='ouf.csv-reader-proofs.v9')),
    (3, dict(id='reader-1000')), (3, dict(id='reader-x')), (3, dict(kind='ATTESTED')),
    (2, dict(detail=None)),
])
def test_chat_proposal_closed(readers, position, change):
    def edit(args):
        entry = args['basis']['evidence'][position]
        entry.update(change)
        if entry.get('detail', '') is None:
            del entry['detail']
    status, _, _, calls, _ = send(readers, chat_proposal(edit))
    assert (status, calls) == (400, [])
