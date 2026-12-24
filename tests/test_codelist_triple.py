"""Exercise the three owner profiles on the same generated routes."""
import hashlib
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest

from tests import test_codelist_dual as v2
from tests import test_codelist_exchange as old
from tests import test_codelist_ordinary as ordinary
from tests import test_row_model_gateway as gw
from tests.test_codelist_dual import dual, legacy
from tests.test_execute_delegation import Denied

PACKAGE = old.PACKAGE.with_name('ouf.codelist-exchange.v3')
CASES = json.loads((PACKAGE / 'vectors.json').read_bytes())


@pytest.fixture(scope='module')
def triple(tmp_path_factory):
    path = tmp_path_factory.mktemp('triple')
    gw.generate(path, *v2.ARGS, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, include_row_model_exchange=True, codelist_v3=True)
    return gw.resolve_routes(path, v2.ARGS, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


@pytest.mark.parametrize('name', CASES)
def test_matrix(triple, name):
    v2.test_matrix(triple, name)
    v2.check_matrix(triple, name, CASES)


@pytest.mark.parametrize('name', CASES)
def test_rejections(triple, dual, legacy, name):
    v2.test_rejections(triple, legacy, name)
    v2.check_rejections(triple, dual, name, CASES)


def test_ordinary(triple, monkeypatch):
    v2.check_ordinary(triple, monkeypatch, CASES)


def test_owner_shapes():
    v2.check_owner_shapes(3, CASES)


def test_search_pin_without_scope(triple):
    v2.check_search_pin_without_scope(triple, CASES)


def test_profiles_and_quotas(triple, dual):
    v2.check_profiles_and_quotas(triple, dual, CASES)


def test_limits(triple):
    v2.check_limits(triple, CASES)


def test_postgres_reader_pin_profiles(triple):
    v2.check_postgres_reader_pin_profiles(triple, (old.CASES, v2.CASES, CASES))


def test_opt_in(tmp_path):
    with pytest.raises(ValueError, match='exchange'):
        gw.generate(tmp_path, *v2.ARGS, include_row_model_v2=True, codelist_v3=True)
    with pytest.raises(ValueError, match='boolean'):
        gw.generate(tmp_path, *v2.ARGS, codelist_v3='true')


@pytest.mark.parametrize('category', ['positive', 'negative', 'doubt', 'missing'])
def test_frequencies(triple, category):
    answer = deepcopy(CASES['SUMMARY']['response'])
    summary = answer['body']['codelistSummaries'][0]
    summary.update(status='VERIFIED_PARTIAL',
                   rows=dict(total=8, positive=2, negative=2, doubt=2, missing=2),
                   distinct=dict(total=4, positive=1, negative=1, doubt=1, missing=1))

    def submit():
        return old.invoke(triple, 'SUMMARY', cases=CASES, response=answer)[:2]

    assert submit()[0] == 200
    for side in ('rows', 'distinct'):
        counts = summary[side]
        previous = counts[category]
        counts['total'] -= previous
        counts[category] = 0
        assert submit() == (502, b'')
        counts[category] = previous
        counts['total'] += previous
    summary['distinct'][category] = 3
    summary['distinct']['total'] += 2
    assert submit() == (502, b'')


@pytest.mark.parametrize('name', ['VERIFY', 'VERIFY_PAGE', 'CHECK_I', 'CATALOG', 'MANIFEST_U', 'PAGE_I', 'FIRST_LOT'])
def test_cross_profile(triple, name):
    for request, response in ((CASES, v2.CASES), (v2.CASES, CASES)):
        status, body, _, calls, _ = old.invoke(triple, name, cases=request, response=response[name]['response'])
        assert (status, body, len(calls)) == (502, b'', 1)


def test_previous_bundles(tmp_path):
    for enabled, expected in (
        (False, 'a58931ee9c0a9224a91af0ca4d8e1bff8397a1a66fcdd84dfcf0b5c2a292415e'),
        (True, 'dd4ed6adb5ae71a305a2bbd5c5a9f6ac70c92f237b02887f4e236cbfef751df9'),
    ):
        gw.generate(tmp_path, *v2.ARGS, include_analysis_batch_start=True, include_row_model=True,
                    include_row_model_v2=True, include_row_model_exchange=True, codelist_v2=enabled)
        assert hashlib.sha256((tmp_path / 'bundle.json').read_bytes()).hexdigest() == expected


def test_receipt_counts_with_valid_digest(triple):
    name = 'ARTIFACT_U_receipt'
    case = deepcopy(CASES[name])
    answer = case['response']['body']
    answer['content']['rows']['total'] += 1
    answer['digest'] = case['request']['body']['digest'] = old.digest(answer['content'])
    assert old.invoke(triple, name, cases=CASES, request=case['request'],
                      response=case['response'])[:2] == (502, b'')


def test_omitted_dependency_equals_null(triple):
    name = 'VERIFY_PAGE_MIXED'
    case = deepcopy(CASES[name])
    body = case['request']['body']
    first = body['observations'][0]
    second = deepcopy(first)
    first['input'].pop()
    second['input'][1]['original'] = None
    body.update(observations=[first, second], observationCount=2, offset=0)
    del body['pageHash']
    body['pageHash'] = old.digest(body)
    assert old.invoke(triple, name, cases=CASES, request=case['request'])[0::3] == (400, [])


@pytest.mark.parametrize('name', [n for n in CASES if n.startswith(('VERIFY', 'CHUNK', 'FINALIZE'))])
def test_the_reason_of_a_wrong_proposal_reaches_its_author(triple, name):
    def answer(body, status=400, kind='application/problem+json', raw=None):
        s = dict(status=status, headers={'Content-Type': kind}, body=body)
        return old.invoke(triple, name, cases=CASES, response=s, owner_raw=raw)[:3]

    status, body, headers = answer({'code': 'RECORD_KEY', 'status': 400, 'detail': 'private'})
    assert (status, json.loads(body), headers[b'Content-Type']) == (
        400, {'code': 'RECORD_KEY', 'status': 400}, b'application/problem+json')
    for refused in (
            answer({'code': 'RECORD_KEY', 'status': 409}),
            answer({'code': 'private value', 'status': 400}),
            answer({'code': 'A' * 65, 'status': 400}),
            answer({'code': 'RECORD_KEY', 'status': 400, 'detail': 'x' * 4096}),
            answer({'code': 'RECORD_KEY', 'status': 400}, kind='application/json'),
            answer(None, raw=b'{"code":"RECORD_KEY","code":"OTHER","status":400}'),
            answer(None, raw=b'not json')):
        assert refused[:2] == (400, b'')


# Written by Ingestion, and shared with UDP in csv-agreement-v3/lots.
LOTS = Path(os.environ.get('CODELIST_LOTS', Path(__file__).parent / 'fixtures/codelist-v3-lots'))


@pytest.mark.parametrize('name', sorted(p.stem for p in LOTS.glob('*.json')))
def test_a_lot_with_three_classes_crosses_the_ordinary_routes(triple, dual, monkeypatch, name):
    v2.keep_nulls(monkeypatch)
    lot = json.loads((LOTS / (name + '.json')).read_bytes())
    outcome = lot['outcome']
    measure = next(i for i, m in enumerate(outcome['measures']) if 'summary' in m)
    for action in ordinary.OUTCOMES:
        assert ordinary.forward(triple, action, outcome) == outcome
        with pytest.raises(Denied):
            ordinary.forward(dual, action, outcome)
        for key, value in (('extra', 1), ('values', ['x']), ('explanation', 'x' * 513), ('rows', {'positive': 1})):
            wrong = {k: v for k, v in deepcopy(outcome).items() if k != 'outcomeHash'}
            wrong['measures'][measure]['summary'][key] = value
            wrong['outcomeHash'] = old.digest(wrong)
            with pytest.raises(Denied):
                ordinary.forward(triple, action, wrong)
    for doc in lot['handoffs']:
        scope = doc['lot']['scope']
        token = dict(tenant_id=scope['tenant'], source_id=scope['sourceId'])
        sent = ordinary.send(triple, 'lot-handoffs', body=doc, token=token,
                             extra={'Idempotency-Key': 'handoff:' + doc['item']['sourceObjectId'][7:],
                                    'X-OUF-File-Hash': 'sha256:' + 'a' * 64})
        assert json.loads(sent.body) == doc
