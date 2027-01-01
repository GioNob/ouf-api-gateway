"""Exercise the three owner profiles on the same generated routes."""
import hashlib
import json
import os
import random
from copy import deepcopy
from pathlib import Path

import pytest

from tests.csv_chat_vectors import projected

from tests import test_codelist_dual as v2
from tests import test_codelist_exchange as old
from tests import test_codelist_ordinary as ordinary
from tests import test_row_model_gateway as gw
from tests.release_bundle_fixture import historical_ths_bundle
from tests.test_codelist_dual import dual, legacy
from tests.test_execute_delegation import Denied

PACKAGE = old.PACKAGE.with_name('ouf.codelist-exchange.v3')
CASES = projected(json.loads((PACKAGE / 'vectors.json').read_bytes()))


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


def test_summary_ordinal(triple):
    rng = random.Random(775)
    for field in rng.sample(['rows', 'distinct', 'status', 'missing'], 4):
        answer = deepcopy(CASES['SUMMARY']['response'])
        summaries = answer['body']['codelistSummaries']
        summaries.extend(dict(deepcopy(summaries[0]), field=f'c{n}') for n in range(3))
        assert old.invoke(triple, 'SUMMARY', cases=CASES, response=answer)[0] == 200
        i = rng.randrange(len(summaries))
        if field == 'status':
            del summaries[i][field]
        else:
            summaries[i][field] = {'total': 4}
        status, body, headers, *_ = old.invoke(triple, 'SUMMARY', cases=CASES, response=answer)
        assert status == 502 and not headers.get(b'Retry-After')
        assert json.loads(body) == dict(json.loads(old.INVALID_SUMMARY), summaryOrdinal=i)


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

    assert submit() == (502, old.INVALID_SUMMARY)
    for side in ('rows', 'distinct'):
        reduced = {key: value for key, value in summary.items() if key not in ('rows', 'distinct')}
        reduced[side] = {category: 0}
        answer['body']['codelistSummaries'] = [reduced]
        assert submit() == (502, old.INVALID_SUMMARY)


@pytest.mark.parametrize('name', ['VERIFY', 'VERIFY_PAGE', 'CHECK_I', 'CATALOG', 'MANIFEST_U', 'PAGE_I', 'FIRST_LOT'])
def test_cross_profile(triple, name):
    for request, response in ((CASES, v2.CASES), (v2.CASES, CASES)):
        status, body, _, calls, _ = old.invoke(triple, name, cases=request, response=response[name]['response'])
        assert (status, body, len(calls)) == (502, old.INVALID, 1)


def test_previous_bundles(tmp_path):
    for enabled, expected in (
        (False, 'cc9b450005efca8341d5c0b669a3053170372d35daf216f2f4ea53ccdd7dc2ac'),
        (True, '391b188f981848a7dfe701ffd25a6999fd242146fd081c6b5fc4b197f6c8e09d'),
    ):
        gw.generate(tmp_path, *v2.ARGS, include_analysis_batch_start=True, include_row_model=True,
                    include_row_model_v2=True, include_row_model_exchange=True, codelist_v2=enabled)
        assert hashlib.sha256(historical_ths_bundle(tmp_path)['bundle.json']).hexdigest() == expected


def test_receipt_counts_with_valid_digest(triple):
    name = 'ARTIFACT_U_receipt'
    case = deepcopy(CASES[name])
    answer = case['response']['body']
    answer['content']['rows']['total'] += 1
    answer['digest'] = case['request']['body']['digest'] = old.digest(answer['content'])
    assert old.invoke(triple, name, cases=CASES, request=case['request'],
                      response=case['response'])[:2] == (502, old.INVALID)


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


THS_HOST = '127.0.0.1'
MEDIATED = [n for n in CASES if old.ROUTES[n]['from'] == 'M']


def blocked(code, message='Controlla la richiesta in ouf.', actor='AGENT', **more):
    """As the Onboarding controller writes it: SourceApiNext.blocked beside the code."""
    return {'code': code, 'next': {'contract': 'ouf.next-step.v1', 'action': 'BLOCKED', 'reasonCode': code,
                                   'userMessage': message, 'actor': actor, 'alternatives': []}, **more}


def refused(triple, name, body, status=422, kind='application/json', raw=None):
    s = dict(status=status, headers={'Content-Type': kind}, body=body)
    status, body, headers = old.invoke(triple, name, cases=CASES, response=s, owner_raw=raw)[:3]
    if body:
        assert headers.get(b'Content-Type', headers.get('content_type', b'application/json')) == b'application/json'
    return status, body and json.loads(body)


@pytest.mark.parametrize('name', MEDIATED)
def test_every_refusal_says_its_reason(triple, name):
    for body in (blocked('KEY_UNIQUENESS_OR_MINIMALITY', 'Con la chiave «sigla» entrano 1 righe su 4.'),
                 blocked('NODE_KEY'), blocked('ROW_ARGUMENTS', actor='OPERATOR'),
                 blocked('CSV_ROW_NUMBER_MIXED'), blocked('CSV_ROW_NUMBER_USAGE')):
        safe = blocked(body['code'], actor=body['next']['actor'])
        assert refused(triple, name, body) == (422, safe)
        assert refused(triple, name, {**body, 'message': 'private', 'rows': [{'cell': 'private'}]}) == (422, safe)
    assert refused(triple, name, blocked('PRIVATE_SENTINEL')) == (422, {'code': 'ONB_REQUEST_FAILED'})
    # The other handler of the owner names the code in a problem document.
    problem = {'type': 'about:blank', 'title': 'X', 'status': 409, 'detail': 'private', 'code': 'CSV_CONFLICT'}
    assert refused(triple, name, problem, 409, 'application/problem+json') == (409, {'code': 'CSV_CONFLICT'})
    for status, seen in ((400, 400), (410, 410), (412, 409), (413, 413)):
        assert refused(triple, name, blocked('ROW_REFUSED'), status) == (seen, blocked('ROW_REFUSED'))
    # A wait keeps no body and stays a wait.
    for status in (401, 404, 503):
        assert refused(triple, name, blocked('ROW_DENIED'), status) == (status, b'')
    assert refused(triple, name, blocked('ROW_DENIED'), 403) == (403, {'code': 'ROW_DENIED'})
    for technical in ({}, {'code': 'BAD_TOKEN'}, blocked('ROW_ARGUMENTS')):
        assert refused(triple, name, technical, 403) == (403, b'')


@pytest.mark.parametrize('name', MEDIATED)
def test_a_refusal_out_of_form_stays_behind(triple, name):
    good = blocked('GROUP_MISSING')
    for body in ({'debug': 'private'}, {'code': 'private value'}, {'code': 'group_missing'}, {'code': 'A' * 81},
                 {'code': ['GROUP_MISSING']}, blocked('CODELIST_ABSTAIN'), {**good, 'pad': 'x' * 2097152}):
        status, answer = refused(triple, name, body)
        assert (status in (413, 422), answer) == (True, b'')
    for raw in (b'not json', b'{"code":"GROUP_MISSING","code":"OTHER"}', b'["GROUP_MISSING"]', b''):
        assert refused(triple, name, None, raw=raw) == (422, b'')
    assert refused(triple, name, good, kind='text/html') == (422, b'')
    for change in ({'contract': 'other'}, {'action': 'CALL_TOOL'}, {'reasonCode': 'OTHER_CODE'}, {'actor': 'ROOT'},
                   {'alternatives': [{'tool': 'x'}]}, {'alternatives': {}}, {'userMessage': 7}, {'userMessage': ''},
                   {'userMessage': 'x' * 4097}):
        assert refused(triple, name, {**good, 'next': {**good['next'], **change}}) == (422, {'code': 'GROUP_MISSING'})
    assert refused(triple, name, {**good, 'next': {**good['next'], 'tool': 'x', 'arguments': {}}}) == (422, good)
    text = blocked('GROUP_MISSING', 'Colonna «a\nb\x7f\x85c»')
    assert refused(triple, name, text) == (422, good)


def test_the_link_is_only_the_card_of_the_same_practice(triple):
    practice = CASES['PROPOSE']['request']['body']['Arguments']['practiceRef']
    page = '/trusted-human/onboarding/?practice='
    held = crossing(REFUSALS['nessuna-riga'])[1]
    minimal = {'code': held['code']}
    for origin in ('https://' + THS_HOST, 'https://' + THS_HOST + ':59443'):
        body = {**held, 'reviewUrl': origin + page + practice}
        assert refused(triple, 'PROPOSE', body) == (422, body)
    for link in ('https://other.invalid' + page + practice, 'http://' + THS_HOST + page + practice,
                 'https://' + THS_HOST + '.other.invalid' + page + practice, 'https://' + THS_HOST + '1' + page + practice,
                 'https://' + THS_HOST + ':443@other.invalid' + page + practice,
                 'https://' + THS_HOST + page + '10000000-0000-4000-8000-0000000000ff',
                 'https://' + THS_HOST + page + practice + '&x=1', 'https://' + THS_HOST + '/other?practice=' + practice,
                 page + practice, [page + practice], None):
        assert refused(triple, 'PROPOSE', {**held, 'reviewUrl': link}) == (422, minimal)
    # A route without a practice in its request has no card to show.
    assert refused(triple, 'OPEN', {**held, 'reviewUrl': 'https://' + THS_HOST + page + practice}) == (422, minimal)


def test_a_small_budget_keeps_the_code(triple):
    request = deepcopy(CASES['PROPOSE']['request'])
    request['body']['MaxResultBytes'] = 120
    body = blocked('KEY_INCOMPLETE', 'x' * 100)
    assert len(old.wire(body)) > 200
    answer = old.invoke(triple, 'PROPOSE', cases=CASES, request=request, response=dict(
        status=400, headers={'Content-Type': 'application/json'}, body=body))[:2]
    assert answer == (400, b'{"code":"KEY_INCOMPLETE"}')


ROWS = json.loads((PACKAGE.with_name('ouf.csv-row-outcome.v1') / 'examples.json').read_bytes())


# Final forms after CodelistChatProjection.error and ManagedMcpErrorObservation, bound to PROPOSE.
REFUSALS = json.loads((Path(__file__).parent / 'fixtures/onboarding-refusals.json').read_bytes())


def crossing(refusal):
    """What reaches the agent: a wait has no body, a refusal keeps only the members of the closed form."""
    status, body = refusal['status'], refusal['body']
    if status >= 500:
        return status, b''
    if status == 403:
        return status, {'code': body['code']}
    return status, {k: deepcopy(v) for k, v in body.items()
                    if k not in ('workflowState', 'reasonCode', 'allowedActions')}


@pytest.mark.parametrize('cause', REFUSALS)
def test_what_onboarding_really_answers(triple, cause):
    refusal = REFUSALS[cause]
    status, body = old.invoke(triple, 'PROPOSE', cases=CASES, response=refusal)[:2]
    assert (status, body and json.loads(body)) == crossing(refusal)


@pytest.mark.parametrize('cause', ['chiave', 'nessuna-riga', 'vocabolario', 'negato', 'significati'])
def test_observation_is_all_or_nothing(triple, cause):
    refusal = REFUSALS[cause]
    for field, wrong in [('workflowState', 'OK'), ('reasonCode', 'REVOKED'), ('allowedActions', ['NONE', 'READ_AGAIN'])]:
        body = deepcopy(refusal['body'])
        del body[field]
        for doc in (body, {**body, field: wrong}):
            assert refused(triple, 'PROPOSE', doc, refusal['status'])[1] == b''


def test_returned_selectors_and_private_values(triple):
    for cause in ('nessuna-riga', 'vocabolario'):
        body = REFUSALS[cause]['body']
        for field, wrong in [('practiceRef', gw.uid()), ('sourceId', 'other'), ('revision', 3), ('version', 4),
                             ('profileHash', 'sha256:' + '0'*64), ('terminal', True), ('values', ['private']),
                             ('resume', {**body['resume'], 'arguments': {'sourceId': 'other'}}),
                             ('next', {**body['next'], 'actor': 'OPERATOR'})]:
            _, answer = refused(triple, 'PROPOSE', {**body, field: wrong})
            assert not answer or answer == {'code': body['code']}, field
    held = deepcopy(REFUSALS['nessuna-riga']['body'])
    held['rowOutcome']['cells'] = ['private']
    assert refused(triple, 'PROPOSE', held) == (422, {'code': held['code']})


def test_links_without_a_destination_cross_as_a_number_only(triple):
    held = deepcopy(REFUSALS['nessuna-riga']['body'])
    held['rowOutcome']['heldRelations'] = 2
    assert refused(triple, 'PROPOSE', held)[1]['rowOutcome']['heldRelations'] == 2


# What RowCsvPractice.row adds once the data are visible, taken from its real answers.
PUBLISHED = json.loads((Path(__file__).parent / 'fixtures/onboarding-published.json').read_bytes())
PAGE = '/trusted-human/published-data/?practice='


def published(case):
    """The members of one real answer, moved to the practice and to the installation of the tests."""
    practice = CASES['SUMMARY']['request']['body']['Arguments']['practiceRef']
    text = json.dumps(PUBLISHED['answers'][case])
    return json.loads(text.replace(PUBLISHED['origin'], 'https://' + THS_HOST).replace(PUBLISHED['practiceRef'], practice))


def reading(routes, more, answer=None):
    answer = deepcopy(answer or CASES['SUMMARY']['response'])
    answer['body'].update(more)
    status, body = old.invoke(routes, 'SUMMARY', response=answer, cases=CASES)[:2]
    return status, body and json.loads(body), answer['body']


@pytest.mark.parametrize('case', PUBLISHED['answers'])
def test_a_published_practice_reaches_the_person_whole(triple, case):
    status, body, sent = reading(triple, published(case))
    assert (status, body) == (200, sent)


def altered(**changes):
    return {**published('held'), **changes}


@pytest.mark.parametrize('ordinals', [[0, 1023], [], list(range(1024))], ids=['edges', 'empty', 'full'])
def test_v3_public_column_ordinals(triple, ordinals):
    status, body, sent = reading(triple, altered(publicColumns=len(ordinals), publicColumnOrdinals=ordinals))
    assert (status, body) == (200, sent)


def test_v3_fractional_ordinal_fails_document_validation(triple):
    assert reading(triple, altered(publicColumns=2, publicColumnOrdinals=[0, 1.5]))[:2] == (502, {'code': 'CODELIST_RESPONSE_INVALID'})


def test_v3_publication_time_with_offset(triple):
    status, body, sent = reading(triple, altered(publicColumns=0, closedByOther='2026-12-26T10:12:06+01:00'))
    assert (status, body) == (200, sent)


def opened(**changes):
    return altered(openData={**published('held')['openData'], **changes})


@pytest.mark.parametrize('more', [
    *(altered(**{name: link + PAGE + practice + tail})
      for name in ('publishedDataUrl', 'visibilityUrl')
      for link, practice, tail in (
          ('https://other.invalid', published('held')['publishedDataUrl'][-36:], ''),
          ('http://' + THS_HOST, published('held')['publishedDataUrl'][-36:], ''),
          ('https://' + THS_HOST + ':1@other.invalid', published('held')['publishedDataUrl'][-36:], ''),
          ('https://' + THS_HOST, '10000000-0000-4000-8000-0000000000ff', ''),
          ('https://' + THS_HOST, published('held')['publishedDataUrl'][-36:], '&x=1'))),
    altered(publicColumns=-1), altered(publicColumns='1'),
    altered(closedByOther='ieri'), altered(publishedDataUrl=None),
    *(altered(publicColumns=2, publicColumnOrdinals=value)
      for value in ([0, 0], [-1, 1], [0, 1024], [0, '1'], [False, 1], None, {})),
    {k: v for k, v in altered(publicColumnOrdinals=[0]).items() if k != 'publicColumns'},
    {k: v for k, v in altered().items() if k != 'visibilityUrl'},
])
def test_a_published_member_out_of_form_never_stops_the_reading(triple, more):
    status, body, _ = reading(triple, more)
    assert (status, body) == (200, CASES['SUMMARY']['response']['body'])


@pytest.mark.parametrize('more', [
    opened(reviewUrl='https://other.invalid' + published('held')['publishedDataUrl'].split(THS_HOST)[1]),
    opened(reviewUrl='https://' + THS_HOST + PAGE + '10000000-0000-4000-8000-0000000000ff'),
    opened(url='http://dati.example.org/a'), opened(url='https://u:p@dati.example.org/a'), opened(status='X'),
    opened(url='https://dati.example.org:65536/a'), opened(url='https:///a'),
    opened(status='OFF'), opened(status='STOPPED'), opened(excludedByPerson=0),
    opened(status='ACTIVE', excludedByRule=0), opened(status='ACTIVE', excludedByPerson=-1),
    opened(status='ACTIVE', excludedByPerson=0, excludedByRule=-1),
    altered(openData=dict(status='ACTIVE', reviewUrl=published('held')['publishedDataUrl'], url=None,
                          rows=1, excludedByPerson=0, excludedByRule=0)),
    opened(rows=-1), opened(toDecide=-1), opened(rule={}), opened(rows='1'), altered(openData=None),
    *(altered(openData={k: v for k, v in published('held')['openData'].items() if k != missing})
      for missing in ('status', 'reviewUrl', 'url', 'rows')),
])
def test_invalid_open_data_leaves_the_rest_of_the_practice(triple, more):
    status, body, sent = reading(triple, more)
    del sent['openData']
    assert (status, body) == (200, sent)


@pytest.mark.parametrize('counts', [{}, {'toDecide': 0}, {'excludedByPerson': 1}, {
    'toDecide': 0, 'excludedByPerson': 1, 'excludedByRule': 3}])
def test_active_publication_counts(triple, counts):
    more = opened(status='ACTIVE')
    del more['openData']['toDecide']
    more['openData'].update(counts)
    status, body, sent = reading(triple, more)
    assert (status, body) == (200, sent)


@pytest.mark.parametrize('state', ['ACTIVE', 'HELD', 'STOPPED', 'OFF'])
def test_open_data_without_public_url(triple, state):
    status, body, sent = reading(triple, opened(status=state, url=None))
    assert (status, body) == (200, sent)


def test_other_members_still_close_the_reading(triple):
    assert reading(triple, {**published('held'), 'other': 1})[:2] == (502, {'code': 'CODELIST_RESPONSE_INVALID'})
    assert reading(triple, {'other': 1})[:2] == (502, {'code': 'CODELIST_RESPONSE_INVALID'})


def with_rows(rows, code='KEY_UNIQUENESS_OR_MINIMALITY'):
    return blocked(code, rowOutcome=rows)


@pytest.mark.parametrize('example', ROWS)
def test_private_row_counts_stay_behind(triple, example):
    for name in ('PROPOSE', 'PROPOSE_MIXED'):
        for code in ('KEY_UNIQUENESS_OR_MINIMALITY', 'KEY_INCOMPLETE', 'CSV_ALL_ROWS_QUARANTINED'):
            body = with_rows(ROWS[example], code)
            assert refused(triple, name, body) == (422, blocked(code))


@pytest.mark.parametrize('path,value', [
    (('contract',), 'ouf.csv-row-outcome.v2'), (('rows',), -1), (('rows',), '5'), (('rows',), 2147483648),
    (('cells',), ['private']), (('questionCount',), None), (('reasons', 0, 'code'), 'OTHER'),
    (('reasons', 0, 'row'), 7), (('questions', 0, 'text'), 'private'), (('questions', 0, 'key'), []),
    (('questions', 0, 'answeredIn'), 'MAIL'), (('questions', 0, 'yes', 'effect'), 'DELETE'),
    (('questions',), {}), (('questions',), 'nine')])
def test_counts_out_of_contract_stay_behind(triple, path, value):
    rows = deepcopy(ROWS['otherKey'])
    target = rows
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = rows['questions'] * 9 if value == 'nine' else value
    assert refused(triple, 'PROPOSE', with_rows(rows)) == (422, blocked('KEY_UNIQUENESS_OR_MINIMALITY'))


def test_the_counts_give_way_before_the_reason(triple):
    request = deepcopy(CASES['PROPOSE']['request'])
    body = with_rows(ROWS['otherKey'])
    reason = blocked('KEY_UNIQUENESS_OR_MINIMALITY')
    for budget, seen in ((4096, reason), (500, reason), (60, {'code': 'KEY_UNIQUENESS_OR_MINIMALITY'})):
        request['body']['MaxResultBytes'] = budget
        status, answer = old.invoke(triple, 'PROPOSE', cases=CASES, request=request, response=dict(
            status=422, headers={'Content-Type': 'application/json'}, body=body))[:2]
        assert (status, json.loads(answer)) == (422, seen)


def test_other_services_still_say_only_the_code_of_a_verification(triple):
    for name in ('CATALOG', 'FIRST_LOT', 'PIN_CSV', 'CHECK_I'):
        assert refused(triple, name, blocked('GROUP_MISSING')) == (422, b'')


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


@pytest.fixture(scope='module')
def triple_local(tmp_path_factory):
    path = tmp_path_factory.mktemp('triple-local')
    gw.generate(path, *v2.ARGS, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, include_row_model_exchange=True, codelist_v3=True,
                csv_local_key=True, csv_reader_proofs=True)
    return gw.resolve_routes(path, v2.ARGS, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


def with_links(doc, mapping=True, approval=True):
    doc = deepcopy(doc)
    if mapping is not None:
        doc['mapping']['openLinksV1'] = mapping
    if approval is not None:
        doc['evidence']['thsApproval']['openLinksV1'] = approval
    del doc['mapping']['bundleHash']
    doc['evidence']['bundleHash'] = doc['mapping']['bundleHash'] = old.digest(doc['mapping'])
    return doc


@pytest.mark.parametrize('kind', ['vocabulary', 'local key', 'plain'])
def test_consent_to_public_links(triple, triple_local, dual, kind):
    doc = deepcopy(ordinary.CHECK)
    routes = triple
    if kind == 'local key':
        routes = triple_local
        plan = doc['evidence']['model']['plan']
        ordinary.use_local_key(plan)
        doc['mapping'].update(groups=plan['groups'], roots=plan['roots'])
        doc['mapping']['include'][0] = deepcopy(plan['leaves'][0])
        doc['mapping']['include'][1]['policyRef'] = plan['leaves'][1]['policyRef']
    elif kind == 'plain':
        del doc['evidence']['extensions'], doc['publication']['extensions']
        for leaves in (doc['mapping']['include'], doc['evidence']['model']['plan']['leaves']):
            for leaf in leaves:
                leaf.pop('codelist', None)
    linked = with_links(doc)
    for action in ordinary.CHECKS:
        assert ordinary.forward(routes, action, linked) == linked
        with pytest.raises(Denied):
            ordinary.forward(dual, action, linked)
        for pair in ((True, None), (None, True), (False, False), (True, False), ('true', 'true'), (1, 1)):
            with pytest.raises(Denied):
                ordinary.forward(routes, action, with_links(doc, *pair))
    if kind != 'plain':
        # The digest of the mapping covers the consent.
        stale = deepcopy(linked)
        del stale['mapping']['openLinksV1'], stale['evidence']['thsApproval']['openLinksV1']
        with pytest.raises(Denied):
            ordinary.forward(routes, ordinary.CHECKS[0], stale)
    proofs = [dict(ordinary.CASES['CHECK_' + name]['response']['body'], bundleHash=linked['mapping']['bundleHash'])
              for name in ('I', 'U')]
    proofs[0]['attestationRef'] = 'ingestion:' + old.digest(linked)[7:]
    if kind == 'plain':
        for proof in proofs:
            proof.pop('extensions', None)
    linked['evidence']['attestations'] = proofs
    install = dict(eventId=gw.uid(), candidate=linked, asset=linked['asset'],
                   **{k: linked['mapping']['scope'][k] for k in ('tenant', 'sourceId', 'bundleRef')})
    sent = ordinary.send(routes, 'udp-onboarding-install', body=install, token=dict(tenant_id=ordinary.TENANT),
                         extra={'Idempotency-Key': install['eventId']})
    assert json.loads(sent.body) == install


@pytest.mark.parametrize('name', ['CHECK_I', 'CHECK_U'])
def test_consent_to_public_links_on_the_exchange_route(triple, dual, name):
    def check(routes, body, cases=CASES):
        request = dict(cases[name]['request'], body=body)
        answer = deepcopy(cases[name]['response'])
        answer['body']['bundleHash'] = body['mapping']['bundleHash']
        if name == 'CHECK_I':
            answer['body']['attestationRef'] = 'ingestion:' + old.digest(body)[7:]
        status, _, _, calls, _ = old.invoke(routes, name, request=request, response=answer, cases=cases)
        return status, [c[b'body'] for c in calls]

    doc = CASES[name]['request']['body']
    linked = with_links(doc)
    assert check(triple, linked) == (CASES[name]['response']['status'], [old.wire(linked)])
    for pair in ((True, None), (None, True), (False, False), (True, False), ('true', 'true'), (1, 1)):
        assert check(triple, with_links(doc, *pair)) == (400, [])
    assert check(dual, with_links(v2.CASES[name]['request']['body']), v2.CASES) == (400, [])
    stale = deepcopy(linked)
    del stale['mapping']['openLinksV1'], stale['evidence']['thsApproval']['openLinksV1']
    assert check(triple, stale) == (409, [])
    foreign = deepcopy(linked)
    foreign['mapping']['source'] = 'CSV'
    assert check(triple, foreign) == (400, [])


# The candidates that Onboarding writes and UDP checks, shared as csv-agreement-v3.
CANDIDATES = Path(os.environ.get('CODELIST_CANDIDATES', Path(__file__).parent / 'fixtures/codelist-v3-candidates'))


@pytest.mark.parametrize('name', sorted(p.stem for p in CANDIDATES.glob('*.json') if p.stem != 'index'))
def test_a_shared_candidate_crosses_every_control_route(triple_local, monkeypatch, name):
    v2.keep_nulls(monkeypatch)
    doc = json.loads((CANDIDATES / (name + '.json')).read_bytes())['candidate']
    doc['evidence'].pop('attestations', None)
    scope, extended = doc['mapping']['scope'], 'extensions' in doc['publication']
    claims = dict(tenant_id=scope['tenant'], source_id=scope['sourceId'])
    proofs = []
    for action, owner in zip(ordinary.CHECKS, 'IU'):
        assert ordinary.forward(triple_local, action, doc, **claims) == doc
        case = CASES['CHECK_' + owner]
        proof = dict(case['response']['body'], bundleHash=doc['mapping']['bundleHash'],
                     **{k: doc['mapping'][k] for k in ('configurationHash', 'configRevision')})
        if owner == 'I':
            proof['attestationRef'] = 'ingestion:' + old.digest(doc)[7:]
        proofs.append(proof)
        if extended:
            status, body, _, calls, _ = old.invoke(
                triple_local, 'CHECK_' + owner, request=dict(case['request'], body=doc),
                response=dict(case['response'], body=proof), token=claims, cases=CASES)
            assert (status, len(calls), json.loads(body)) == (case['response']['status'], 1, proof)
        else:
            del proof['extensions']
    # After an expired attestation UDP asks again with these members (LotRecheck) for each effect left (D-166).
    recheck = dict(contract='ouf.lot-recheck.v1', attestationRef=proofs[1]['attestationRef'],
                   candidateHash=old.digest(doc), publicationHash=old.digest(doc['publication']),
                   **{k: doc['mapping'][k] for k in ('scope', 'onboardingVersionId', 'configurationHash',
                                                     'configRevision', 'bundleHash')})
    for effect in ('INSTALL', 'PROMOTE:' + old.digest(doc)):
        body = dict(recheck, effect=effect)
        sent = ordinary.send(triple_local, 'lot-candidate', body=body, role='udp', token=dict(tenant_id=scope['tenant']))
        assert json.loads(sent.body) == body
    doc['evidence']['attestations'] = proofs
    install = dict(eventId=gw.uid(), candidate=doc, asset=doc['asset'],
                   **{k: scope[k] for k in ('tenant', 'sourceId', 'bundleRef')})
    sent = ordinary.send(triple_local, 'udp-onboarding-install', body=install, token=dict(tenant_id=scope['tenant']),
                         extra={'Idempotency-Key': install['eventId']})
    assert json.loads(sent.body) == install
