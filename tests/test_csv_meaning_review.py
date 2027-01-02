"""Offline release and transport checks for CSV meaning review."""
import json
import os
from pathlib import Path

import pytest

from tests import test_csv_discovery_gateway as csv
from tests import test_row_model_gateway as gw
from tests.test_csv_release_routes import ACCESS_OWNER, ACCESS_PAGE, ACCESS_SCOPE
from tests.test_execute_delegation import Denied, Engine, human, workload

ARGS = ('1' * 40, '.github/workflows/ci.yml', '11')
PAGE = ACCESS_PAGE.removesuffix('access') + 'meanings'
OWNER = ACCESS_OWNER.removesuffix('review/access') + 'meanings'


def test_review_requires_v2(tmp_path):
    with pytest.raises(ValueError, match='boolean'):
        gw.generate(tmp_path, *ARGS, include_row_model_v2=True, csv_meaning_review='true')
    with pytest.raises(ValueError, match='include-row-model-v2'):
        gw.generate(tmp_path, *ARGS, csv_meaning_review=True)


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    directory = tmp_path_factory.mktemp('review')
    gw.generate(directory, *ARGS, include_row_model_v2=True, csv_meaning_review=True)
    return gw.resolve_routes(directory, ARGS, v2=True, exchange=False)


def test_proposal_limit(routes):
    assert routes['row-model-propose']['plugins']['client-control']['max_body_size'] == 3 * 2**20


VECTORS = json.loads((Path(__file__).parent / 'fixtures/csv-meaning-review.json').read_bytes())
OFFERS = VECTORS['meaningOffers']
SESSION = {'Cookie': 'session=demo', 'X-CSRF-TOKEN': 'demo'}
THS = dict(human(), azp='cometa-ths_2.demo', scope=ACCESS_SCOPE)


def send(routes, path, command, claims=THS, headers=SESSION, size=0):
    name = 'review' if path.startswith('/trusted-human/') else 'approvals-post'
    route = routes['trusted-human-onboarding-' + name]
    engine = Engine(claims, headers, command, uri=path)
    engine.lua.globals()[b'ngx'][b'var'][b'request_method'] = b'POST'
    engine.lua.globals()[b'ngx'][b'var'][b'request_uri'] = path.encode()
    ngx = engine.lua.globals()[b'ngx']
    ngx[b'req'][b'get_method'] = lambda: b'POST'
    engine.body = original = engine.body.ljust(size)
    ngx[b'var'][b'content_length'] = str(len(original)).encode()
    phases = ['serverless-pre-function', 'serverless-post-function']
    gw.execute(engine, route, [p for p in phases if p in route['plugins']])
    assert engine.body == original
    return engine.headers


@pytest.mark.parametrize('path', [PAGE, OWNER])
def test_selection(routes, path):
    draft = VECTORS['draft']
    headers = send(routes, path, draft, size=262144)
    if path == PAGE:
        assert b'authorization' not in headers and headers[b'x-csrf-token'] == b'demo'
        assert headers[b'cookie'] == b'session=demo'
        with pytest.raises(Denied, match='403'):
            send(routes, path, draft, headers={'Cookie': 'session=demo'})
    else:
        for actor in (human(), dict(THS, client_id=gw.MCP), dict(THS, ouf_actor_type='SERVICE')):
            with pytest.raises(Denied, match='403'):
                send(routes, path, draft, actor)
    with pytest.raises(Denied, match='401|403'):
        send(routes, path, draft, dict(workload(), azp=gw.MCP, scope=ACCESS_SCOPE), {})
    send(routes, path, VECTORS['submission'])
    with pytest.raises(Denied, match='413'):
        send(routes, path.removesuffix('meanings') + 'changes', draft, size=65537)
    choice = dict(action='EXCLUDE', open=False, checked=False)
    send(routes, path, dict(draft, columns=[dict(choice, ordinal=i) for i in range(1024)]))
    with pytest.raises(Denied, match='413'):
        send(routes, path, draft, size=262145)
    first, second = draft['columns']
    for columns in ([], [first, first], [second, first], [dict(first, extra=True)],
                    [dict(first, action='KEEP')], [dict(first, optionId='bad')], [first]*1025):
        with pytest.raises(Denied, match='422'):
            send(routes, path, dict(draft, columns=columns))
    for changes in (dict(extra=True), dict(complete=1), dict(expectedVersion=False),
                    dict(commandKey='bad'), dict(contract='other')):
        with pytest.raises(Denied, match='422'):
            send(routes, path, dict(draft, **changes))


def propose(routes, offers, **kw):
    return csv.delegated(routes['row-model-propose'], csv.REVIEW, dict(csv.PROPOSAL, meaningOffers=offers), **kw)


def test_signed_offers(routes):
    csv.delegated(routes['row-model-propose'], csv.REVIEW, csv.PROPOSAL)
    sent = propose(routes, OFFERS)
    receipt = csv.verify_binding(sent.headers[b'x-ouf-source-api-receipt'].decode(), gw.OWNER_KEY.encode(),
                                 'ouf-source-api-owner-v1', 'bad')
    assert receipt['bodyHash'] == csv.digest(sent.body)
    assert json.loads(sent.body)['Arguments']['meaningOffers'] == OFFERS
    a, b = VECTORS['conflicts'][0]
    shared = [OFFERS['columns'][i]['options'][0] for i in (a, b)]
    assert shared[0]['nodes'] == shared[1]['nodes']
    assert shared[0]['leaf']['target'] == shared[1]['leaf']['target']
    node, = shared[0]['nodes']
    path = [[step['propertyIri'], step['classIri']] for step in node['path']]
    assert node['id'] == 'n-' + csv.v2.H(path)[7:31]
    for column in OFFERS['columns']:
        for option in column['options']:
            assert option['optionId'] == csv.v2.H({k: option[k] for k in ('leaf', 'nodes', 'evidence')})
    for changes in (dict(source='other'), dict(scope='ouf.source.api.prepare'), dict(certificate='semantic')):
        with pytest.raises(Denied):
            propose(routes, OFFERS, **changes)


def test_closed_offers(routes):
    column = OFFERS['columns'][1]
    option = column['options'][0]
    for changes in (dict(extra=True), dict(contract='other'), dict(columns=[]),
                    dict(columns=[dict(column, ordinal=0, options=[option]*6)]),
                    dict(columns=[dict(column, ordinal=0, options=[option]*2)])):
        with pytest.raises(Denied):
            propose(routes, dict(OFFERS, **changes))
    for changes in (dict(extra=True), dict(label='a'*91), dict(definition='a'*301), dict(path=['a'*91]),
                    dict(leaf={}), dict(nodes=[{}]), dict(evidence=[{}]),
                    dict(leaf=dict(option['leaf'], dataAccessLabel='OPEN'))):
        with pytest.raises(Denied):
            propose(routes, dict(OFFERS, columns=[dict(column, ordinal=0, options=[dict(option, **changes)])]))


def test_only_offers_get_extra_bytes(routes):
    sent = propose(routes, OFFERS)
    raw = sent.body
    start = raw.index(b'{', raw.index(b'"meaningOffers"'))
    _, length = json.JSONDecoder().raw_decode(raw[start:].decode())
    padded = raw[:start+1] + b' '*(2**20-length) + raw[start+1:]
    propose(routes, OFFERS, raw=padded.ljust(3 * 2**20))
    with pytest.raises(Denied, match='413'):
        propose(routes, OFFERS, raw=padded[:start+1] + b' ' + padded[start+1:])
    with pytest.raises(Denied, match='413'):
        csv.delegated(routes['row-model-propose'], csv.REVIEW, csv.PROPOSAL, padding=2**21+1)


def test_disabled(tmp_path, routes):
    gw.generate(tmp_path, *ARGS, include_row_model_v2=True)
    off = gw.resolve_routes(tmp_path, ARGS, v2=True, exchange=False)
    assert off.keys() == routes.keys()
    assert {k for k in routes if off[k] != routes[k]} == {
        'row-model-propose', 'trusted-human-onboarding-review', 'trusted-human-onboarding-approvals-post'}
    with pytest.raises(Denied):
        propose(off, OFFERS)
    assert b'/meanings' not in (tmp_path / 'bundle.json').read_bytes()
    for key in ('row-model-read', 'trusted-human-onboarding-review', 'trusted-human-onboarding-approvals-get'):
        # Owner JSON (meaningChange and meaningReview) and status codes pass through unchanged.
        plugins = routes[key]['plugins']
        assert set(plugins.get('response-rewrite', {})) <= {'headers'}
        assert not any(plugin.get('phase') == 'body_filter' for plugin in plugins.values())
    for key in ('trusted-human-onboarding-review', 'trusted-human-onboarding-approvals-post'):
        assert off[key]['plugins'].get('limit-count') == routes[key]['plugins'].get('limit-count')


def test_postgres_meaning_choices(routes):
    """Match the signed offer and submitted selection after a PostgreSQL JSONB round trip."""
    dsn = os.getenv('OUF_TEST_READER_DSN')
    if not dsn:
        pytest.skip('requires isolated PostgreSQL')
    import psycopg
    proposal = propose(routes, OFFERS)
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.read_only = True
        rows = db.execute("""
            select c->>'ordinal', choice->>'action', opt
            from jsonb_array_elements(%s::jsonb #> '{Arguments,meaningOffers,columns}') c
            join jsonb_array_elements(%s::jsonb->'columns') choice
                on c->>'ordinal' = choice->>'ordinal'
            left join lateral jsonb_array_elements(c->'options') opt
                on opt->>'optionId' = choice->>'optionId'
            order by (c->>'ordinal')::integer
        """, (proposal.body.decode(), json.dumps(VECTORS['submission']))).fetchall()
    assert len(rows) == len(OFFERS['columns'])
    for ordinal, action, option in rows:
        choice = VECTORS['submission']['columns'][int(ordinal)]
        assert choice['action'] == action
        if action == 'SELECT':
            assert csv.v2.H({k: option[k] for k in ('leaf', 'nodes', 'evidence')}) == choice['optionId']
        else:
            assert option is None
