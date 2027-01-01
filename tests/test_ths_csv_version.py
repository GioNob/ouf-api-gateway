"""Exercise the actual session route, including the body hooks, without APISIX or a network."""
import hashlib
import json

import pytest

from tests.test_codelist_exchange import preserve_nulls
from tests.test_execute_delegation import Denied, Engine, human
from tests.test_row_model_gateway import execute
from tests.test_ths_page_route_contract import bundle, covers, guard, release_flags
from tools.gateway_release_bundle import canonical

ROOT = '/trusted-human/onboarding/'
PRACTICE = '00000000-0000-4000-8000-000000000002'
SELECTION = '00000000-0000-4000-8000-000000000022'
EMPTY = '00000000-0000-0000-0000-000000000000'
HASH = 'sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a'
DEST = ROOT + 'api/destinations/' + SELECTION
BASE = ROOT + 'api/' + PRACTICE + '/csv-version/'
COMMANDS = {
    'choose': dict(expectedVersion=1, commandKey='00000000-0000-4000-8000-000000000024',
                   mode='REPLACE', optionId='00000000-0000-4000-8000-000000000023'),
    'lookup': dict(revision=1),
    'differences': dict(revision=1, comparisonHash=HASH, offset=0, limit=25),
    'renew': dict(revision=1, version=8, decisionRef='00000000-0000-4000-8000-000000000025',
                  reason='RETRY_AFTER_SERVICE_RECOVERY', attempts=32, seconds=3600),
    'rename': dict(revision=1, configurationHash=HASH, commandKey='00000000-0000-4000-8000-000000000027',
                   pairs=[dict(fromOrdinal=0, toOrdinal=1)]),
}


@pytest.fixture(scope='module')
def page(tmp_path_factory):
    routes = bundle(tmp_path_factory.mktemp('csv-ths'), **release_flags())
    route, = (r for r in routes if covers(r, 'GET', ROOT))
    return route


def test_version_off(tmp_path):
    # The digest freezes the published profile before D-245 references, verified terms and European catalogues.
    # Changed since: verified column meanings on the open-data route and the open-data summary in the practice (D-252).
    routes = bundle(tmp_path, **dict(release_flags(), csv_version=False, references=False, verified_meaning_terms=False,
                                     csv_external_discovery_v2=False))
    resources = json.loads((tmp_path / 'bundle.json').read_bytes())['resources']
    assert hashlib.sha256(canonical(resources)).hexdigest() == '4be123827ac95009a02c4841bc0239a70875533fc3001665bff1ca65ead108db'
    for url in [DEST, DEST + '/choose', *(BASE + name for name in COMMANDS if name != 'choose')]:
        assert not any(covers(r, m, url) for r in routes for m in ('GET', 'POST'))


def test_destinations(page):
    assert covers(page, 'GET', DEST)
    run = guard(page, 'GET', DEST)
    assert guard(page, 'GET', DEST, cookie=None)('offset=0&limit=25') == 401
    for offset, limit in [(0, 25), (25, 25), (1, 1), (1000000, 50)]:
        assert run(f'offset={offset}&limit={limit}') is None
    for query in ('offset=1000001&limit=25', 'offset=0&limit=51', 'offset=0&limit=0'):
        assert run(query) == 400
    for value in ('', '01', '-1', '+1', '%31', '1e0', '1.0', 'null'):
        assert run('offset=' + value + '&limit=25') == 400
        assert run('offset=25&limit=' + value) == 400


@pytest.mark.parametrize('bad', ['x', EMPTY, 'A' * 8 + PRACTICE[8:], PRACTICE + '0'])
def test_closed_ids(page, bad):
    for method, url, key in [('GET', DEST, SELECTION), ('POST', DEST + '/choose', SELECTION),
                             ('POST', BASE + 'lookup', PRACTICE)]:
        invalid = url.replace(key, bad)
        assert not covers(page, method, invalid)
        assert guard(page, method, invalid)() == 404


def test_navigation(page):
    run = guard(page, 'GET', ROOT)
    for query in ('view=destinations&selectionRef=' + SELECTION,
                  'view=rename&practice=' + PRACTICE + '&revision=1',
                  'view=csv-version&practice=' + PRACTICE + '&revision=2147483647'):
        assert run(query) is None and run(query + '&__ths_login') is None
        for bad in (query + '&other=1', query + '&' + query, query + '&__ths_login&__ths_login',
                    query.split('&')[0], query.replace('00000000-', 'AAAA0000-'),
                    query.replace(PRACTICE, EMPTY).replace(SELECTION, EMPTY), query.replace('view', '%76iew')):
            assert run(bad) == 400, bad
    for revision in ('0', '01', '1.0', '2147483648', 'null'):
        assert run('view=rename&practice=' + PRACTICE + '&revision=' + revision) == 400


def post(page, action, doc, expected=None, code='ROW_ARGUMENTS'):
    uri = DEST + '/choose' if action == 'choose' else BASE + action
    post_json(page, uri, doc, expected, code)


def post_json(page, uri, doc, expected=None, code='ROW_ARGUMENTS'):
    headers = {'Cookie': 'session', 'X-CSRF-TOKEN': 'csrf', 'Content-Type': 'application/json', 'X-OUF-Actor': 'forged'}
    engine = Engine(human(), headers, uri=uri)
    preserve_nulls(engine)
    raw = engine.body = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
    ngx = engine.lua.globals()[b'ngx']
    ngx[b'var'][b'request_uri'] = uri.encode()
    ngx[b'var'][b'request_method'] = b'POST'
    ngx[b'var'][b'content_length'] = str(len(raw)).encode()
    ngx[b'req'][b'get_method'] = lambda: b'POST'
    try:
        execute(engine, page, ['serverless-pre-function'])
    except Denied as end:
        assert end.args[0] == expected
        assert json.loads(engine.response_body) == dict(status='REJECTED', code=code)
    else:
        assert expected is None
        assert engine.body == raw
        assert engine.headers == {k.lower().encode(): v.encode() for k, v in headers.items() if not k.startswith('X-OUF')}


@pytest.mark.parametrize('action', COMMANDS)
def test_command(page, action):
    uri = DEST + '/choose' if action == 'choose' else BASE + action
    assert covers(page, 'POST', uri)
    assert guard(page, 'POST', uri, cookie=None)() == 401
    assert guard(page, 'POST', uri, csrf=None)() == 403
    assert guard(page, 'POST', uri)('tenant=other') == 400
    doc = COMMANDS[action]
    post(page, action, doc)
    post(page, action, json.dumps(doc).encode().ljust(65536))
    post(page, action, json.dumps(doc).encode().ljust(65537), 413, 'ROW_SIZE')
    post(page, action, dict(doc, tenant='other'), 400)
    post(page, action, {k: v for k, v in list(doc.items())[1:]}, 400)
    post(page, action, dict(doc, **{next(iter(doc)): None}), 400)


def test_closed_bodies(page):
    for raw in (b'{"revision":1,"revision":2}', b'{"revision":1.0}', b'{"revision":1e0}', b'{"revision":"1"}',
                b'{"revision":0}', b'{"revision":2147483648}'):
        post(page, 'lookup', raw, 400)
    post(page, 'choose', dict(COMMANDS['choose'], mode='NEW', optionId=None))
    for changes in (dict(optionId=None), dict(commandKey=EMPTY), dict(mode='NEW'), dict(expectedVersion=0)):
        post(page, 'choose', dict(COMMANDS['choose'], **changes), 400)
    for changes in (dict(limit=0), dict(limit=101), dict(offset=-1), dict(offset=2147483648), dict(comparisonHash=HASH[7:])):
        post(page, 'differences', dict(COMMANDS['differences'], **changes), 400)
    post(page, 'differences', dict(COMMANDS['differences'], limit=100, offset=2147483647))
    for changes in (dict(attempts=0), dict(attempts=129), dict(seconds=0), dict(seconds=86401), dict(reason='other')):
        post(page, 'renew', dict(COMMANDS['renew'], **changes), 422, 'CSV_RENEWAL_INVALID')
    pairs = [dict(fromOrdinal=i, toOrdinal=i) for i in range(512)]
    post(page, 'rename', dict(COMMANDS['rename'], pairs=pairs))
    for invalid in ([], pairs + pairs[:1], [dict(fromOrdinal=0, toOrdinal=512)]):
        post(page, 'rename', dict(COMMANDS['rename'], pairs=invalid), 400)
    post(page, 'rename', dict(COMMANDS['rename'], pairs=pairs[:1] * 2), 422, 'CSV_RENAME')


def test_owner_waits_and_refusals(page):
    # No retry of a mutation in the proxy, no response body rewriting. The THS
    # reader receives the owner's status, code, and delay even after revocation.
    assert page['upstream']['retries'] == 0
    assert set(page['plugins']) == {'client-control', 'serverless-pre-function', 'serverless-post-function'}
    assert page['plugins']['serverless-post-function']['phase'] == 'header_filter'
    for uri in (DEST, BASE + 'differences'):
        engine = Engine(human(), uri=uri)
        preserve_nulls(engine)
        ngx = engine.lua.globals()[b'ngx']
        for status in (202, 408, 425, 429, 500, 502, 503, 504, 599, 403, 409, 410, 412, 413, 422):
            ngx[b'status'] = status
            delay = b'3600' if status in (202, 408, 425, 429) or status >= 500 else None
            ngx[b'header'][b'Retry-After'] = delay
            execute(engine, page, ['serverless-post-function'])
            assert (ngx[b'status'], ngx[b'header'][b'Retry-After']) == (status, delay)
