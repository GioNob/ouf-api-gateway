"""Exercise the actual page hooks with the two Onboarding commands."""
import json
import os
from pathlib import Path

import pytest

from tests.test_execute_delegation import Engine, human
from tests.test_gateway_1254 import digest
from tests.test_row_model_gateway import execute
from tests.test_ths_csv_version import EMPTY, ROOT, post_json
from tests.test_ths_page_route_contract import bundle, covers, guard, release_flags

FIXTURES = Path(__file__).parent / 'fixtures'
MEANING = json.loads((FIXTURES / 'discovery-meaning.json').read_bytes())
DECISION = json.loads((FIXTURES / 'offers-v2.json').read_bytes())['decision']
CARD = MEANING['challengeId']
FEED = ROOT + 'api/' + CARD + '/discovery'
COMMANDS = {'meaning': MEANING, 'decision': DECISION}


@pytest.fixture(scope='module')
def page(tmp_path_factory):
    flags = release_flags('--verified-meaning-terms', '--csv-external-discovery-v2')
    routes = bundle(tmp_path_factory.mktemp('discovery'), **flags)
    review, = (r for r in routes if covers(r, 'GET', ROOT))
    assert review['id'] == 'trusted-human-onboarding-review'
    return review


def test_feed(page):
    assert covers(page, 'GET', FEED)
    assert guard(page, 'GET', FEED, cookie=None)('after=0') == 401
    assert guard(page, 'POST', FEED)() == 404
    assert guard(page, 'GET', FEED, length='1')('after=0') == 400
    run = guard(page, 'GET', FEED)
    for query in ('after=0', 'after=12', 'after=9007199254740991'):
        assert run(query) is None
    for bad in (None, '', 'after=01', 'after=-1', 'after=%31', 'after=1&after=2', 'after=0&actor=x',
                'after=10000000000000000'):
        assert run(bad) == 400


@pytest.mark.parametrize('action', COMMANDS)
def test_command(page, action):
    uri, doc = FEED + '-' + action, COMMANDS[action]
    assert covers(page, 'POST', uri)
    assert guard(page, 'GET', uri)() == 404
    assert guard(page, 'POST', uri, cookie=None)() == 401
    assert guard(page, 'POST', uri, csrf=None)() == 403
    assert guard(page, 'POST', uri)('tenant=other') == 400
    for _ in range(2):
        post_json(page, uri, doc)
    post_json(page, uri, json.dumps(doc).encode().ljust(4096))
    post_json(page, uri, json.dumps(doc).encode().ljust(4097), 413, 'ROW_SIZE')
    post_json(page, uri, b'{"commandKey":"'+doc['commandKey'].encode()+b'",'+json.dumps(doc).encode()[1:], 400)
    for change in (dict(commandKey=EMPTY), dict(challengeId=doc['commandKey']), dict(expectedVersion=0),
                   dict(ordinal=512), dict(tenant='other'), dict(action='OTHER')):
        post_json(page, uri, dict(doc, **change), 400)
    post_json(page, uri, {k: v for k, v in doc.items() if k != 'commandKey'}, 400)
    post_json(page, uri, DECISION if action == 'meaning' else MEANING, 400)


def test_offer_binding(page):
    uri = FEED + '-decision'
    post_json(page, uri, dict(DECISION, action='DISMISS'))
    cancel = dict(DECISION, action='CANCEL_SEARCH')
    post_json(page, uri, cancel, 400)
    del cancel['offerId']
    post_json(page, uri, cancel)
    for action in ('REQUEST_OFFER', 'DISMISS'):
        post_json(page, uri, dict(cancel, action=action), 400)


def test_card_boundary(page):
    for suffix in ('', '-meaning', '-decision'):
        path = FEED + suffix
        method = 'POST' if suffix else 'GET'
        assert covers(page, method, path)
        for bad in ('x', EMPTY, 'ABCD1234' + CARD[8:]):
            assert not covers(page, method, path.replace(CARD, bad))
        assert not covers(page, method, path + '/other')
        assert page['upstream']['retries'] == 0
        engine = Engine(human(), uri=path)
        ngx = engine.lua.globals()[b'ngx']
        for status in (204, 408, 425, 429, 500, 501, 503, 599, 403, 409):
            delay = b'108000' if status in (408, 425, 429) or status >= 500 else None
            ngx[b'status'] = status
            headers = ngx[b'header']
            headers[b'Retry-After'], headers[b'X-OUF-Review-Actor'] = delay, b'a'*64
            execute(engine, page, ['serverless-post-function'])
            assert (ngx[b'status'], headers[b'Retry-After'], headers[b'X-OUF-Review-Actor']) == (status, delay, b'a'*64)


def test_postgres_discovery_decision(page):
    """Replay only in the Lua harness, using a synthetic Onboarding V142 decision."""
    dsn = os.getenv('OUF_TEST_DISCOVERY_DSN')
    if not dsn:
        pytest.skip('requires isolated Onboarding V142 and OUF_TEST_DISCOVERY_DECISION')
    import psycopg
    key = os.environ['OUF_TEST_DISCOVERY_DECISION']
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.read_only = True
        row, = db.execute("""
            select challenge_id::text, discovery_version, request, request_hash, receipt
              from ouf_onboarding.csv_discovery_offer where command_key=%s and request ? 'action'
        """, (key,)).fetchall()
    challenge, version, command, fingerprint, receipt = row
    assert command['commandKey'] == key and command['challengeId'] == challenge
    assert fingerprint == 'sha256:' + digest(command)
    assert version == command['expectedDiscoveryVersion'] + 1
    assert receipt['contract'] == command['contract'] and receipt['ordinal'] == command['ordinal']
    feed = ROOT + 'api/' + challenge + '/discovery'
    assert guard(page, 'GET', feed)('after=' + str(version)) is None
    for _ in range(2):
        post_json(page, feed + '-decision', command)
