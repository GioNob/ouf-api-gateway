"""The checks that give way (--csv-max-rows) decide exactly as the others, and nothing passes between two requests."""
import hashlib
import json
import random
from copy import deepcopy

import pytest

from tests import test_codelist_ordinary as ordinary
from tests import test_codelist_triple as triple
from tests import test_csv_reader_proofs_v2 as proofs
from tests.test_execute_delegation import Engine, workload
from tests.test_large_files import OPTIONS, ROWS, candidate, resolved, resources
from tools import csv_lua, large_files

GIVES_WAY = 'ngx.sleep(0)'
ODD = ('', '\\', '"', '\\"', '\\\\"', '{"a":1,"a":2}', '\u00e8\U0001f600\u2028', '\x00\x1f', 'a' * 300, ':', '["', '1.0',
       None, True, 0, -1, 1.5, 2 ** 53, 2 ** 53 + 1, {}, [], [[]], {'': ''}, {'"': '\\'}, [None, {}], 'sha256:' + '0' * 64)


@pytest.fixture(scope='module')
def doors(tmp_path_factory):
    """The same release with the checks in one breath, and with many more turns."""
    with pytest.MonkeyPatch.context() as patch:
        select = csv_lua._select
        patch.setattr(csv_lua, '_select', lambda name, source, marker, enabled: select(
            name, source, marker, enabled and marker != 'TURNS'))
        before = resolved(tmp_path_factory, csv_max_rows=ROWS)
    after = resolved(tmp_path_factory, csv_max_rows=ROWS)
    for route_id in large_files.CANDIDATES:
        for hook in after[route_id]['plugins'].values():
            if 'functions' in hook:
                hook['functions'] = [code.replace('steps % 1000', 'steps % 25') for code in hook['functions']]
    return before, after


def test_only_the_checks_of_large_files_give_way():
    def yielding(routes):
        return {key for key, route in routes.items() if GIVES_WAY in json.dumps(route)}

    assert yielding(resources(**OPTIONS)) == set()
    routes = resources(**OPTIONS, csv_max_rows=ROWS)
    assert yielding(routes) == set(large_files.CANDIDATES)
    for route_id in large_files.CANDIDATES:
        hooks = [hook for hook in routes[route_id]['plugins'].values() if 'functions' in hook]
        assert {hook['phase'] for hook in hooks if GIVES_WAY in json.dumps(hook)} <= {'rewrite', 'access'}


def places(node, path=()):
    yield path
    children = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for key, value in children:
        yield from places(value, (*path, key))


def altered(chance, doc):
    """One or two changes anywhere in a valid document, then sometimes in its text."""
    doc = deepcopy(doc)
    for _ in range(chance.randint(0, 2)):
        path = chance.choice([p for p in places(doc) if p])
        parent = doc
        for key in path[:-1]:
            parent = parent[key]
        change = chance.randrange(4)
        if change == 0:
            del parent[path[-1]]
        elif change == 1 and isinstance(parent, list):
            parent.append(deepcopy(parent[path[-1]]))
        elif change == 2 and isinstance(parent, dict):
            parent[chance.choice(['extra', '"', '\\', '\u00e8', 'contract'])] = chance.choice(ODD)
        else:
            parent[path[-1]] = chance.choice(ODD)
    text = json.dumps(doc, ensure_ascii=chance.random() < .5, separators=chance.choice([(',', ':'), (' , ', ' : ')]))
    if chance.random() < .3:
        at = chance.randrange(len(text))
        text = chance.choice([
            text.replace('"contract":', '"contract":"x","contract":', 1), text.replace('"contract"', '"\\u0063ontract"', 1),
            text[:at], text[:at] + chance.choice('{}[]",:\\ 0') + text[at:], ' ' + text + '\n', '[' + text + ']',
            text.replace(':10000', ':10000.0', 1), text.replace(':10000', ':1e4', 1)])
    return text.encode()


class Requests:
    """One compiled guard for more requests, as in a worker. Every wait hands over to another of them."""

    def __init__(self, route):
        self.engine = Engine(workload())
        lua = self.engine.lua
        core = self.engine.modules[b'apisix.core']
        core[b'json'] = cjson = self.engine.modules[b'cjson.safe']
        proofs.exchange.preserve_nulls(self.engine)
        core[b'schema'] = lua.table_from({b'check': lambda *_: True})
        decode, graphs = cjson[b'decode'], {}
        # The schemas of the release are the same large text for every request. The guards only read them.
        self.decode = lambda raw: graphs.setdefault(raw, graphs.get(raw) or decode(raw)) if len(raw) > 200_000 else decode(raw)
        self.route = self.decode(json.dumps(dict(matched_route=dict(value=route))).encode())
        # Tables made by Python cannot be built inside a coroutine: the scheduler below decodes for it.
        cjson[b'decode'] = lua.eval(b"function(raw) return coroutine.yield('decode', raw) end")
        self.engine.modules[b'resty.openssl.digest'] = lua.eval(b'''function(sha)
            return {new = function() return {final = function(_, data) return sha(data) end} end}
        end''')(lambda data: hashlib.sha256(data).digest())
        lua.execute(b'''ngx.exit = function(code) error({code = code}) end
            ngx.sleep = function() coroutine.yield('wait') end''')
        hook = route['plugins']['serverless-pre-function']['functions']
        guards = [code for code in hook if 'unique_members(' in code and "names = {'onboarding'" not in code]
        assert len(guards) == 2
        compiled = lua.table_from([lua.execute(code.encode()) for code in guards])
        # A forgotten local would be shared by every request of the worker.
        lua.execute(b"setmetatable(_G, {__newindex = function(_, name) error('global ' .. tostring(name)) end})")
        self.start = lua.eval(b'''function(guards, route, use, decode)
            local ctx = {matched_route = route.matched_route}
            local body = coroutine.create(function()
                for _, guard in ipairs(guards) do guard(nil, ctx) end
            end)
            return function(raw)
                use(raw)
                local ok, reason, text = coroutine.resume(body)
                while ok and reason == 'decode' do ok, reason, text = coroutine.resume(body, decode(text)) end
                if not ok then return 'end', type(reason) == 'table' and reason.code or 'error: ' .. tostring(reason) end
                if coroutine.status(body) == 'dead' then return 'end', ctx.ouf_codes and 'codes' or 'plain' end
                return 'wait'
            end
        end''')
        self.compiled = compiled

    def use(self, raw):
        self.engine.body = raw

    def open(self):
        return self.start(self.compiled, self.route, self.use, self.decode)

    def run(self, bodies, chance=None):
        """The outcome of each body, and how many times the requests waited."""
        waiting = {number: self.open() for number in range(len(bodies))}
        outcomes, waits = [None] * len(bodies), 0
        while waiting:
            number = chance.choice(list(waiting)) if chance else min(waiting)
            state, *outcome = waiting[number](bodies[number])
            if state == b'end':
                outcomes[number], = outcome
                del waiting[number]
            else:
                waits += 1
        return outcomes, waits


@pytest.mark.parametrize('action', ['ingestion-mapping-compatibility', 'udp-mapping-compatibility'])
def test_same_decision_for_generated_messages(doors, action):
    chance = random.Random(510)
    bases = [candidate(rows, source) for rows in (1, 12) for source in (
        triple.CASES['CHECK_I']['request']['body'], triple.CASES['CHECK_U']['request']['body'])]
    bodies = [json.dumps(base).encode() for base in bases]
    bodies += [altered(chance, chance.choice(bases)) for _ in range(200)]
    before, after = (Requests(door['row-model-' + action]) for door in doors)
    expected, waits = before.run(bodies)
    assert waits == 0 and not [text for text in expected if isinstance(text, bytes) and text.startswith(b'error')]
    # Some pass, some stop for the shape and some for the hashes.
    assert {b'codes', 400, 409} <= set(expected) and expected[:len(bases)] == [b'codes'] * len(bases)
    assert after.run(bodies)[0] == expected
    # Twelve requests at a time in the same worker, in random order.
    for start in range(0, len(bodies), 12):
        group = bodies[start:start + 12]
        outcomes, waits = after.run(group, chance)
        assert outcomes == expected[start:start + 12] and waits


def test_an_interrupted_request_leaves_nothing(doors):
    route = doors[1]['row-model-udp-mapping-compatibility']
    good = json.dumps(candidate(12, triple.CASES['CHECK_U']['request']['body'])).encode()
    bad = good.replace(b'"rowCount": 12', b'"rowCount": 12, "rowCount": 12')
    requests = Requests(route)
    for steps in (1, 10, 40):
        abandoned = requests.open()
        for _ in range(steps):
            assert abandoned(good) == b'wait'
        assert requests.run([good, bad])[0] == [b'codes', 400]


def test_same_answers_on_the_exchange(doors):
    """The whole guard, with the hashes that it computes for the recipient."""
    chance = random.Random(511)
    case = deepcopy(triple.CASES['CHECK_I'])
    doc = case['request']['body'] = candidate(12, case['request']['body'])
    case['response']['body'].update(bundleHash=doc['mapping']['bundleHash'],
                                    attestationRef='ingestion:' + ordinary.digest(doc)[7:])
    bodies = [None] + [altered(chance, doc) for _ in range(40)]
    answers = [[proofs.exchange.invoke(door, 'CHECK_I', request=case['request'], response=case['response'],
                                       cases=triple.CASES, raw=raw)[:2] for raw in bodies] for door in doors]
    assert answers[0] == answers[1] and answers[0][0][0] == 200
    assert {status for status, _ in answers[0]} >= {200, 400}


def test_same_members_for_any_text():
    def members(turns):
        engine = Engine(workload())
        code = csv_lua.lua_source('source_api_json.lua', csv=True, csv_reader_proofs=True, turns=turns)
        check = engine.lua.execute(code.encode() + b'\nreturn unique_members')
        json_module = engine.modules[b'cjson.safe']
        proofs.exchange.preserve_nulls(engine)

        def ask(raw, safe):
            capture = engine.lua.table()
            return check(json_module, raw, None, safe, capture), capture[b'first'], capture[b'last']
        return ask

    chance, (before, after) = random.Random(512), (members(False), members(True))
    seen = set()
    for number in range(6000):
        if number % 2:
            value = {chance.choice(['a', 'Arguments', '"', '\\', 'b\\"']): chance.choice(ODD) for _ in range(3)}
            raw = json.dumps([value, {'x': value}] if number % 4 == 1 else value).encode()
            if chance.random() < .3:
                raw = raw.replace(b'{', b'{"a":1,', 1)
        else:
            raw = ''.join(chance.choices('{}[]",:\\ a1-', k=chance.randrange(40))).encode()
        expected = before(raw, number % 3 == 0)
        assert after(raw, number % 3 == 0) == expected, raw
        seen.add(expected[0])
    assert seen == {True, False}
