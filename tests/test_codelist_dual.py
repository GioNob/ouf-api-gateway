"""Run both owner packages on one resolved release."""
import json
import random
from copy import deepcopy
from functools import partial

import pytest

from tests.csv_chat_vectors import projected

from tests import test_codelist_exchange as old
from tests import test_codelist_ordinary as ordinary
from tests import test_row_model_gateway as gw
from tests.test_execute_delegation import Denied, Engine
from tools import release_family_codelist as generator

PACKAGE = old.PACKAGE.with_name('ouf.codelist-exchange.v2')
CASES = projected(json.loads((PACKAGE / 'vectors.json').read_bytes()))
LIMIT = 2 ** 21
ARGS = ('1' * 40, '.github/workflows/ci.yml', '11')


@pytest.fixture(scope='module')
def dual(tmp_path_factory):
    path = tmp_path_factory.mktemp('dual')
    gw.generate(path, *ARGS, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, include_row_model_exchange=True, codelist_v2=True)
    return gw.resolve_routes(path, ARGS, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


def test_opt_in(tmp_path):
    with pytest.raises(ValueError, match='exchange'):
        gw.generate(tmp_path, *ARGS, include_row_model_v2=True, codelist_v2=True)


def invoke(routes, name, **kwargs):
    return old.invoke(routes, name, cases=CASES, **kwargs)


@pytest.mark.parametrize('name', CASES)
def test_matrix(dual, name):
    old.test_exchange(dual, name)
    old.test_mutations(dual, name)
    check_matrix(dual, name, CASES)


def check_matrix(dual, name, cases):
    call_profile = partial(old.invoke, cases=cases)

    v = cases[name]
    for key in ('response', 'abstention', 'waiting'):
        if key in v:
            answer = v[key]
            status, body, _, sent, _ = call_profile(dual, name, response=answer)
            assert (status, len(sent)) == (answer['status'], 1), (name, key)
            assert body == (old.wire(answer['body']) if answer['body'] is not None else b'')
            q = v['request']
            assert sent[0][b'body'] == (old.wire(q['body']) if q['body'] is not None else None)


@pytest.mark.parametrize('name', CASES)
def test_rejections(dual, legacy, name):
    check_rejections(dual, legacy, name, CASES)


def check_rejections(dual, legacy, name, cases):
    call_profile = partial(old.invoke, cases=cases)

    for change in cases[name]['reject']:
        v = old.mutate(name, change, cases=cases)
        status, body, _, calls, _ = call_profile(dual, name, request=v['request'], response=v['response'])
        older = change['set'] in (ordinary.PROFILE, ['ouf.codelist.v2'])
        neutral = name.startswith('PIN_') or name.endswith('_localMap')
        if older and (neutral or name.endswith('_evidence') and change['set'] == ['ouf.codelist.v2']):
            # GET selectors, local maps and v2/v3 evidence have no profile of their own.
            # Require the entire exchange to pass on the preceding release.
            assert old.invoke(legacy, name, request=v['request'], response=v['response'])[:2] == (status, body)
            assert status == 200
            continue
        assert old.rejected(status, body), (name, change['path'], status)
        if change['path'].startswith('/request/') and not older:
            assert not calls, (name, change['path'])


@pytest.fixture(scope='module')
def legacy(tmp_path_factory):
    return gw.release_routes(tmp_path_factory, True, False, v2=True, exchange=True,
                             overrides={'iam.workloadClients.onboarding': 'client-o'})


def test_ordinary(dual, monkeypatch):
    check_ordinary(dual, monkeypatch, CASES)


def keep_nulls(monkeypatch):
    original = Engine.__init__

    def initialize(engine, *args, **kwargs):
        original(engine, *args, **kwargs)
        old.preserve_nulls(engine)

    monkeypatch.setattr(Engine, '__init__', initialize)


def check_ordinary(dual, monkeypatch, cases):
    # The v2 target and interval have required, nullable members.
    keep_nulls(monkeypatch)
    chain = cases['CHECK_I']['history']
    for action, doc in ordinary.commands().items():
        assert ordinary.forward(dual, action, doc) == doc
    for action, doc in [('assess', chain['assess']), ('attest', chain['callback']),
                        ('lot-preflight', cases['PREFLIGHT']['request']['body']),
                        *((action, cases['CHECK_I']['request']['body']) for action in ordinary.CHECKS)]:
        assert ordinary.forward(dual, action, doc) == doc
        if 'extensions' in doc and action in ('assess', 'attest'):
            with pytest.raises(Denied):
                ordinary.forward(dual, action, dict(doc, extensions=ordinary.PROFILE))
    install = chain['install']

    def deliver(doc):
        return ordinary.send(dual, 'udp-onboarding-install', body=doc,
                             token=dict(tenant_id=doc['tenant']), extra={'Idempotency-Key': doc['eventId']})
    assert json.loads(deliver(install).body) == install
    bad = deepcopy(install)
    bad['candidate']['evidence']['attestations'][1]['extensions'] = ordinary.PROFILE
    with pytest.raises(Denied):
        deliver(bad)
    for owner in ('onboarding', 'authorization'):
        query = chain['installedQuery']
        assert json.loads(ordinary.send(dual, 'udp-installed-'+owner, body=query,
                                      token=dict(tenant_id=query['tenant'])).body) == query


def shape_validator(version, names):
    # Exercise the same Lua compiler without route authority or stale checksums.
    package, pin = ((old.PACKAGE, generator.MANIFEST) if version == 1
                    else (PACKAGE, generator.MANIFEST_V2) if version == 2
                    else (generator.PACKAGE_V3, generator.MANIFEST_V3))
    _, schema = generator.load_exchange(package, pin)
    if 'pinChat' in names:
        schema = generator.exchange_chat(schema, False)
    graph = generator.definitions(schema, names, False)
    engine = Engine({})
    old.preserve_nulls(engine)
    code = (generator.lua_source('source_api_json.lua', csv=True) + '\n' +
            generator.lua_source('codelist_schema.lua').replace('__DEFS__', generator.literal(graph)))
    run = engine.lua.execute(("local cjson = require('cjson.safe')\n" + code +
                              "\nreturn function(name,raw) local x=document(raw); return x and matches(defs[name],x) end").encode())
    return lambda name, value: run(name.encode(), old.wire(value))


@pytest.mark.parametrize('version', [1, 2, 3])
def test_native_shapes(version):
    package = (old.PACKAGE, PACKAGE, generator.PACKAGE_V3)[version - 1]
    native = json.loads((package / 'native-vectors.json').read_bytes())
    valid = shape_validator(version, native)

    def modify(doc, path, *values):
        *parts, key = path.split('/')[1:]
        for part in parts:
            doc = doc[int(part) if isinstance(doc, list) else part]
        if values:
            doc[key] = values[0]
        else:
            del doc[key]

    for name, examples in native.items():
        assert valid(name, examples['publication'])
        for changes in examples['accept']:
            doc = deepcopy(examples['publication'])
            for path, value in changes.items():
                modify(doc, path, value)
            assert valid(name, doc)
        for change in examples['reject']:
            doc = deepcopy(examples['publication'])
            modify(doc, change['path'], *([change['set']] if 'set' in change else []))
            assert not valid(name, doc), (name, change['path'])


def test_v2_only_shapes():
    check_owner_shapes(2, CASES)


def check_owner_shapes(version, cases):
    names = ['artifact', 'pinCsv', 'pinChat', 'pinApi', 'pinChatWithReaders',
             'assessReceipt', 'callbackReceipt', 'installed', 'decision', 'renewal']
    valid = shape_validator(version, names)
    chain = cases['CHECK_I']['history']
    for name in names[5:]:
        assert valid(name, chain[name])
    for name, v in cases.items():
        if name.startswith('PIN_') or name.endswith(('_localMap', '_evidence')):
            side = 'response' if name.startswith('PIN_') else 'request'
            shape = old.ROUTES[name][side]
            doc = v[side]['body']
            assert valid(shape, doc) and not valid(shape, dict(doc, extensions=ordinary.PROFILE))
            if version == 3:
                assert not valid(shape, dict(doc, extensions=['ouf.codelist.v2']))


def test_profiles_and_quotas(dual, legacy):
    check_profiles_and_quotas(dual, legacy, CASES)


def check_profiles_and_quotas(dual, legacy, cases):
    call_profile = partial(old.invoke, cases=cases)

    assert set(dual) == set(legacy)
    for name, v in cases.items():
        route = old.select(dual, v['request'])
        original = old.select(legacy, v['request'])
        assert route['upstream'] == original['upstream']
        for key in ('limit-count', 'openid-connect'):
            assert route['plugins'].get(key) == original['plugins'].get(key)
        for key, value in original['labels'].items():
            if key.endswith(('-cert', '-workload', '-key-env')):
                assert route['labels'][key] == value
        assert not call_profile(dual, name, mtls=False)[3]
        assert not call_profile(dual, name, certificate='authorization')[3]
        if v['request']['method'] != 'HEAD':
            assert not call_profile(dual, name, token=dict(scope='other'))[3]
    for name in ('VERIFY', 'VERIFY_PAGE', 'CHECK_I', 'CATALOG', 'MANIFEST_U', 'PAGE_I', 'FIRST_LOT'):
        assert call_profile(dual, name, response=old.CASES[name]['response'])[0] >= 400
        assert old.invoke(dual, name, response=cases[name]['response'])[0] >= 400
    assert call_profile(legacy, 'VERIFY')[0] >= 400
    name = 'VERIFY_ABSTAIN'
    v = cases[name]
    s = dict(v['response'], body=v['history']['withReceipt'])
    assert call_profile(dual, name, response=s)[:2] == (200, old.wire(s['body']))


def test_limits(dual):
    check_limits(dual, CASES)


def check_limits(dual, cases):
    call_profile = partial(old.invoke, cases=cases)

    for package, ceiling, ordinal, call in [(old.CASES, 4194304, 4095, old.invoke), (cases, LIMIT, 65535, call_profile)]:
        v = package['PAGE_I']
        q = dict(v['request'], body=dict(v['request']['body'], ordinal=ordinal))
        s = deepcopy(v['response'])
        if package is cases:
            s['body']['number'] = ordinal
        raw = old.wire(s['body']).ljust(ceiling)
        assert call(dual, 'PAGE_I', request=q, owner_raw=raw)[0] == 200
        assert call(dual, 'PAGE_I', request=q, owner_raw=raw+b' ')[:2] == (502, old.INVALID)
        q['body']['ordinal'] += 1
        assert not call(dual, 'PAGE_I', request=q)[3]
        raw = old.wire(v['request']['body']).ljust(65536 if package is old.CASES else LIMIT)
        assert call(dual, 'PAGE_I', raw=raw)[0] == 200
        assert call(dual, 'PAGE_I', raw=raw+b' ')[0::3] == (413, [])
    page = cases['VERIFY_PAGE']
    body = dict(page['request']['body'], observationCount=100000)
    body['offset'] = 100000-len(body['observations'])
    del body['pageHash']
    body['pageHash'] = old.digest(body)
    ack = dict(page['response']['body'], pageHash=body['pageHash'], nextOffset=100000)
    assert call_profile(dual, 'VERIFY_PAGE', request=dict(page['request'], body=body),
                  response=dict(page['response'], body=ack))[0] == 200


def test_largest_index(dual):
    # Count actual outbound requests through the generated Lua, including
    # the manifest. APISIX enforces the separate per-route windows.
    sample = CASES['PAGE_I']['response']['body']
    manifest = deepcopy(CASES['MANIFEST_I']['response']['body'])
    concepts = [dict(sample['concepts'][0], iri=f'urn:fixture:entry:{i:05}') for i in range(35700)]
    pages = [dict(sample, number=i//256, concepts=concepts[i:i+256]) for i in range(0, len(concepts), 256)]
    manifest.update(conceptCount=len(concepts), pages=[
        dict(number=p['number'], conceptCount=len(p['concepts']), pageHash=old.digest(p)) for p in pages])
    snapshot = {k: manifest[k] for k in ('schemeIri', 'edition', 'revisionId')}
    manifest['snapshotHash'] = old.digest(dict(snapshot, concepts=concepts))
    del manifest['indexHash']
    manifest['indexHash'] = old.digest(manifest)
    confirmations = {dual['row-model-lot-'+k]['plugins']['limit-count']['key'] for k in ('candidate', 'run')}
    calls = {}
    for reader in ('I', 'U'):
        total = 0
        for ordinal, doc in enumerate([manifest, *pages], -1):
            name = ('MANIFEST_' if ordinal == -1 else 'PAGE_') + reader
            q, s = CASES[name]['request'], CASES[name]['response']
            quota = old.select(dual, q)['plugins']['limit-count']
            assert quota['key_type'] == 'constant' and quota['key'] not in confirmations
            req = dict(q, body=dict(q['body'], ordinal=ordinal, indexHash=manifest['indexHash']))
            status, _, _, sent, _ = invoke(dual, name, request=req, response=dict(s, body=doc))
            assert status == 200
            calls[quota['key']] = calls.get(quota['key'], 0) + len(sent)
            total += len(sent)
        assert total == 141
    assert list(calls.values()) == [282]


@pytest.mark.parametrize('name', ['VERIFY', 'PAGE_U'])
def test_temporary_failures_do_not_replay(dual, name):
    for status in (401, 403, 404, 408, 425, 429, *range(500, 600)):
        failure = dict(status=status, headers={'Retry-After': '14400'}, body={'diagnostic': 'private'})
        code, body, headers, calls, _ = invoke(dual, name, response=failure)
        assert (code, body, len(calls), headers.get(b'Retry-After')) == (503 if status == 408 else status, b'', 1, b'14400')
    unavailable = dict(status=503, headers={}, body=None)
    assert invoke(dual, name, response=unavailable)[2].get(b'Retry-After') == b'5'
    for malformed in (b'{', b'{}', b''):
        assert invoke(dual, name, owner_raw=malformed)[:2] == (502, old.INVALID)
    truncated = deepcopy(CASES[name]['response'])
    truncated['headers']['Content-Length'] = '8'
    assert invoke(dual, name, response=truncated, owner_raw=b'{')[:2] == (504, b'')
    assert invoke(dual, name, mtls=False)[0::3] == (403, [])
    assert invoke(dual, name)[0] == 200


def test_neutral_response(dual):
    name = 'PIN_CSV_MIXED'
    assert invoke(dual, name, owner_raw=b'{}')[:2] == (502, old.INVALID)
    answer = deepcopy(CASES[name]['response'])
    answer['body']['typedColumns']['proofHash'] = old.digest('drift')
    assert invoke(dual, name, response=answer)[:2] == (409, b'')
    assert invoke(dual, name)[0] == 200


def test_search_pin_without_scope(dual):
    check_search_pin_without_scope(dual, CASES)


def check_search_pin_without_scope(dual, cases):
    call_profile = partial(old.invoke, cases=cases)

    name = 'PIN_CSV_MIXED'
    q = deepcopy(cases[name]['request'])
    q['query'] = {k: q['query'][k] for k in ('profileId', 'profileVersion')}
    status, body, *_ = call_profile(dual, name, request=q)
    assert status == 200 and body
    for key, value in (('typedColumns', None), ('proofHash', old.digest('drift')), ('profileHash', old.digest('drift'))):
        answer = deepcopy(cases[name]['response'])
        if value is None:
            del answer['body'][key]
        elif key == 'proofHash':
            answer['body']['typedColumns'][key] = value
        else:
            answer['body']['readerProofs'][key] = value
        assert call_profile(dual, name, request=q, response=answer)[:2] == ((502, old.INVALID) if value is None else (409, b'')), key
    # A scoped request never falls back to an answer without proofs.
    answer = deepcopy(cases[name]['response'])
    del answer['body']['typedColumns'], answer['body']['readerProofs']
    assert call_profile(dual, name, response=answer)[:2] == (409, b'')


def test_summary_can_carry_the_published_page(dual):
    page = 'https://ouf.example.test/trusted-human/published-data/?practice='
    for link, ok in [(page + '1' * 8 + '-1111-4111-8111-' + '1' * 12, True), (page, False),
                     ('https://ouf.example.test/other?practice=' + '1' * 8 + '-1111-4111-8111-' + '1' * 12, False),
                     (page + '1' * 8 + '-1111-4111-8111-' + '1' * 12 + '&next=x', False)]:
        response = deepcopy(CASES['SUMMARY']['response'])
        response['body']['publishedDataUrl'] = link
        status, body, *_ = invoke(dual, 'SUMMARY', response=response)
        assert (status, body) == ((200, old.wire(response['body'])) if ok else (502, old.INVALID))


@pytest.mark.parametrize('rows,distinct', [(1, 2), (3, 0), (0, 1)])
def test_summary_counts(dual, rows, distinct):
    answer = deepcopy(CASES['SUMMARY']['response'])
    s = answer['body']['codelistSummaries'][0]
    s['rows'] = dict(total=4, matched=rows, unmatched=4 - rows)
    s['distinct'] = dict(total=2, matched=distinct, unmatched=2 - distinct)
    assert invoke(dual, 'SUMMARY', response=answer)[:2] == (502, old.INVALID_SUMMARY)


@pytest.mark.parametrize('category', ['ambiguous', 'conflicting', 'outOfPeriod'])
def test_unit_frequencies(dual, category):
    name = 'VERIFY_ABSTAIN'
    case = deepcopy(CASES[name])
    observations = case['request']['body']['evidence']['observations']
    observations.append(deepcopy(observations[0]))
    observations[1]['input'][0]['original'] = 'X-B'
    s = case['response']['body']['summary']
    for counts in (s['rows'], s['distinct']):
        counts.update(total=2, unmatched=2)
        counts[category] = 1
    args = dict(request=case['request'], response=case['response'])
    assert invoke(dual, name, **args)[0] == 200
    s['rows'][category] = 2
    assert invoke(dual, name, **args)[:2] == (502, old.INVALID)


@pytest.mark.parametrize('field,limit', [('route', 256), ('meaning', 256), ('explanation', 512)])
def test_summary_free_text(dual, field, limit):
    answer = deepcopy(CASES['SUMMARY']['response'])
    s = answer['body']['codelistSummaries'][0]
    for text in ('Z', 'Una frase libera!', 'è' * limit):
        s[field] = text
        assert invoke(dual, 'SUMMARY', response=answer)[:2] == (502, old.INVALID_SUMMARY)
    for text in ('', 'x' * (limit + 1), 'a\nb', 'a\x00b', 'a\x7fb', 'a\x85b'):
        s[field] = text
        status, body = invoke(dual, 'SUMMARY', response=answer)[:2]
        assert status == 502 and body in (old.INVALID, old.INVALID_SUMMARY)


def test_segments_and_tuples(dual):
    v = CASES['VERIFY_PAGE_MIXED']

    def segment(observations):
        body = dict(v['request']['body'], observations=observations, observationCount=100000, offset=0)
        del body['pageHash']
        body['pageHash'] = old.digest(body)
        ack = dict(v['response']['body'], pageHash=body['pageHash'], nextOffset=len(observations))
        return invoke(dual, 'VERIFY_PAGE_MIXED', request=dict(v['request'], body=body),
                      response=dict(v['response'], body=ack))

    observations = [deepcopy(v['request']['body']['observations'][0]) for _ in range(513)]
    for i, obs in enumerate(observations):
        obs['input'][0]['original'] = str(i)
    assert segment(observations[:-1])[0] == 200
    assert segment(observations)[0::3] == (400, [])
    duplicate = deepcopy(observations[0])
    duplicate['input'].reverse()
    duplicate['frequency'] += 1
    assert segment([observations[0], duplicate])[0::3] == (400, [])


def check_missing_ordinal(routes, cases, request, response):
    broken = deepcopy(response)
    proof = broken['body']['readerProofs']
    column = random.Random(775).choice(proof['columns'])
    del column['ordinal']
    broken['body']['typedColumns']['proofHash'] = old.digest(proof)
    status, body, headers, *_ = old.invoke(routes, 'PIN_CSV_MIXED', request=request, response=broken, cases=cases)
    assert (status, body, headers.get(b'Retry-After')) == (502, old.INVALID, None)


def test_missing_ordinal(dual):
    for cases in (old.CASES, CASES):
        case = cases['PIN_CSV_MIXED']
        check_missing_ordinal(dual, cases, case['request'], case['response'])


def test_postgres_reader_pin_profiles(dual):
    check_postgres_reader_pin_profiles(dual, (old.CASES, CASES))


def check_postgres_reader_pin_profiles(dual, matrices):
    """Read the isolated Onboarding V85 practice used by test_reader_postgres_frozen_pin."""
    import os
    dsn = os.getenv('OUF_TEST_READER_DSN')
    practice = os.getenv('OUF_TEST_READER_PRACTICE')
    if not dsn or not practice:
        pytest.skip('requires an isolated synthetic Onboarding reader practice')
    import psycopg
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.read_only = True
        row = db.execute("""
            select k.document, k.reader_pin_hash, r.transport, r.proof_hash
            from ouf_onboarding.csv_reader_proofs r join ouf_onboarding.csv_pin k using (practice_id)
            where k.practice_id=%s and k.version=1
        """, (practice,)).fetchone()
    assert row is not None
    pin, proofs = json.loads(row[0]), json.loads(row[2])
    if old.digest(pin) != row[1] or old.digest(proofs) != row[3]:
        pytest.fail('owner pin or proof digest mismatch')
    name = 'PIN_CSV_MIXED'
    for cases in matrices:
        v = cases[name]
        q, s = deepcopy(v['request']), deepcopy(v['response'])
        for key in ('profileId', 'profileVersion'):
            q['query'][key] = pin['unitProfileRef'][key]
        s['body'].update(readerProofs=proofs, typedColumns=pin['typedColumns'],
                         **{k: pin[k] for k in ('profileHash', 'fileHash', 'unitProfileRef')})
        assert old.invoke(dual, name, request=q, owner_raw=b'{}', cases=cases)[:2] == (502, old.INVALID)
        status, *_ = old.invoke(dual, name, request=q, response=s, cases=cases)
        assert status == 200
        check_missing_ordinal(dual, cases, q, s)
        s['body']['typedColumns'] = dict(pin['typedColumns'], proofHash=old.digest('drift'))
        status, body, *_ = old.invoke(dual, name, request=q, response=s, cases=cases)
        assert status == 409 and not body
