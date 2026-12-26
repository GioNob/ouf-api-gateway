"""Run the generated route guards on the private CSV version messages."""
import json
from copy import deepcopy
from pathlib import Path

import pytest

from tests import test_large_files as large
from tests import test_row_model_gateway as gw
from tests.test_execute_delegation import Denied, workload


def vector(name):
    return json.loads((Path(__file__).with_name('fixtures') / ('version-' + name + '.json')).read_bytes())


NEW, REPLACE = vector('01-new'), vector('02-corrected')
OPS = ('start', 'group', 'resume', 'finish', 'lookup', 'differences', 'lists')


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    return large.resolved(tmp_path_factory, csv_version=True, csv_max_rows=100000, publishedData=True,
                          csv_local_key=True)


def send(route, doc, *, role='onboarding', claims=None, **options):
    labels = route['labels']
    token = dict(workload(), tenant_id='test', azp=labels['ouf-' + role + '-workload'],
                 scope=labels['ouf-capability'])
    token.update(claims or {})
    if route['id'].startswith('row-model-csv-version-'):
        route = deepcopy(route)
        route['plugins']['serverless-post-function']['functions'].pop()  # run separately with a synthetic owner
    return gw.mediate(route, token, doc, {}, **options)


@pytest.mark.parametrize('op', OPS)
def test_private(routes, op):
    route = routes['row-model-csv-version-' + op]
    role = 'ingestion' if op == 'lists' else 'onboarding'
    assert route['uri'] == '/api/internal/v1/udp/csv-version/' + op
    assert route['methods'] == ['POST']
    assert route['plugins']['openid-connect']['required_scopes'] == [
        'udp.candidate.write' if op == 'lists' else 'ouf.udp.mapping.check']
    for case in NEW, REPLACE:
        doc = case['groups'][0] if op == 'group' else case[op]
        sent = send(route, doc, role=role)
        assert json.loads(sent.body) == doc
        assert sent.headers[b'x-ouf-source-binding'] == b'OWNER'
        for other in {'mcp', 'ingestion', 'onboarding', 'udp'} - {role}:
            with pytest.raises(Denied):
                send(route, doc, role=other)
        for claims in [{'source_id': 'other'}, {'scope': 'wrong'}, {'ouf_actor_type': 'HUMAN'}]:
            with pytest.raises(Denied):
                send(route, doc, role=role, claims=claims)
        with pytest.raises(Denied):
            send(route, dict(doc, extra=True), role=role)


@pytest.mark.parametrize('case', [NEW, REPLACE], ids=['new', 'replace'])
def test_create(routes, case):
    from tests import test_csv_discovery_gateway as draft
    route = routes['row-model-create']

    def open_csv(args, source=None):
        return draft.delegated(route, draft.PRIVATE_CSV_CASES[0][1], args, source=source)

    base = case['create']
    for vocabulary in ({}, dict(extensions=['ouf.codelist.v2'], sourceCurrent=True),
                       dict(extensions=['ouf.codelist.v3'], sourceCurrent=False, confirmedDateField='date')):
        for readers in [{}, *[dict(readerProofsContract='ouf.csv-reader-proofs.v' + v, batchId='b'*64,
                                    analysisId=gw.uid(), expectedRevision=1) for v in '123']]:
            args = dict(base, **readers, **vocabulary)
            assert json.loads(open_csv(args).body)['Arguments'] == args
    for changes in (dict(destination={'mode': 'REPLACE'}), dict(destination=dict(REPLACE['create']['destination'],
                                                                                 mode='NEW')),
                    dict(destination={'mode': 'NEW', 'extra': 1}), dict(sourceCurrent=True),
                    dict(readerProofsContract='ouf.csv-reader-proofs.v1'), dict(extra=False)):
        with pytest.raises(Denied):
            open_csv(dict(base, **changes))
    with pytest.raises(Denied):
        open_csv(base, 'other')


def test_destinations(routes):
    from tests import test_csv_discovery_gateway as draft
    route = deepcopy(routes['row-model-destinations'])
    response = route['plugins']['serverless-post-function']['functions'].pop()
    scope = draft.CSV_READ + ' ' + draft.REVIEW

    def request(args, grants=scope):
        return draft.delegated(route, draft.CSV_READ, args, source=None, scope=grants)

    assert route['uri'] == '/api/internal/v2/onboarding/row-model/destinations'
    sent = request({})
    assert b'x-ouf-source-api-receipt' in sent.headers
    item = {'name': 'Elenco', 'destination': REPLACE['create']['destination']}
    answer(sent, response, [item])
    answer(sent, response, [dict(item, keyHash='private')], expected=502)
    with pytest.raises(Denied):
        request({}, draft.CSV_READ)
    for field in ('tenant', 'subject', 'sourceId', 'comparisonRef'):
        with pytest.raises(Denied):
            request({field: 'outside'})


def install(doc):
    m = doc['mapping']
    proofs = [dict(consumer=name, attestationRef=ref, compatible=True, expiresAt='2027-01-01T00:00:00Z',
                   **{k: m[k] for k in ('bundleHash', 'configRevision', 'configurationHash')})
              for name, ref in [('INGESTION_RUNTIME', 'ingestion:' + large.ordinary.digest(doc)[7:]), ('UDP', 'udp:test')]]
    return dict(eventId=gw.uid(), asset=deepcopy(doc['asset']),
                candidate=dict(doc, evidence=dict(doc['evidence'], attestations=proofs)),
                **{k: m['scope'][k] for k in ('tenant', 'sourceId', 'bundleRef')})


def check_install(routes, request):
    return large.ordinary.send(routes, 'udp-onboarding-install', body=request, token=dict(tenant_id='test'),
                               extra={'Idempotency-Key': request['eventId']})


@pytest.mark.parametrize('case', [NEW, REPLACE], ids=['new', 'replace'])
def test_check_install(routes, case):
    doc = case['candidate']
    assert large.ordinary.digest(doc) == case['candidateHash']
    for action in large.ordinary.CHECKS:
        assert json.loads(send(routes['row-model-' + action], doc).body) == doc
    request = install(doc)
    assert json.loads(check_install(routes, request).body) == request
    for change in (dict(comparisonRef=gw.uid()), dict(comparisonHash='sha256:' + 'b'*64),
                   dict(confirmedCounts=dict(doc['asset']['version']['confirmedCounts'], kept=2)),
                   dict(visibilityBase=dict(number=1, stateHash='sha256:' + '0'*64))):
        bad = deepcopy(request)
        bad['asset']['version'].update(change)
        with pytest.raises(Denied):
            check_install(routes, bad)
        bad['candidate']['asset']['version'].update(change)
        with pytest.raises(Denied):
            check_install(routes, bad)


def answer(engine, script, body, status=200, expected=None, delay=None):
    import io
    calls, output, logs = [], [], []
    raw = body if isinstance(body, bytes) else large.proofs.exchange.wire(body)
    lua = engine.lua
    ngx = lua.globals()[b'ngx']
    ngx[b'log'] = lambda *args: logs.append(args)
    ngx[b'print'] = output.append
    ngx[b'send_headers'] = lambda: None
    h = {b'Content-Type': b'application/json', b'Content-Length': str(len(raw)).encode(), b'Retry-After': delay}

    def request(_, outbound):
        calls.append(outbound)
        assert outbound[b'body'] == engine.body
        headers = outbound[b'headers']
        if b'authorization' in engine.headers:
            assert headers[b'X-OUF-Source-Binding'] == b'OWNER'
            assert headers[b'Authorization'] == engine.headers[b'authorization']
        else:
            assert headers[b'X-OUF-Source-Api-Receipt'] and not headers[b'Authorization']
        return lua.table_from({b'status': status, b'body_reader': io.BytesIO(raw).read, b'headers': lua.table_from(h)})

    client = lua.table_from({b'connect': lambda _, opts: opts[b'ssl_verify'], b'request': request,
                             b'set_timeouts': lambda *_: None, b'close': lambda *_: None})
    engine.modules[b'resty.http'] = lua.table_from({b'new': lambda: client})
    with pytest.raises(Denied, match=str(expected or status)):
        lua.execute(script.encode())(None, engine.request_context)
    assert not logs and len(calls) == 1
    assert ngx[b'header'][b'Cache-Control'] == b'no-store'
    if delay:
        assert ngx[b'header'][b'Retry-After'] == delay
    if expected is None:
        assert output == [raw]
    else:
        assert not output


def test_replies(routes):
    for op, key in [('start', 'progress'), ('finish', 'result'), ('differences', 'pages'), ('lists', 'listGroup')]:
        route = routes['row-model-csv-version-' + op]
        script = route['plugins']['serverless-post-function']['functions'][-1]
        sent = send(route, REPLACE[op], role='ingestion' if op == 'lists' else 'onboarding')
        doc = REPLACE[key][0] if key == 'pages' else REPLACE[key]
        answer(sent, script, doc)
        answer(sent, script, dict(doc, keyHash='private'), expected=502)
        if op != 'start':
            answer(sent, script, dict(doc, comparisonRef=gw.uid()), expected=502)
        answer(sent, script, dict(status='REJECTED', code='CSV_BASE_CHANGED'), status=409)
        answer(sent, script, dict(status='WAITING', code='CSV_SERVICE_WAIT'), status=503, delay=b'567')
        answer(sent, script, dict(status='WAITING', code='RATE_LIMITED'), status=429, delay=b'30')
        answer(sent, script, dict(status='REJECTED', code='private'), status=409, expected=409)


def test_integrity(routes):
    start = routes['row-model-csv-version-start']
    doc = REPLACE['start']
    with pytest.raises(Denied):
        send(start, doc, claims=dict(tenant_id='other'))
    for changes in (dict(sourceId='csv-' + gw.uid()), dict(rows=100001), dict(rows=True),
                    dict(continuity=dict(doc['continuity'], basePracticeRef=gw.uid()))):
        with pytest.raises(Denied):
            send(start, dict(doc, **changes))
    route = routes['row-model-csv-version-group']
    group = REPLACE['groups'][0]
    for changes in (dict(firstRow=1), dict(items=group['items'][:-1]), dict(items=group['items']*251)):
        with pytest.raises(Denied):
            send(route, dict(group, **changes))
    with pytest.raises(Denied):
        send(route, group, raw=b'{"groupNo":1,' + gw.wire(group)[1:])
    with pytest.raises(Denied, match='413'):
        send(route, group, raw=gw.wire(group).ljust(1048577))
    with pytest.raises(Denied):
        send(route, group, uri=route['uri'] + '?tenant=other')


def rehash(doc):
    p = doc['publication']
    previous = p.pop('checksum')
    p['checksum'] = large.ordinary.digest(p)
    doc = json.loads(json.dumps(doc).replace(previous, p['checksum']))
    del doc['mapping']['bundleHash']
    doc['mapping']['bundleHash'] = doc['evidence']['bundleHash'] = large.ordinary.digest(doc['mapping'])
    return doc


def test_volume(routes):
    wire, digest = large.proofs.exchange.wire, large.ordinary.digest
    maximum = 0
    rows = 100000
    name = 'g' * 96
    doc = deepcopy(NEW['candidate'])
    a = doc['asset']
    v = a['version']
    for group in (doc['mapping']['groups'], doc['evidence']['model']['plan']['groups']):
        group[0]['id'] = name
    v['identityPlan']['groups'][0]['group'] = name
    v['identityPlanHash'] = digest(v['identityPlan'])
    v['confirmedCounts'].update(new=rows, heldRows=0)
    hashes = [digest([i]) for i in range(rows)]
    groups = []
    a.update(rows=rows, groupCount=100, rowGroupsHash=digest([name]*rows), rowHashesHash=digest(hashes))
    start = dict(NEW['start'], **{k: a[k] for k in ('rows', 'rowGroupsHash', 'rowHashesHash')},
                 identityPlan=v['identityPlan'], identityPlanHash=v['identityPlanHash'])
    send(routes['row-model-csv-version-start'], start)
    for n in range(100):
        first = n*1000
        items = []
        for i in range(first, first+1000):
            item = deepcopy(NEW['groups'][0]['items'][0])
            item.update(ordinal=i, group=name, rowHash=hashes[i])
            item['identity']['parts'][0]['value'] = str(i)
            items.append(item)
        groups.append(dict(groupNo=n+1, itemsHash=digest(items)))
        body = dict(groups[-1], comparisonRef=v['comparisonRef'], firstRow=first, lastRow=first+999, items=items)
        raw = wire(body)
        maximum = max(maximum, len(raw))
        send(routes['row-model-csv-version-group'], body, raw=raw)
    a['groupsHash'] = digest(groups)
    send(routes['row-model-csv-version-finish'], dict(NEW['finish'], groupCount=100, groupsHash=a['groupsHash']))
    doc['evidence']['model']['source']['observed']['rowCount'] = rows
    doc['publication']['extractionProfile']['runtime']['execution']['maxRows'] = rows
    doc = rehash(doc)
    for action in large.ordinary.CHECKS:
        route = routes['row-model-' + action]
        assert len(wire(doc)) <= route['plugins']['client-control']['max_body_size'] == 16*large.MIB
        send(route, doc, raw=wire(doc))
    request = install(doc)
    assert len(wire(request)) <= routes['row-model-udp-onboarding-install']['plugins']['client-control']['max_body_size'] == 32*large.MIB
    check_install(routes, request)
    receipt = dict(publicationRef=large.execution.SCOPE['bundleRef'], lotId=large.execution.LOT['lotId'],
                   sequenceNo=2, visibleHash=digest(['visible', digest('outcome')]), count=rows, heldRows=0, state='VISIBLE')
    assert large.execution.search(routes)(200, wire(receipt)) == wire(receipt)
    assert maximum <= large.MIB
    print('bytes start, max group, candidate, install, receipt',
          len(wire(start)), maximum, len(wire(doc)), len(wire(request)), len(wire(receipt)))


def test_comparison_slots(routes):
    from tests.test_execute_delegation import Engine
    lua = Engine(workload()).lua
    guards = {}
    for op in OPS:
        route = routes['row-model-csv-version-' + op]
        code, = [s for s in route['plugins']['serverless-pre-function']['functions'] if 'ouf.csv.comparisons' in s]
        guards[op.encode()] = lua.execute(code.encode())
    for name in ('udp-onboarding-visibility', 'udp-onboarding-withdrawals', 'udp-authorization-decisions',
                 'udp-onboarding-install'):
        assert 'ouf.csv.comparisons' not in json.dumps(routes['row-model-' + name])
    lua.eval(b"""function(g)
        local clock, a, b = 0, {plugins={}}, {plugins={}}
        ngx.now = function() return clock end
        ngx.sleep = function(delay) clock = clock+delay end
        ngx.exit = function(code) return code end
        g.group(nil,a)
        g.start(nil,b)
        assert(g.lists(nil,{plugins={}}) == 503 and ngx.header['Retry-After'] == '5')
        assert(package.loaded['ouf.csv.active'] == nil)
        a.plugins[1].log(nil,a)
        a.plugins[1].log(nil,a)
        g.resume(nil,a)
        assert(package.loaded['ouf.csv.comparisons'] == 2)
        b.plugins[1].log(nil,b)
        a.plugins[1].log(nil,a)
        assert(package.loaded['ouf.csv.comparisons'] == 0)
    end""")(lua.table_from(guards))


def versioned(doc):
    doc = deepcopy(doc)
    a = doc['asset']
    names, hashes = a.pop('rowGroups'), a.pop('rowHashes')
    version = deepcopy(NEW['candidate']['asset']['version'])
    version['confirmedCounts'].update(new=len(hashes), heldRows=0)
    plan = version['identityPlan']
    plan['nodes'] = []
    plan['groups'][0]['key'][0]['field'] = doc['mapping']['groups'][0]['key'][0]
    version['identityPlanHash'] = large.ordinary.digest(plan)
    a.update(version=version, rows=len(names), groupCount=1, groupsHash=NEW['finish']['groupsHash'],
             rowHashesHash=large.ordinary.digest(hashes), rowGroupsHash=large.ordinary.digest(names))
    return doc


def test_technical_key(routes):
    from tests import test_csv_local_key as local
    doc = versioned(local.documents(local.VECTORS['V1']['revision1'])[local.CHECKS[0]])
    for action in local.CHECKS:
        route = routes['row-model-' + action]
        claims = dict(tenant_id=doc['mapping']['scope']['tenant'])
        send(route, doc, claims=claims)
        altered = deepcopy(doc)
        altered['mapping']['include'].reverse()
        with pytest.raises(Denied):
            send(route, rehash(altered), claims=claims)


def test_vocabulary(routes):
    cases = large.triple.CASES
    for name in ('CHECK_I', 'CHECK_U'):
        case = deepcopy(cases[name])
        previous = case['request']['body']
        source = NEW['start']['sourceId']
        doc = versioned(json.loads(json.dumps(previous).replace('prisma-csv', source)))
        case['request']['body'] = doc = rehash(doc)
        response = case['response']['body']
        response['bundleHash'] = doc['mapping']['bundleHash']
        if name == 'CHECK_I':
            response['attestationRef'] = 'ingestion:' + large.ordinary.digest(doc)[7:]
        assert large.proofs.ask((routes, cases), name, case)[0] == 200
        route = routes['row-model-' + large.ordinary.CHECKS[int(name == 'CHECK_U')]]
        send(route, doc, claims=dict(tenant_id=doc['mapping']['scope']['tenant']))
        doc['asset']['rowGroups'] = ['leak']
        assert large.proofs.ask((routes, cases), name, case)[0] == 400
    case = deepcopy(cases['OPEN'])
    body = case['request']['body']
    args = body['Arguments']
    d = REPLACE['create']['destination']
    args.update(destination=d, extensions=['ouf.codelist.v3'], sourceCurrent=True)
    body['RequestHash'] = large.ordinary.digest(args)[7:]
    case['response']['body'] = dict(state='CURRENT', sourceId=d['sourceId'], practiceRef=d['basePracticeRef'],
                                    publicationRef=d['basePublicationRef'], sequenceNo=1)
    assert large.proofs.ask((routes, cases), 'OPEN', case)[0] == 200
    for status, failure in ((409, dict(status='REJECTED', code='CSV_BASE_CHANGED')),
                            (503, dict(status='WAITING', code='CSV_SERVICE_WAIT'))):
        case['response'].update(status=status, body=failure)
        if status == 503:
            case['response']['headers']['Retry-After'] = '40'
        code, raw, headers, calls, _ = large.proofs.ask((routes, cases), 'OPEN', case)
        assert code == status and json.loads(raw) == failure and len(calls) == 1
        if status == 503:
            assert headers[b'Retry-After'] == b'40'
    del args['destination']
    body['RequestHash'] = large.ordinary.digest(args)[7:]
    assert large.proofs.ask((routes, cases), 'OPEN', case)[0] == 400


def test_switch():
    options = dict(large.OPTIONS, csv_max_rows=100000)
    assert large.bundle(**options) == large.bundle(**options, csv_version=False)
    with pytest.raises(ValueError):
        large.bundle(csv_version=True)
    with pytest.raises(ValueError):
        large.bundle(**options, csv_version='true')
    plain = large.resources(**dict(options, codelist_v3=False, csv_reader_proofs=False), csv_version=True)
    schema = plain['row-model-create']['plugins']['request-validation']['body_schema']['properties']['Arguments']
    assert gw.Draft7Validator(schema).is_valid(NEW['create'])
    assert 'readerProofsContract' not in str(schema) and 'extensions' not in str(schema)


def test_close(routes):
    doc = vector('close')
    route = routes['row-model-udp-onboarding-visibility']
    token = dict(workload(), tenant_id='test', azp=route['labels']['ouf-onboarding-workload'],
                 scope=route['labels']['ouf-capability'])
    headers = {'Idempotency-Key': doc['eventId']}
    gw.mediate(route, token, doc, headers)
    with pytest.raises(Denied):
        gw.mediate(route, token, dict(doc, number=doc['number']+1), headers)


def test_ci_step(tmp_path):
    result = large.ci_package(tmp_path, '587', signed='true', v2='true', exchange='true', csv_version='true',
                              codelist_v3='true', reader_proofs='true', csv_max_rows='100000', csv_concurrency='1')
    assert result.returncode == 0, result.stderr
    released = json.loads((tmp_path / 'gateway-release-bundle/bundle.json').read_bytes())
    options = large.source_bundle_options(released, conversation=False, schema_change=False)
    assert options['csv_version'] and options['csv_max_rows'] == 100000 and options['csv_concurrency'] == 1
    assert options['codelist_v3'] and options['csv_reader_proofs']


def test_ambiguous_node_and_paged_lists(routes):
    wire, digest = large.proofs.exchange.wire, large.ordinary.digest
    group = deepcopy(REPLACE['groups'][0])
    item = group['items'][0]
    item.update(group='!NODE_IDENTITY_AMBIGUOUS', nodes=[])
    group.update(itemsHash=digest(group['items']))
    send(routes['row-model-csv-version-group'], group)
    route = routes['row-model-csv-version-lists']
    script = route['plugins']['serverless-post-function']['functions'][-1]
    sent = send(route, REPLACE['lists'], role='ingestion')
    page = deepcopy(REPLACE['listGroup'])
    page['items'] = [dict(ordinal=i, rowHash=digest([i]), group='g'*96) for i in range(1000)]
    page.update(lastRow=999, itemsHash=digest(page['items']))
    print('bytes listGroup', len(wire(page)))
    answer(sent, script, page)
    answer(sent, script, wire(page).ljust(large.MIB+1), expected=502)
    page['items'][0]['group'] = 'another'
    answer(sent, script, page, expected=502)


def test_closed_asset(routes):
    route = routes['row-model-udp-mapping-compatibility']
    for changes in (dict(rows=0), dict(rows=100001), dict(groupCount=7), dict(rowHashes=[]), dict(version=None),
                    dict(rowGroupsHash='sha256:' + 'G'*64)):
        doc = deepcopy(REPLACE['candidate'])
        doc['asset'].update(changes)
        with pytest.raises(Denied):
            send(route, doc)
    for changes in (dict(recognized=True), dict(returned=4), dict(new=2), dict(heldRows=-1)):
        doc = deepcopy(REPLACE['candidate'])
        doc['asset']['version']['confirmedCounts'].update(changes)
        with pytest.raises(Denied):
            send(route, doc)


def test_pinned_matrices():
    from tests.test_row_model_qualification import vectors
    for name in ('row-model-exchange', 'open-data'):
        vectors(name)
