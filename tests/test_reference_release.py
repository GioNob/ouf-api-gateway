"""First-installation contract and access checks on the generated APISIX routes."""
import json

import pytest
from jsonschema import Draft202012Validator

from tests.test_codelist_exchange import preserve_nulls
from tests.test_execute_delegation import Denied, Engine, human
from tests.test_gateway_1254 import (
    ARGS, DECIDE, INSTALL, READ, Request, canonical, csv, digest, fixture, gw, routes, service_proof, signed_document,
)
from tests.test_ths_page_route_contract import covers, guard
from tools.owner_timeouts import OWNER_READ_SECONDS
from tools.release_family_references import check_control_routes
from tools.shared_contracts import CONTRACTS, REGISTRY

DEFINITION = 'row-model-reference-definitions-read'
PAGE = 'trusted-human-reference-doubts'
ROOT = '/trusted-human/reference-doubts/'
OVERRIDE = 'authority.override'
OPERATIONS = {
    'REFERENCES': (INSTALL, 'UDP', 'ouf.udp.onboarding.references.write', 35),
    'REFERENCE_PREVIEW': (INSTALL + '-preview', 'UDP', 'ouf.udp.onboarding.references.preview', 35),
    'REFERENCE_DEFINITION': (DEFINITION, 'SEMANTIC', 'ouf.semantic.reference-definition.read', 3),
}


def test_control_file(routes):
    name = 'row-control-routes.schema.json'
    assert name in REGISTRY
    schema = json.loads((CONTRACTS / name).read_bytes())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    for operation, (key, recipient, scope, seconds) in OPERATIONS.items():
        route = routes[key]
        assert route['methods'] == ['POST'] and route['labels']['ouf-exposure'] == 'internal'
        assert route['plugins']['proxy-rewrite']['uri'] == route['uri']
        assert route['labels']['ouf-caller'] == ('onboarding-or-udp' if key == DEFINITION else 'onboarding')
        assert route['plugins']['openid-connect']['required_scopes'] == [scope]
        assert route['upstream']['timeout']['read'] == OWNER_READ_SECONDS[key] == seconds
        row = dict(tenant='t1', sourceId='$CSV', producer='ONBOARDING', recipient=recipient, operation=operation,
                   url='https://gateway.invalid' + route['uri'], scope=scope, tokenFile='/tokens/' + scope,
                   clientId='client-o', sslBundle='test')
        if key == INSTALL:
            row['lookupUrl'] = row['url'] + '/lookup'
            assert routes[key + '-lookup']['upstream']['timeout']['read'] == OWNER_READ_SECONDS[key + '-lookup'] == seconds
        validator.validate(dict(routes=[row]))
        for field in row:
            assert not validator.is_valid(dict(routes=[{k: v for k, v in row.items() if k != field}]))
            assert not validator.is_valid(dict(routes=[dict(row, **{field: None})]))
        for change in (dict(sourceId='api'), dict(scope=OVERRIDE), dict(producer='AUTHORIZATION'),
                       dict(recipient='INGESTION_RUNTIME'), dict(url=row['url'] + '/extra'),
                       dict(url=row['url'].replace('/api/', '/extra/api/')), dict(unknown=True),
                       dict(lookupUrl=row['url'])):
            assert not validator.is_valid(dict(routes=[dict(row, **change)])), (operation, change.keys())


def test_control_route_drift(routes):
    owners = {r['labels']['ouf-reference']: {'body': r} for r in routes.values() if 'ouf-reference' in r['labels']}
    check_control_routes(owners)
    for op in ('binding', 'lookup', 'preview', 'definition'):
        changed = dict(owners[op]['body'], uri='/other')
        with pytest.raises(ValueError, match='row control route drift'):
            check_control_routes({**owners, op: {'body': changed}})


def test_session_and_assets(routes):
    page, command = routes[PAGE], routes[PAGE + '-decide']
    for route in (page, command):
        assert route['labels']['ouf-exposure'] == 'public'
        assert route['upstream']['nodes'] == routes['trusted-human-onboarding-review']['upstream']['nodes']
        assert route['upstream']['retries'] == 0
        assert not {'openid-connect', 'proxy-rewrite'} & route['plugins'].keys()
        assert route['plugins']['response-rewrite']['headers']['set']['Cache-Control'] == 'no-store'
    assert page['uris'] == [ROOT + suffix for suffix in ('', 'review.js', 'review.css', 'api/page')]
    assert command['uris'] == [ROOT + 'api/decide']
    for path in page['uris']:
        assert covers(page, 'GET', path) and not covers(page, 'POST', path)
        assert guard(page, 'GET', path)() is None
        if path != ROOT:
            assert guard(page, 'GET', path, cookie=None)() == 401
            assert guard(page, 'GET', path)('__ths_login') == 400
    assert guard(page, 'GET', ROOT)('__ths_login') is None
    path = command['uris'][0]
    assert covers(command, 'POST', path) and not covers(command, 'GET', path)
    assert guard(command, 'POST', path, cookie=None)() == 401
    assert guard(command, 'POST', path, csrf=None)() == 403
    assert guard(command, 'POST', path)('actor=forged') == 400


def test_reference_pagination(routes):
    page = routes[PAGE]
    query = 'listId=' + fixture('e-doubt-page')['listId'] + '&page='
    for number in ('1', '1000000'):
        assert guard(page, 'GET', ROOT + 'api/page')(query + number) is None
        assert guard(page, 'GET', ROOT + 'review.js')(query + number) == 400
    for bad in (query + '0', query + '1000001', query + '1&page=2', query.replace('listId', 'list') + '1'):
        assert guard(page, 'GET', ROOT + 'api/page')(bad) == 400


def test_override_is_only_a_prerequisite_for_a_human_decision(routes):
    assert {name for name, route in routes.items() if OVERRIDE in
            route['plugins'].get('openid-connect', {}).get('required_scopes', [])} == {DECIDE}
    for name in (DECIDE, READ):
        route = routes[name]
        doc = fixture('e-decision') if name == DECIDE else dict(contract='ReferenceDoubtsV1')
        scopes = route['plugins']['openid-connect']['required_scopes']
        for change in [dict(scope=OVERRIDE), dict(ouf_actor_type='SERVICE'), dict(azp='other'), dict(exp=1000),
                       *(dict(scope=' '.join(s for s in scopes if s != missing)) for missing in scopes)]:
            req = Request(route, doc, claims=change)
            req.run(403)
            assert not req.calls


@pytest.mark.parametrize('name,sample,answer,kind', [
    (INSTALL, 'e-install', 'e-receipt', 'Binding'),
    (INSTALL + '-preview', 'e-empty-preview', 'e-empty-preview-response', 'Preview'),
])
def test_override_never_delegated_to_udp(routes, name, sample, answer, kind):
    route, doc = routes[name], fixture(sample)
    proof = service_proof(route, canonical(doc))
    for grant in proof['scope'].split():
        weaker = dict(proof, scope=proof['scope'].replace(grant, OVERRIDE))
        denied = Request(route, doc, {csv.DELEGATION: csv.signed(weaker)})
        denied.run(403)
        assert not denied.calls
    # Onboarding signs all scopes of the reviewer, including unrelated grants.
    broader = dict(proof, scope=proof['scope'] + ' ' + OVERRIDE)
    req = Request(route, doc, {csv.DELEGATION: csv.signed(broader)})
    req.answer = fixture(answer)
    req.run(200)
    call, = req.calls
    header = ('X-OUF-UDP-Reference-' + kind + '-Receipt').encode()
    purpose = 'udp-reference-' + kind.lower() + '-owner'
    receipt = signed_document(call[b'headers'][header], 'ouf-' + purpose + '-v1.', gw.OWNER_KEY)
    assert receipt == dict(proof, purpose=purpose)


def test_owner_can_deny_scoped_override(routes):
    # Even with all scopes the resource decision belongs to UDP. Never mint an override locally.
    doc = fixture('e-decision')
    req = Request(routes[DECIDE], doc, {'X-OUF-Override': 'forged'})
    req.status = 403
    req.answer = dict(code='REFERENCE_AUTHORITY', status='REJECTED')
    req.run(403)
    call, = req.calls
    assert call[b'body'] == canonical(doc)
    assert not call[b'headers'][b'X-OUF-Override']
    assert json.loads(req.output[0]) == req.answer


@pytest.mark.parametrize('name', [INSTALL, INSTALL + '-preview', INSTALL + '-lookup', DEFINITION])
def test_no_override_on_service_routes(routes, name):
    route = routes[name]
    event, receipt, definition = fixture('e-install'), fixture('e-receipt'), fixture('e-definition')
    doc = {INSTALL: event, INSTALL + '-preview': fixture('e-empty-preview'),
           INSTALL + '-lookup': dict(tenant='t1', sourceId=event['binding']['sourceId'],
                                     eventId=event['eventId'], bodyHash=receipt['bodyHash']),
           DEFINITION: dict(definitionId=definition['definitionId'], version=definition['version'])}[name]
    headers = {csv.DELEGATION: csv.signed(service_proof(route, canonical(doc)))} if 'binding' in doc else {}
    required = route['labels']['ouf-capability']
    for who in (('onboarding', 'udp') if name == DEFINITION else ('onboarding',)):
        for scope in (OVERRIDE, required + ' ' + OVERRIDE, OVERRIDE + ' ' + required):
            claims = dict(scope=scope, azp=route['labels']['ouf-' + who + '-workload'])
            req = Request(route, doc, headers, claims=claims, certificate=who)
            req.run(403)
            assert not req.calls


KEYS = INSTALL + '-preview'
THS = 'trusted-human-onboarding-review'
API = '/trusted-human/onboarding/api/' + fixture('e-questions')['practiceRef'] + '/references'
CREATE = 'semantic-human-proposal-create'


def test_disabled_release(tmp_path):
    # Freeze all three files of the original v2 package independently of the
    # Python Unicode database compiled by --verified-meaning-terms.
    gw.generate(tmp_path, *ARGS, include_row_model_v2=True, references=False)
    for name, frozen in {
        'bundle.json': '41aa6b1cd79b71f71be9da9c39c8b466740aa2b94d271ffaf713ba0a44df9be2',
        'manifest.json': 'a94b287758b6fe7268925af00730bae4058f0f9dc318b1ee17b7b1cfe3a31d0d',
        'SHA256SUMS': '793d2e4dc4ecd8e2498f5e3103cb685727b97e5d06ab343834ceef5a1d9f3c6b',
    }.items():
        assert digest((tmp_path / name).read_bytes()) == frozen
    assert b'ReferenceCandidatesV1' not in (tmp_path / 'bundle.json').read_bytes()


def test_discovery_hashes():
    def h(value):
        return 'sha256:' + digest(value)

    definition = fixture('e-active-definition')
    page = fixture('e-candidates-page')
    assert page['catalogHash'] == h([definition]) and page['items'][0]['definitionHash'] == h(definition)
    draft = fixture('e-create')['definition']
    assert draft == fixture('e-proposable')['draft'] == {k: definition[k] for k in draft}
    assert fixture('e-preparation')['reviewHash'] == fixture('e-publication')['reviewHash'] == digest(fixture('e-create'))
    keys = fixture('e-keys-page')
    key, = keys['items']
    assert key['keyId'] == h(dict(type=key['type'], role='record', components=key['components'], modes=['identico']))
    assert keys['snapshotHash'] == h(dict(items=[key], generation=1, policy=1))
    result = fixture('e-local-preview-result')
    query, local = fixture('e-candidates'), fixture('e-local-preview')
    binding = fixture('e-binding')
    binding['spec'].update(definitionHash=h(definition), target=dict(sourceId=key['sourceId'], type=key['type']),
                           components=[{'ordinal': 3, 'from': query['properties'][0], 'to': query['key'][0]}])
    assert fixture('e-keys')['binding']['configurationHash'] == fixture('e-questions')['configurationHash'] == h({})
    proof = dict(optionId=local['optionId'], binding=binding, expectedVersion=local['expectedVersion'],
                 examplesHash=h(dict(nonce=local['optionId'][:-2] + '45', examples=result['examples'])),
                 snapshotHash=keys['snapshotHash'], definitionHash=h(definition), publication=None)
    assert result['previewHash'] == fixture('e-confirm')['previewHash'] == h(proof)


def discovery(routes, name, doc, **kwargs):
    route = routes[name]
    headers = {}
    if name == KEYS:
        headers[csv.DELEGATION] = csv.signed(service_proof(route, canonical(doc)))
    return Request(route, doc, headers, **kwargs)


def test_closed_discovery(routes):
    query, keys = fixture('e-candidates'), fixture('e-keys')
    link = dict(property=query['properties'][0], relation=fixture('e-proposable')['relation'], targetType=query['targetType'])
    for name, doc, changes in [
        (DEFINITION, query, [dict(properties=[]), dict(properties=query['properties']*2), dict(links=[dict(link, data=1)]),
                             dict(key=[]), dict(targetType=None), dict(recordType='x'), dict(links=[link]*513),
                             dict(recordType='a:'+'a'*255), dict(properties=['a:'+str(i) for i in range(513)])]),
        (KEYS, keys, [dict(samples=[]), dict(binding=dict(keys['binding'], spec={})), dict(targetSourceId='csv-'+'0'*36),
                      dict(binding=dict(keys['binding'], revision=1.0)), dict(binding=dict(keys['binding'], revision=True)),
                      dict(relationIri='relative'), dict(targetSourceId='csv-00000000-0000-0000-0000-000000000000')])]:
        for change in [*changes, dict(contract='other'), dict(cursor='x'*513), dict(cursor=''), dict(values=[])]:
            req = Request(routes[name], dict(doc, **change))
            req.run(400)
            assert not req.calls
        for raw in (canonical(doc)[:-1]+b',"cursor":null}', b'\xef\xbb\xbf'+canonical(doc)):
            Request(routes[name], doc, raw=raw).run(400)
        for k in doc:
            Request(routes[name], {a:b for a,b in doc.items() if a != k}).run(400)
        req = discovery(routes, name, dict(doc, cursor='x'*512))
        req.answer = fixture('e-keys-page' if name == KEYS else 'e-candidates-page')
        req.run(200)
        assert req.output == [canonical(req.answer)]
        assert not any(covers(route, 'POST', routes[name]['uri']) for route in routes.values()
                       if route['labels']['ouf-exposure'] == 'public')
    req = Request(routes[DEFINITION], dict(query, targetType=None, key=[], links=[link]))
    req.answer = dict(fixture('e-candidates-page'), items=[fixture('e-proposable')])
    req.run(200)
    req = discovery(routes, KEYS, fixture('e-preview'))
    req.run(400)
    assert not req.calls


def test_only_onboarding_searches(routes):
    route = routes[DEFINITION]
    udp = dict(claims=dict(azp=route['labels']['ouf-udp-workload']), certificate='udp')
    for args in (udp, dict(claims=dict(source_id='other')), dict(certificate='udp')):
        req = Request(route, fixture('e-candidates'), **args)
        req.run(403)
        assert not req.calls
    definition = fixture('e-definition')
    req = Request(route, dict(definitionId=definition['definitionId'], version=definition['version']), **udp)
    req.answer = dict(definition=definition, definitionHash='sha256:'+digest(definition))
    req.run(200)


def test_keys_receipt(routes):
    route, doc = routes[KEYS], fixture('e-keys')
    raw = json.dumps(doc, indent=2).encode()
    proof = service_proof(route, raw)
    header = 'X-OUF-UDP-Reference-Preview-Receipt'
    for change in [None, dict(iat=970, exp=1000), dict(exp=1031), dict(binding=dict(proof['binding'], practiceRef=gw.uid())),
                   dict(requestHash='0'*64), dict(bodyHash=digest(doc)), dict(tenant='wrong')]:
        headers = {header: 'forged'}
        if change is not None:
            headers[csv.DELEGATION] = csv.signed(dict(proof, **change))
        req = Request(route, doc, headers, raw=raw)
        req.run(403)
        assert not req.calls
    req = Request(route, doc, {csv.DELEGATION:csv.signed(proof), header:'forged'}, raw=raw)
    req.answer = fixture('e-keys-page')
    req.run(200)
    call, = req.calls
    assert call[b'body'] == raw
    receipt = signed_document(call[b'headers'][header.encode()], 'ouf-udp-reference-preview-owner-v1.', gw.OWNER_KEY)
    assert receipt == dict(proof, purpose='udp-reference-preview-owner')


@pytest.mark.parametrize('name,sample', [(KEYS, 'e-keys'), (DEFINITION, 'e-candidates')])
def test_closed_discovery_replies(routes, name, sample):
    doc, page = dict(fixture(sample), cursor='next'), fixture(sample+'-page')
    item, = page['items']
    if name == KEYS:
        doc.update(targetSourceId=item['sourceId'], relationIri=fixture('e-proposable')['relation'])
        changes = [dict(keyId='0'*64), dict(sourceId=doc['binding']['sourceId']), dict(components=item['components']*2),
                   dict(components=[dict(item['components'][0], kind='OTHER')]), dict(type=doc['recordType'])]
        wrong = dict(snapshotHash='a'*64)
    else:
        changes = [dict(definitionHash=None), dict(draft=fixture('e-proposable')['draft']), dict(state='PROPOSABLE'),
                   dict(to=doc['properties']), {'from':doc['key']}, dict(profileIds=[]), dict(inverse='x')]
        wrong = dict(catalogHash='sha256:'+'A'*64)
        draft = fixture('e-proposable')
        changes.append(dict(draft, draft=dict(draft['draft'], profiles=[dict(draft['draft']['profiles'][0], context=[5])])))
    for change in [wrong, dict(nextCursor='x'*513), dict(nextCursor='next'), dict(items=[item]*51), dict(rows=2),
                   *(dict(items=[dict(item, **c)]) for c in [*changes, dict(values=['private']), dict(label='e\u0301')])]:
        req = discovery(routes, name, doc)
        req.answer = dict(page, **change)
        req.run(503)
        assert b'private' not in req.output[0]
    for status, code in [(409,'REFERENCE_CURSOR_STALE'), (429,'RATE_LIMITED'), (503,'REFERENCE_INSTALL_WAIT')]:
        req = discovery(routes, name, doc)
        req.status, req.answer = status, dict(code=code, details='private')
        req.run(status)
        assert len(req.calls) == 1 and json.loads(req.output[0])['code'] == code and b'private' not in req.output[0]
        if status != 409:
            assert req.ngx[b'header'][b'Retry-After'] == b'137'
    req = discovery(routes, name, doc)
    req.answer = dict(page, items=[])
    req.run(200)


def browser_command(route, path, body=None, raw=None):
    engine = Engine(human(), {'Cookie':'session', 'X-CSRF-TOKEN':'csrf', 'Content-Type':'application/json',
                              'Idempotency-Key':'key'}, body, uri=path)
    preserve_nulls(engine)
    if raw is not None:
        engine.body = raw
    ngx = engine.lua.globals()[b'ngx']
    ngx[b'var'][b'request_uri'] = path.encode()
    ngx[b'var'][b'request_method'] = b'POST' if body else b'GET'
    ngx[b'req'][b'get_method'] = lambda: ngx[b'var'][b'request_method']
    gw.execute(engine, route, ['serverless-pre-function'])
    return engine


def test_questions_prepare_and_local_preview(routes):
    route = routes[THS]
    home = '/trusted-human/onboarding/references/'
    assert covers(route, 'GET', home)
    assert guard(route, 'GET', home, cookie=None)() == 401
    assert not covers(route, 'GET', API.replace(fixture('e-questions')['practiceRef'], '00000000-0000-0000-0000-000000000000'))
    assert guard(route, 'GET', home)() is None
    assert guard(route, 'GET', home)('__ths_login') is None
    assert guard(route, 'GET', home)('actor=other') == 400
    assert guard(route, 'POST', home)() == 404
    assert guard(route, 'GET', API)('cursor=a%2Bb') is None
    for bad in ('cursor=', 'cursor=%00', 'cursor=x&cursor=y', 'cursor='+'x'*513, 'cursor=x&actor=other'):
        assert guard(route, 'GET', API)(bad) == 400
    for action, sample in [('prepare','e-prepare'), ('preview','e-local-preview'), ('decide','e-confirm')]:
        path, doc = API+'/'+action, fixture(sample)
        assert covers(route, 'POST', path)
        assert guard(route, 'POST', path, cookie=None)() == 401
        assert guard(route, 'POST', path, csrf=None)() == 403
        assert guard(route, 'POST', path)('cursor=a') == 400
        assert guard(route, 'GET', path)() == 404
        browser_command(route, path, doc)
        for bad in (dict(doc, targetSourceId=gw.uid()), dict(doc, samples=[]), dict(doc, revision=False),
                    fixture('e-prepare' if action != 'prepare' else 'e-local-preview')):
            with pytest.raises(Denied):
                browser_command(route, path, bad)


def test_human_create(routes):
    route, doc = routes[CREATE], fixture('e-create')
    assert route['labels']['ouf-exposure'] == 'internal'
    assert route['plugins']['openid-connect']['required_scopes'] == ['ouf.semantic.propose']
    browser_command(route, route['uri'], doc)
    browser_command(route, route['uri'], dict(artifactType='PROPERTY'))
    for raw in (canonical(dict(doc, samples=[])), canonical(dict(doc, definition=dict(doc['definition'], sourceId=gw.uid()))),
                canonical(doc)[:-1]+b',"definition":{}}', canonical(doc).ljust(65537)):
        with pytest.raises(Denied):
            browser_command(route, route['uri'], doc, raw)


def browser_result(route, path, body, answer, status):
    engine = browser_command(route, path, body)
    ctx, lua = engine.request_context, engine.lua
    ngx = lua.globals()[b'ngx']
    lua.execute(route['plugins']['client-control']['_meta']['pre_function'].encode())(None, ctx)
    hook = ctx[b'plugins'][1]
    ngx[b'time'] = lambda: 1798642800  # 2026-12-30T15:00:00Z
    ngx[b'status'] = status
    ngx[b'header'] = lua.table_from({b'Content-Type':b'application/json', b'Content-Length':b'100'})
    hook[b'header_filter'](None, ctx)
    assert ngx[b'header'][b'Cache-Control'] == b'no-store'
    assert not ngx[b'header'][b'Content-Length']
    raw = canonical(answer)
    for chunk, eof in ((raw[:10],False), (raw[10:],True)):
        arg = ngx[b'arg'] = lua.table_from([chunk,eof])
        hook[b'body_filter'](None,ctx)
        if not eof:
            assert not arg[1]
    return arg[1]


def test_ths_filtered_responses(routes):
    route = routes[THS]
    preparing = dict(fixture('e-preparation'), state='PREPARING', reviewBatchId=None, reviewHash=None, expiresAt=None)
    local = fixture('e-local-preview-result')
    for action, body, reply, status in [
            ('', None, fixture('e-questions'), 200),
            ('/prepare', fixture('e-prepare'), fixture('e-preparation'), 200),
            ('/prepare', fixture('e-prepare'), preparing, 202),
            ('/preview', fixture('e-local-preview'), local, 200),
            ('/preview', fixture('e-local-preview'), dict(local, publication=fixture('e-publication')), 200),
            ('/decide', fixture('e-confirm'), dict(preparing, state='RECONCILING'), 202),
            ('/decide', fixture('e-confirm'), dict(ruleId=local['ruleId'], decisionRef=gw.uid(), version=1, state='APPROVED'), 200)]:
        assert browser_result(route, API+action, body, reply, status) == canonical(reply)
        assert not browser_result(route, API+action, body, dict(reply, extra='private'), status)
    for bad in (dict(local, optionId=gw.uid()), dict(local, previewHash='bad'), dict(local, examples=local['examples']*21),
                dict(local, examples=[dict(local['examples'][0], citations=[dict(parts=['x'], effect='MATCH')])])):
        assert not browser_result(route, API+'/preview', fixture('e-local-preview'), bad, 200)
    assert not browser_result(route, API+'/prepare', fixture('e-prepare'), preparing, 200)
    for expiry in ('2027-02-29T04:20:00Z', '2027-01-01T04:60:00Z', '2027-01-01T00:00:00+01:00'):
        invalid = dict(fixture('e-preparation'), expiresAt=expiry)
        assert not browser_result(route, API+'/prepare', fixture('e-prepare'), invalid, 200)
    assert not browser_result(route, API, None, dict(fixture('e-questions'), practiceRef=gw.uid()), 200)


def test_ths_values_and_wait(routes):
    route, preview = routes[THS], fixture('e-local-preview')
    result = fixture('e-local-preview-result')
    decimal = dict(row=0, values=[1.25], citations=[dict(parts=[1.25], effect='LOOKUP')])
    body = dict(result, examples=[decimal])
    assert browser_result(route, API+'/preview', preview, body, 200) == canonical(body)
    for invalid in [dict(body, examples=[dict(decimal, row=0.0)]), dict(body, revision=1.0),
                    dict(body, expiresAt='2026-12-30T15:15:01Z'), dict(body, expiresAt='2026-12-30T15:00:00Z')]:
        assert not browser_result(route, API+'/preview', preview, invalid, 200)
    wait = dict(status='WAITING', code='REFERENCE_POLICY_WAIT', retryAfterSeconds=137)
    assert browser_result(route, API, None, wait, 503) == canonical(wait)
    assert not browser_result(route, API, None, dict(wait, details='private'), 503)


def test_wrong_owner_variant_and_duplicate_members(routes):
    point = fixture('e-active-definition')
    read = dict(definitionId=point['definitionId'], version=point['version'])
    for name, request, answer in [
        (DEFINITION, read, fixture('e-candidates-page')),
        (DEFINITION, fixture('e-candidates'), dict(definition=point, definitionHash='sha256:'+digest(point))),
        (KEYS, fixture('e-keys'), fixture('e-empty-preview-response')),
        (KEYS, fixture('e-empty-preview'), fixture('e-keys-page')),
        (KEYS, fixture('e-keys'), canonical(fixture('e-keys-page'))[:-1]+b',"nextCursor":null}'),
    ]:
        req = discovery(routes, name, request)
        req.answer = answer
        req.run(503)
        assert len(req.calls) == 1 and json.loads(req.output[0])['status'] == 'WAITING'


def test_ths_previous_preview(routes):
    old = fixture('e-empty-preview')
    doc = dict(binding=old['binding'], snapshotHash=fixture('e-empty-preview-response')['snapshotHash'], examples=[])
    reply = dict(doc, expectedVersion=8, expiresAt=fixture('e-preparation')['expiresAt'], previewHash='sha256:'+digest(doc))
    assert browser_result(routes[THS], API+'/preview', old['binding'], reply, 200) == canonical(reply)
    assert not browser_result(routes[THS], API+'/preview', old['binding'], dict(reply, previewHash='bad'), 200)


def test_hidden_target_cannot_change_public_error(routes):
    for name, sample in [(KEYS, 'e-keys'), (DEFINITION, 'e-candidates')]:
        req = discovery(routes, name, fixture(sample))
        req.status = 403
        req.answer = dict(status='REJECTED', code='REFERENCE_TARGET_DENIED')
        req.run(403)
        assert json.loads(req.output[0]) == dict(status='REJECTED', code='REFERENCE_AUTHORITY')


def test_discovery_limits_and_paging(routes):
    route = routes[DEFINITION]
    query = fixture('e-candidates')
    raw = canonical(query)
    Request(route, query, raw=raw.ljust(1048577)).run(413)
    req = Request(route, query, raw=raw.ljust(1048576))
    page = dict(fixture('e-candidates-page'), nextCursor='A'*512)
    req.answer = canonical(page).ljust(1048576)
    req.run(200)
    assert req.output == [req.answer]
    req = Request(route, query)
    req.answer = canonical(page).ljust(1048577)
    req.run(503)
    assert len(req.calls) == 1
    req = Request(route, query)
    req.answer = dict(page, items=[dict(page['items'][0], direction='INBOUND')])
    req.run(200)
