"""First-installation contract and access checks on the generated APISIX routes."""
import json

import pytest
from jsonschema import Draft202012Validator

from tests.test_gateway_1254 import (
    DECIDE, INSTALL, READ, Request, canonical, csv, fixture, gw, routes, service_proof, signed_document,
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
    (INSTALL + '-preview', 'e-preview', 'e-preview-response', 'Preview'),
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
    doc = {INSTALL: event, INSTALL + '-preview': fixture('e-preview'),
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
