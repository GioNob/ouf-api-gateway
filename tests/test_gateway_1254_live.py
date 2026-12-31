"""Exercise the private listener with synthetic O, U and Semantic owners in CI."""
import json
import time
from contextlib import closing

import jwt

from tests.test_codelist_exchange_live import Bench, CONF, SERVICE, der, pytestmark
from tests.test_gateway_1254 import (
    ARGS, DECIDE, DISCOVERY, INSTALL, RELATED, canonical, csv, digest, dispatch, fixture, gw, service_proof, signed_document,
)


def send(bench, name, args, *, certificate=None, extra=None, scope_override=None):
    route = bench.routes[name]
    now = int(time.time())
    role = 'onboarding' if name.startswith(INSTALL) or name == DECIDE else 'mcp'
    scope = ' '.join(route['plugins']['openid-connect'].get('required_scopes', []))
    claims = dict(iss=bench.issuer_url, aud=bench.audience, iat=now, exp=now+120, sub='service-'+role,
                  azp=route['labels']['ouf-'+role+'-workload'], scope=scope_override or scope,
                  tenant_id='t1', ouf_actor_type='SERVICE')
    if name == DECIDE:
        claims.update(sub='operator', azp=route['labels']['ouf-ths-client-id'], ouf_actor_type='HUMAN')
        doc, headers = args, {}
    elif role == 'mcp':
        doc, headers = dispatch(route, args)
        doc['Identity'].update(PrincipalID='operator', AuthenticationContextRef='session', ServicePrincipalID='mcp')
        claims['scope'] = doc['CapabilityID']
        grants = claims['scope']+' ouf.managed-source.onboarding.read'
        headers['X-OUF-Delegation'] = bench.delegation(dict(method='POST', scope=grants), claims, now)
    else:
        doc, headers = args, {}
        if name == INSTALL:
            headers[csv.DELEGATION] = csv.signed(service_proof(route, canonical(doc), now))
    headers.update({'Host':'exchange.invalid', 'Content-Type':'application/json',
                    'Authorization':'Bearer '+jwt.encode(claims, bench.signer, 'RS256', {'kid':'fixture'})})
    headers.update(extra or {})
    return bench.send('POST', route['uri'], canonical(doc), headers, certificate or role)


def test_d245_apisix(tmp_path):
    gw.generate(tmp_path, *ARGS, include_analysis_batch_start=True, include_row_model=True, include_row_model_v2=True,
                include_row_model_exchange=True, references=True, verified_meaning_terms=True)
    routes = gw.resolve_routes(tmp_path, ARGS, v2=True, exchange=True, overrides={
        'gateway.rowModel.referenceReceiptKeyEnv':'OWNER', 'gateway.rowModel.meaningVerifyPort':'18080',
        'gateway.rowModel.meaningTokenFile':CONF+'verify-token', 'iam.workloadClients.onboarding':'client-o'})
    with closing(Bench(tmp_path, routes, (INSTALL, INSTALL+'-lookup', DECIDE, DISCOVERY, RELATED))) as bench:
        bench.routes[DISCOVERY]['labels'].update({'ouf-verify-host':SERVICE, 'ouf-verify-key-env':'VERIFY_KEY',
                                                 'ouf-verify-port':str(bench.service.server_port)})
        bench.keys['VERIFY_KEY'] = 'cd'*32
        bench.issuer.calls = []
        for name, response in [(DISCOVERY, dict(requestId=gw.uid())), (RELATED, fixture('e-related-page'))]:
            route = bench.routes[name]
            route['upstream']['nodes'] = [dict(host='issuer.exchange.invalid',port=bench.issuer.server_port,weight=1)]
            bench.issuer.documents[route['plugins']['proxy-rewrite']['uri']] = response
        with bench.apisix(meaning_token='fixture-token') as logs:
            receipt = fixture('e-receipt')
            media = {'Content-Type':'application/json'}
            bench.service.answer = 200, media, canonical(receipt)
            event = fixture('e-install')
            assert send(bench, INSTALL, event, certificate='ingestion')[0] == 403
            for scope in ('authority.override', 'ouf.udp.onboarding.references.write authority.override'):
                assert send(bench, INSTALL, event, scope_override=scope)[0] == 403
            assert not bench.service.calls
            assert send(bench, INSTALL, event) == (200, canonical(receipt))
            call = bench.service.calls[-1]
            assert call['peer'] == der(bench.gateway[0]) and call['body'] == canonical(event)
            assert 'x-ouf-udp-reference-binding-receipt' in {k.lower() for k in call['headers']}
            lookup = dict(tenant='t1',sourceId=event['binding']['sourceId'],eventId=event['eventId'],bodyHash=receipt['bodyHash'])
            bench.service.answer = 200, media, canonical(dict(receipt,duplicate=True))
            assert send(bench, INSTALL+'-lookup', lookup)[0] == 200
            command = fixture('e-decision')
            decided = dict(commandKey=command['commandKey'], groupId=command['groupId'],
                           version=command['expectedVersion']+1, decisionRef=gw.uid(), state='DECIDED', affected=3)
            bench.service.answer = 200, media, canonical(decided)
            before = len(bench.service.calls)
            assert send(bench, DECIDE, command, scope_override='reference.doubt.read')[0] == 403
            assert len(bench.service.calls) == before
            scopes = 'reference.doubt.read reference.doubt.decide'
            status, body = send(bench, DECIDE, command, scope_override=scopes)
            assert status == 200 and json.loads(body) == decided
            call, = bench.service.calls[before:]
            assert call['body'] == canonical(command) and call['peer'] == der(bench.gateway[0])
            args = fixture('d-discovery-request')
            before = len(bench.service.calls)
            assert send(bench, DISCOVERY, args, extra={'X-OUF-Terms-Origin':'forged'})[0] == 403
            assert len(bench.service.calls) == before
            bench.service.answer = 425, {**media,'Retry-After':'137'}, b'private'
            assert send(bench, DISCOVERY, args)[0] == 503 and bench.headers['Retry-After'] == '137'
            assert not bench.issuer.calls
            bench.service.answer = 200, media, canonical(fixture('d-meaning-metadata'))
            assert send(bench, DISCOVERY, args)[0] == 200
            call = bench.service.calls[-1]
            assert call['peer'] == der(bench.gateway[0]) and json.loads(call['body']) == args['meaningEvidence']
            path, headers, raw = bench.issuer.calls[-1]
            assert 'meaningEvidence' not in json.loads(raw)['Arguments'] and 'Authorization' not in headers
            signed = signed_document(headers['X-OUF-Semantic-Discovery-Receipt'].encode(),
                                     'ouf-semantic-discovery-owner-v1.',gw.OWNER_KEY)
            assert signed['bodyHash'] == digest(raw) and signed['termsOrigin'] == 'MCP_ONBOARDING_METADATA_V1'
            query = dict(fixture('e-related-search'), continuation='c1')
            status, body = send(bench, RELATED, query)
            assert status == 200 and json.loads(body) == fixture('e-related-page')
            _, headers, raw = bench.issuer.calls[-1]
            assert headers['X-OUF-Continuation'] == 'c1' and json.loads(raw) == query
            assert 'fixture-token' not in logs()
