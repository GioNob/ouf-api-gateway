"""Materialize and execute the APISIX access function without network or key material."""
import json
from pathlib import Path

import pytest
from lupa.lua51 import LuaRuntime

from tools.materialize_semantic_provider import materialize
from tools.materialize_semantic_provider_tls import materialize_tls
from tools.materialize_semantic_provider_runtime import compile_plan

ROOT = Path(__file__).resolve().parents[1]


def binding():
    return json.loads((ROOT / 'deploy/live-catalog/gateway.example.json').read_text())


def test_optional_dedicated_tls():
    original = {'routes': [{'id': 'unrelated'}]}
    assert materialize(original, {}) == original
    assert materialize_tls({}) is None
    assert compile_plan({})['southboundRoutes'] == {'routes': []}
    with pytest.raises(ValueError):
        materialize(original, binding())
    plan = materialize_tls(binding(), dict(listenAddress='0.0.0.0', listenPort=9443,
                           serverHostname='gateway.example', sslResourceId='lab'),
                           certificate_pem='-----BEGIN CERTIFICATE-----\n' + 'A'*100 + '\n-----END CERTIFICATE-----',
                           private_key_pem='-----BEGIN PRIVATE KEY-----\n' + 'A'*64 + '\n-----END PRIVATE KEY-----')
    [route] = plan['resources']['routes']
    assert compile_plan(binding())['southboundRoutes']['routes'] == [route]
    assert route['uris'] == ['/catalogs', '/catalogs/*']
    assert route['upstream']['retries'] == 0
    oidc = route['plugins']['openid-connect']
    assert oidc['bearer_only'] and oidc['ssl_verify'] and oidc['use_jwks']
    assert oidc['claim_validator']['issuer']['valid_issuers'] == ['https://issuer.example']
    runtime = plan['runtimeConfiguration']
    assert runtime['apisix']['node_listen'] == []
    assert runtime['apisix']['ssl']['ssl_trusted_certificate'] == '/catalog/trust.pem'
    nginx = runtime['nginx_config']
    assert not nginx['http']['enable_access_log'] and nginx['error_log'] == '/dev/null'
    assert 'client_body_buffer_size 128k' in nginx['http_server_configuration_snippet']


@pytest.mark.parametrize('bad', [
    {'peerAddress': 'localhost'}, {'clientKeyFile': '/quota/key'}, {'clientKeyFile': '/catalog/client.pem'},
    {'tlsName': '*'}, {'oidcSecretRef': 'literal'}, {'tenants': []}, {'unknown': 1},
])
def test_bad_configuration(bad):
    config = binding()
    config['liveCatalog'].update(bad)
    with pytest.raises(ValueError):
        materialize({'routes': []}, config)


@pytest.fixture
def gateway():
    [route] = materialize({'routes': []}, binding())['routes']
    [code] = route['plugins']['serverless-post-function']['functions']
    lua = LuaRuntime()
    lua.execute("""
        package.loaded.ffi = {cdef=function() end, C={}}
        package.loaded['cjson.safe'] = {decode=function() return claims end}
        claims={iss='https://issuer.example', aud='southbound', sub='service', scope='catalog.read',
                azp='semantic', ouf_actor_type='SERVICE', tenant_id='lab', iat=5, exp=100}
        method, body, auth = 'POST', 'query=test', 'Bearer a.abc.c'
        headers={authorization=auth, cookie='fake', ['x-user']='fake', ['x-ouf-actor']='fake',
                 ['content-type']='application/x-www-form-urlencoded', ['content-length']=tostring(#body)}
        ngx={var={scheme='https',request_uri='/catalogs/one/search',http_authorization=auth},header={},
             decode_base64=function() return 'claims' end,time=function() return 10 end,
             exit=function(s) return s end,print=function(s) result=s end,
             req={get_headers=function() return headers end,get_method=function() return method end,
                  read_body=function() end,get_body_data=function() return body end,get_body_file=function() end}}
        io.open=function(path) return {read=function() return path end,close=function() end} end
        answer={status=200,headers={['Content-Length']='2',['Content-Type']='application/json',
            ['X-OUF-Catalog']='one',['X-OUF-Authority']='LOW',['Set-Cookie']='fake'},read_body=function() return '{}' end}
        package.loaded['resty.http']={new=function() return {
            set_timeouts=function() end,close=function() end,connect=function(_,t) tls=t return true end,
            request=function(_,r) sent=r return answer end} end}
    """)
    lua.globals().admit = lua.execute(code)
    # The Linux D-107 flock implementation has its own suite. Replace just
    # the counter closure and observe when the real access phase charges it.
    lua.execute("""
        charged=0
        for i=1,100 do
            if debug.getupvalue(admit,i)=='reserve' then
                debug.setupvalue(admit,i,function() charged=charged+1 return quota end)
                break
            end
        end
    """)
    return lua


@pytest.mark.parametrize('change,status', [
    ("ngx.var.scheme='http'", 403), ('ngx.var.http_authorization=nil', 401), ("claims.azp='other'", 403),
    ("claims.client_id='other'", 403), ("claims.ouf_actor_type='HUMAN'", 403),
    ("claims.tenant_id='other'", 403), ('claims.exp=10', 403), ("claims.scope='bad'", 403),
    ("ngx.var.request_uri='/catalogs/one/search?term=x'", 400),
    ("ngx.var.request_uri='/catalogs/../search'", 400), ("headers['transfer-encoding']='chunked'", 400),
])
def test_denial_before_charge(gateway, change, status):
    gateway.execute(change)
    g = gateway.globals()
    assert g.admit() == status and g.charged == 0 and not g.sent


def test_invalid_intent_passes_through(gateway):
    gateway.execute("""
        answer.status=422
        local body='{"error": "INTENT_INVALID"}'
        answer.headers={['Content-Length']=tostring(#body),['Content-Type']='application/json'}
        answer.read_body=function() return body end
    """)
    g = gateway.globals()
    assert g.admit() == 422 and json.loads(g.result) == {'error': 'INTENT_INVALID'}
    assert g.ngx.header['Retry-After'] is None


def test_encoded_iri_with_route_overhead(gateway):
    g = gateway.globals()
    g.method = 'GET'
    g.headers['content-length'] = None
    g.answer.headers['X-OUF-RDF-Scope'] = 'OUTGOING_ASSERTED_SUBJECT_TRIPLES'
    iri = 'https://a.example/' + chr(233) * 1015
    assert len(iri.encode()) == 2048
    query = 'uri=' + ''.join(f'%{byte:02X}' for byte in iri.encode())
    g.ngx.var.request_uri = '/catalogs/one/fetch?' + query
    assert g.admit() == 200 and g.sent.query == query


def test_access_gateway(gateway):
    g = gateway.globals()
    assert g.admit() == 200 and g.charged == 1 and g.result == '{}'
    assert g.tls.ssl_verify and g.tls.ssl_server_name == 'egress.example' and g.tls.port == 8443
    assert g.tls.ssl_cert == '/catalog/client.pem' and g.tls.ssl_key == '/catalog/client.key'
    assert set(g.sent.headers) == {'Host', 'Content-Length', 'Content-Type'}
    assert g.sent.body == g.body and g.sent.path == '/catalogs/one/search'
    assert 'Set-Cookie' not in g.ngx.header
    gateway.execute("""
        method='GET'
        headers['content-length']=nil
        ngx.var.request_uri='/catalogs/one/fetch?uri=urn%3Atest'
        answer.headers['X-OUF-RDF-Scope']='OUTGOING_ASSERTED_SUBJECT_TRIPLES'
    """)
    assert g.admit() == 200 and g.charged == 2 and g.sent.query == 'uri=urn%3Atest'
    assert set(g.sent.headers) == {'Host'} and not g.sent.body
    assert g.ngx.header['X-OUF-RDF-Scope'] == 'OUTGOING_ASSERTED_SUBJECT_TRIPLES'
    g.answer.headers['X-OUF-Catalog'] = 'other'
    assert g.admit() == 502
    g.answer.headers['X-OUF-Catalog'] = 'one'
    g.answer.status = 408
    g.answer.headers['Retry-After'] = '137'
    assert g.admit() == 503 and g.ngx.status == 503 and g.ngx.header['Retry-After'] == '137'
    g.answer.headers['Content-Length'] = '40'
    assert g.admit() == 503 and g.ngx.header['Retry-After'] == '137'
    g.answer.headers['Content-Length'] = '2'
    g.answer.status = 429
    g.answer.headers['Retry-After'] = '90'
    assert g.admit() == 429 and g.ngx.header['Retry-After'] == '90'
    g.ngx.parse_http_time = lambda value: g.ngx.time() + 7200
    g.answer.headers['Retry-After'] = 'Thu, 01 Jan 1970 02:16:40 GMT'
    assert g.admit() == 429 and g.ngx.header['Retry-After'] == '7200'
    g.quota, g.sent = 429, None
    assert g.admit() == 429 and not g.sent
