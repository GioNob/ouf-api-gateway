"""D-245: execute the compiled public access hook on the original CSV URL."""
import csv
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from tests.test_codelist_exchange import preserve_nulls
from tests.test_execute_delegation import Engine
from tests.test_published_data import bundle
from tools.gateway_release_bundle import installation
from tools.release_family_open_data import PUBLIC_ID, TEXTS, public_route

FIXTURES = Path(__file__).parent / 'fixtures/d245'
CSV = (FIXTURES / 'c-object.csv').read_bytes()
RAW = (FIXTURES / 'c-object.json').read_bytes()
OBJECT = json.loads(RAW)
URL = urlsplit(next(csv.DictReader(CSV.decode().splitlines()))['object_url'])
PATH = URL.path


def test_object_switch():
    assert hashlib.sha256(CSV).hexdigest() == '079d425012310836cd00a8888436496a8feffe230788552ab97a0637abbdba6c'
    assert URL.geturl() == OBJECT['url']
    previous = public_route(installation)
    assert hashlib.sha256(json.dumps(previous, sort_keys=True).encode()).hexdigest() == (
        '993bfd5b0501c1789745746e51dbd253d18c6074bcb3e06ab685febe4577c7b1')
    assert not re.fullmatch(previous['body']['vars'][0][2], PATH)
    assert bundle(open_data=True) == bundle(open_data=True, open_data_object_url=False)
    for value in (True, 'false'):
        with pytest.raises(ValueError):
            bundle(open_data_object_url=value)
    resources = json.loads(bundle(open_data=True, open_data_object_url=True,
                                  open_data_prefix='/custom/data')['bundle.json'])['resources']
    route = next(r['body'] for r in resources if r['id'] == PUBLIC_ID)
    assert route['methods'] == ['GET', 'HEAD'] and route['host'] == installation('gateway.publicApiHost')
    pattern = route['vars'][0][2]
    assert re.fullmatch(pattern, PATH.replace('/opendata', '/custom/data'))
    assert not re.fullmatch(pattern, PATH)


def invoke(method='GET', raw=PATH, normalized=PATH, length=None, status=200, data=RAW, media='application/json'):
    engine = Engine({})
    convert = preserve_nulls(engine)
    route = public_route(installation, object_url=True)['body']
    route['host'] = URL.hostname
    route['labels'].update({'ouf-total-limit': '3', 'ouf-address-limit': '1', 'ouf-duration': '60'})
    lua = engine.lua
    env = lua.globals()
    env[b'route'] = convert(route)
    env[b'data'] = data
    env[b'verb'] = method.encode()
    env[b'owner_status'] = status
    env[b'media'] = media.encode()
    env[b'ngx'][b'var'] = convert(dict(uri=normalized, request_uri=raw))
    env[b'ngx'][b'var'][b'content_length'] = length
    lua.execute(b"""
        ctx = {matched_route={value=route},plugins={},var={ouf_open_data_client='peer'}}
        local client = {}
        function client:set_timeouts(...) end
        function client:connect(...) return true end
        function client:close() closed=true end
        function client:request(req)
            sent=req
            return {status=owner_status,headers={['Content-Type']=media, ['Content-Length']=tostring(#data),
                ['Retry-After']='17',ETag='tag',['Last-Modified']='yesterday',['Cache-Control']='public',
                ['Set-Cookie']='private'},body_reader=function(size)
                    if #data == 0 then return end
                    local part=data:sub(1,size)
                    data=data:sub(size+1)
                    return part
                end}
        end
        local mod=require
        require=function(name)
            if name=='resty.http' then return {new=function() return client end} end
            return mod(name)
        end
        ngx.HTTP_OK=200
        ngx.req.get_headers=function() return {range='bytes=1-3',['if-none-match']='tag',authorization='token'} end
        ngx.req.get_method=function() return verb end
        ngx.req.http_version=function() return 1.1 end
        ngx.now=function() return 10 end
        ngx.on_abort=function() return 1 end
        ngx.shared={ouf_open_data={safe_add=function() return true end}}
        ngx.thread={spawn=function(fn) return fn end, kill=function() end, wait=function(fn) return true,fn() end}
        ngx.send_headers=function() ngx.headers_sent=true end
        ngx.print=function(s) ngx.headers_sent=true output=(output or '')..s return 1 end
        ngx.exit=function(code) return code end
    """)
    lua.execute(route['plugins']['serverless-post-function']['functions'][0].encode())(None, env[b'ctx'])
    ngx = env[b'ngx']
    headers = dict(ngx[b'header'])
    assert headers[b'Cache-Control'] == b'no-store'
    if normalized.startswith('/opendata/'):
        assert headers[b'X-Content-Type-Options'] == b'nosniff'
        assert headers[b'Access-Control-Allow-Origin'] == b'*'
    assert not headers.keys() & {b'Last-Modified', b'ETag', b'Set-Cookie', b'Content-Range'}
    return ngx[b'status'], headers, env[b'output'], env[b'sent']


def test_object_delivery():
    for method in ('GET', 'HEAD'):
        status, headers, body, sent = invoke(method)
        assert status == 200 and body == (RAW if method == 'GET' else None)
        assert headers[b'Content-Type'] == b'application/json; charset=utf-8'
        assert sent[b'method'] == method.encode()
        assert sent[b'path'] == PATH.replace('/opendata/', '/api/public/v1/open-data/').encode()
        assert dict(sent[b'headers']) == {b'Connection': b'close'}
        for status in (401, 403, 404, 410):
            got, _, body, _ = invoke(method, status=status)
            assert got == 404 and body == (TEXTS[404].encode() if method == 'GET' else None)
        for status in (408, 425, 429, 500, 503, 599, 206, 304):
            got, headers, body, _ = invoke(method, status=status)
            assert got == (429 if status == 429 else 503) and headers[b'Retry-After'] == b'17'
            assert body == (TEXTS[got].encode() if method == 'GET' else None)


def test_object_selectors():
    for bad in (PATH+'/', PATH+'/more', PATH[:-1], PATH[:-1]+'A', PATH.replace('gruppo-a', 'bad--slug'),
                PATH.replace('gruppo-a', 'x'*81), PATH.replace('opendata', 'private'),
                *(PATH.replace('gruppo-a', x) for x in ('catalogo', 'ente', 'ufficio', '-x'))):
        got, _, body, sent = invoke(raw=bad, normalized=bad)
        assert got == 404 and body == TEXTS[404].encode() and not sent
    for alias in ('%67ruppo-a', 'x/../gruppo-a', './gruppo-a', '/gruppo-a'):
        assert invoke(raw=PATH.replace('gruppo-a', alias))[::3] == (404, None)
    for query in ('?', '?x=1'):
        assert invoke(raw=PATH+query)[::3] == (400, None)
    assert invoke(length=b'2')[::3] == (400, None)
    assert invoke(method='POST')[::3] == (405, None)


def test_object_shape():
    assert invoke(media='text/html')[0] == 503
    for data in (b'{"id":"x",'+RAW[1:], RAW+b'{}', RAW.ljust(3145729), b'{}', RAW.replace(b'"Alfa"', b'1'),
                 *(json.dumps(dict(OBJECT, **mutation)).encode() for mutation in (
                     dict(extra=True), dict(id='bad'), dict(id=OBJECT['id'][:-1]+'1'), dict(fields=None),
                     dict(url=OBJECT['dataset']), dict(dataset='https://other.invalid/opendata/example'),
                     dict(links=OBJECT['links']*2), dict(links={}), dict(fields=[dict(header='id', value='abc')]),
                     dict(fields=[dict(header='object_url', value='abc')])))):
        status, _, body, _ = invoke(data=data)
        assert status == 503 and body == TEXTS[503].encode()


def test_object_router_and_early_refusals(tmp_path_factory):
    from tests.test_row_model_gateway import release_routes
    from tools.release_family_open_data import REFUSAL_ID

    routes = release_routes(tmp_path_factory, False, False, batch=False, open_data=True, open_data_object_url=True,
                            overrides={'gateway.publicApiHost': URL.hostname})
    main, refusal = routes[PUBLIC_ID], routes[REFUSAL_ID]
    assert refusal['host'] == main['host'] == URL.hostname
    assert refusal['priority'] < main['priority'] and 'upstream' not in refusal
    for route, method, path, status in (
        (refusal, 'POST', PATH, 405), (refusal, 'DELETE', PATH, 405),
        (refusal, 'GET', PATH+'/', 404), (refusal, 'HEAD', PATH[:-1]+'A', 404),
        (main, 'GET', PATH, 400),
    ):
        assert re.search(route['vars'][0][2], path)
        engine = Engine({}, headers={'Range': 'bytes=1-3', 'If-None-Match': 'tag'})
        convert = preserve_nulls(engine)
        lua = engine.lua
        env = lua.globals()
        env[b'ngx'][b'var'] = convert(dict(uri=path, request_uri=path, content_length='2'))
        env[b'ngx'][b'req'][b'get_method'] = lambda: method.encode()
        lua.execute(b"""
            ngx.HTTP_OK = 200
            ngx.print = function(s) output=s end
            ngx.send_headers = function() end
            ngx.exit = function(code) return code end
        """)
        code, = route['plugins']['serverless-pre-function']['functions']
        lua.execute(code.encode())(None, convert(dict(matched_route=dict(value=route))))
        assert env[b'ngx'][b'status'] == status
        assert env[b'ngx'][b'header'][b'Cache-Control'] == b'no-store'
        if status == 404:
            assert env[b'output'] == (None if method == 'HEAD' else TEXTS[404].encode())
        if status == 400:
            assert not engine.headers.keys() & {b'range', b'if-none-match'}
            assert env[b'output'] == TEXTS[400].encode()
