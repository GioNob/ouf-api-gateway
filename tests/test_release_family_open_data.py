"""Release integrity, session boundaries and the actual public handler with synthetic sockets."""
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
from zipfile import ZipFile

import pytest
import yaml
from jsonschema import Draft7Validator
from lupa import LuaRuntime

from tests.release_bundle_fixture import historical_ths_bundle
from tests.test_published_data import PAGE, bundle
from tools.gateway_release_bundle import installation
from tools.release_family_open_data import PUBLIC_ID, TEXTS, nginx_configuration, public_route


def test_disabled_bundle_against_512(tmp_path):
    base = '777b5a0086e4a2690762fce65adec08786403152'
    if subprocess.run(['git', 'cat-file', '-e', base], capture_output=True).returncode:
        pytest.skip('512 commit unavailable in this checkout')
    exported = subprocess.check_output(['git', 'archive', '--format=zip', base, 'tools', 'ops', 'ouf-config',
                                        'contracts', 'config', 'schemas', 'vendor'])
    with ZipFile(io.BytesIO(exported)) as archive:
        archive.extractall(tmp_path)
    options = dict(include_row_model=True, include_row_model_v2=True, include_row_model_exchange=True,
                   publishedData=True)
    subprocess.run([sys.executable, '-B', '-c', """
from pathlib import Path
from tools.gateway_release_bundle import generate
generate(Path('baseline'), '1' * 40, '.github/workflows/ci.yml', '246', **%r)
""" % options], cwd=tmp_path, check=True)
    previous = {p.name: p.read_bytes() for p in (tmp_path / 'baseline').iterdir()}
    # The private CSV and exchange guards evolved since 512. Pin both compilers
    # and keep the open-data comparison byte-exact outside those families.
    current = historical_ths_bundle(bundle(**options))
    assert hashlib.sha256(previous['bundle.json']).hexdigest() == (
        'cc4370f6cd8f974bf596031aab61096109d5a2f7e5c485818d824bc410ec0c80')
    assert hashlib.sha256(current['bundle.json']).hexdigest() == (
        'ee454e6891c70235e4f8bd21ad7be854989d17f04f65caece3323635d854c147')
    old, new = (json.loads(files['bundle.json']) for files in (previous, current))
    reminders = {'row-model-ingestion-quarantines', 'row-model-udp-lot-quarantine-onboarding'}
    assert {r['id'] for r in new['resources']} - {r['id'] for r in old['resources']} == reminders
    shared = [r for r in new['resources'] if r['id'] not in reminders]
    assert [r['id'] for r in old['resources']] == [r['id'] for r in shared]
    from tools.plan_semantic_search import changed_paths
    from tools.owner_timeouts import OWNER_READ_SECONDS

    args = '/body/plugins/request-validation/body_schema/properties/Arguments/'
    hooks = '/body/plugins/serverless-'
    for before, after in zip(old['resources'], shared, strict=True):
        name = before['id']
        if name.startswith(('codelist-', 'row-model-')):
            continue
        for path in changed_paths(before, after):
            if path in ('/body/upstream/timeout', '/body/upstream/timeout/read'):
                assert after['body']['upstream']['timeout']['read'] == OWNER_READ_SECONDS[name]
            elif name == 'mcp-related-search':
                assert path.startswith(args) or path == hooks + 'post-function/functions/0'
            elif name in ('execute-ouf.ingestion.operations.incidents', 'execute-ouf.operations.incidents',
                          'mcp-semantic-discovery-candidates'):
                assert path.startswith(args) and '/properties/cursor/' in path
            elif name == 'execute-urban-object-search':
                assert path in (args + 'oneOf/0/properties/cursor/pattern', hooks + 'post-function/functions/1',
                                hooks + 'pre-function/functions/0')
            else:
                assert (name, path) in {('mcp-operations-explain', hooks + 'post-function/functions/0'),
                                        ('onboarding-managed-file-read', hooks + 'post-function/functions/1')}


def test_switch_and_unchanged_routes():
    for options in ({}, dict(include_row_model_v2=True, include_row_model_exchange=True, publishedData=True)):
        old = bundle(**options)
        assert old == bundle(**options, open_data=False)
        assert b'open-data' not in old['bundle.json']
        previous = json.loads(old['bundle.json'])['resources']
        enabled = json.loads(bundle(**options, open_data=True)['bundle.json'])['resources']
        ids = {r['id'] for r in previous}
        assert [r for r in enabled if r['id'] in ids] == previous
        assert sum(r['id'] == PUBLIC_ID for r in enabled) == 1
    with pytest.raises(ValueError):
        bundle(open_data='false')
    assert hashlib.sha256(Path('tests/fixtures/open-data.json').read_bytes()).hexdigest() == (
        '91c5e7207a71612218f6749812c43a2d638edf233e10a392b613f35976a2f544')


def test_formula():
    from tools.release_family_row_model import open_data_event
    event = json.loads(Path('tests/fixtures/open-data.json').read_bytes())['cases'][0]['body']
    rule = event['rule']
    signal = next(item for item in rule['accepted'] if item['signal'] == 'FORMULA')
    validator = Draft7Validator(open_data_event({})['properties']['rule'])
    validator.validate(rule)
    signal['signal'] = 'UNKNOWN'
    assert not validator.is_valid(rule)


def test_verified_meaning():
    # Onboarding sends it for lists and for numbers with a unit. UDP requires these same fields.
    from tools.release_family_row_model import open_data_event
    rule = json.loads(Path('tests/fixtures/open-data.json').read_bytes())['cases'][0]['body']['rule']
    validator = Draft7Validator(open_data_event({})['properties']['rule'])
    common = dict(revisionId='00000000-0000-4000-8000-000000000001', semanticVersion='1.0.0',
                  publicationSetId='00000000-0000-4000-8000-000000000002', label='ha città')
    vocabulary = dict(common, vocabularyRef='https://voc.example/comuni')
    number = dict(common, datatype='http://www.w3.org/2001/XMLSchema#integer', unit={'label': 'posti'})
    linked = dict(number, unit={'label': 'posti', 'iri': 'https://voc.example/posti'})
    column = rule['columns'][0]
    for term in (vocabulary, number, linked):
        column['term'] = term
        validator.validate(rule)
        for field in term:
            column['term'] = {k: v for k, v in term.items() if k != field}
            assert not validator.is_valid(rule), field
    for wrong in (None, {}, dict(vocabulary, private='x'), {**vocabulary, **number}, dict(vocabulary, label=''),
                  dict(vocabulary, semanticVersion='1.0'), dict(vocabulary, vocabularyRef='comuni'),
                  dict(number, unit={}), dict(number, datatype='http://www.w3.org/2001/XMLSchema#date')):
        column['term'] = wrong
        assert not validator.is_valid(rule), wrong


def test_projection_and_selectors():
    route = public_route(installation, '/public/export', 'table')['body']
    assert route['methods'] == ['GET', 'HEAD']
    assert route['uri'] == '/public/export/*'
    assert route['upstream']['retries'] == 0
    assert route['host'] == installation('gateway.publicApiHost')
    assert set(route['plugins']) == {'serverless-pre-function', 'serverless-post-function', 'limit-count', 'client-control'}
    assert route['plugins']['limit-count']['key'] == 'ouf_open_data_client'
    pattern = route['vars'][0][2]
    for path in ('', 'catalogo.rdf', 'catalogo.ttl', 'catalogo.jsonld', 'a', 'a' * 80,
                 'x-2/table.ttl', '1/table.csv', 'x/table.jsonld'):
        assert re.fullmatch(pattern, '/public/export/' + path)
    for path in ('catalogo', 'ente', 'ufficio', 'a' * 81, '/', 'A', 'a-', '-a', 'a--b', 'a/', 'catalogo.csv',
                 '%61', 'a/dati.csv', 'x/table.rdf', '../api', 'x/table.csv/extra', 'api/public/v1/open-data/'):
        assert not re.fullmatch(pattern, '/public/export/' + path)
    for prefix, stem in [('/', 'x'), ('/api/public', 'x'), ('/x*', 'x'), ('/x', '..'), ('/x', 'x/y')]:
        with pytest.raises(ValueError):
            public_route(installation, prefix, stem)
    # Nothing here may change the access log of the other routes.
    assert nginx_configuration()['http'] == {'real_ip_header': 'X-Forwarded-For', 'real_ip_recursive': 'on',
                                             'real_ip_from': []}
    with pytest.raises(ValueError):
        nginx_configuration(['0.0.0.0/0'])
    entries = yaml.safe_load(Path('config/runtime-catalog-v1.yaml').read_bytes())['entries']
    assert entries['gateway.openData.enabled']['default'] is False
    manifest = json.loads(bundle(open_data=True)['bundle.json'])
    fields = [p for p in manifest['placeholders'] if p['name'].startswith('gateway.rateLimits.openData.')]
    assert len(fields) == 5
    for p in fields:
        assert entries[p['name']]['type'] == p['type']


def test_session_and_human_preview():
    rows = json.loads(bundle(open_data=True, publishedData=True)['bundle.json'])['resources']
    routes = {r['id']: r['body'] for r in rows}
    for ending, method, suffixes in [('', 'GET', ['']), ('-post', 'POST', ['/prepare', '/preview', '/decide', '/stop'])]:
        route = routes['trusted-human-open-data' + ending]
        original = routes['trusted-human-published-data' + ending]
        assert route['methods'] == [method]
        assert route['uris'] == [PAGE + 'api/open-data' + suffix for suffix in suffixes]
        assert route['upstream'] == original['upstream']
        assert route['plugins']['client-control'] == original['plugins']['client-control']
        guard = route['plugins']['serverless-pre-function']['functions']
        inherited = original['plugins']['serverless-pre-function']['functions']
        assert guard[:-1] == (inherited[:-2] + inherited[-1:] if method == 'GET' else inherited)
        lua = LuaRuntime()
        lua.execute("ngx={var={},req={get_method=function() return method end},exit=function(code) return code end}")
        lua.globals().method = method
        var = lua.globals().ngx.var
        var.uri = route['uris'][0]
        var.request_uri = var.uri + ('?practice=example' if method == 'GET' else '')
        screen = lua.execute(guard[-1])
        assert screen() is None
        if method == 'GET':
            var.request_uri += '&refresh=true'
            assert screen() is None
            var.request_uri = var.uri + '/extra?practice=example&refresh=true'
            assert screen() == 400
            for query in ('', '?', '?practice=', '?practice=&refresh=true', '?refresh=true', '?refresh=true&practice=x',
                          '?practice=x&practice=y', '?practice=x&refresh=true&refresh=true',
                          '?practice=x&refresh=', '?practice=x&refresh=1', '?practice=x&refresh=%74rue',
                          '?practice=x&refresh=true%23fragment', '?practice=x&refresh=false', '?practice=x&refresh=True', '?practice=x&other=y',
                          '?practice=x%23fragment', '?practice=x%26refresh%3Dtrue', '?practice=x%2523',
                          '?practice=x#fragment', '?practice=x;refresh=true', '?practice=x&refresh=true&'):
                var.request_uri = var.uri + query
                assert screen() == 400, query
            var.request_uri = var.uri + '?practice=example'
        var.request_uri += '&practice=second' if method == 'GET' else '?'
        assert screen() == 400
        assert 'proxy-rewrite' not in route['plugins']
    route = routes['ths-open-data-preview']
    plugins = route['plugins']
    original = routes['ths-published-data-read']['plugins']
    assert route['methods'] == ['POST']
    assert route['uri'] == plugins['proxy-rewrite']['uri'] == '/api/udp/v1/open-data/preview'
    assert plugins['openid-connect'] == original['openid-connect']
    assert plugins['serverless-post-function']['functions'][1:] == original['serverless-post-function']['functions']
    assert plugins['client-control']['max_body_size'] == plugins['request-validation']['max_req_body_size'] == 8192
    validator = Draft7Validator(plugins['request-validation']['body_schema'])
    event = json.loads(Path('tests/fixtures/open-data.json').read_bytes())['cases'][0]['body']
    doc = dict(contract='ouf.open-data.v1', publicationRef=event['bundleRef'], sourceId=event['sourceId'],
               canonicalType='sample', practiceRef=event['decisionRef'], draftHash=event['baseHash'], cursor=None)
    for part in ('HELD', 'FILE', 'OUT'):
        validator.validate(dict(doc, part=part))
        for token in ('Ab_-' * 15, 'future.cursor=', 'x'*4096):
            page = dict(doc, part=part, cursor=token)
            assert len(json.dumps(page).encode()) <= plugins['client-control']['max_body_size']
            validator.validate(page)
        for bad in ('', 'x'*4097, 'bad\n'):
            assert not validator.is_valid(dict(doc, part=part, cursor=bad))
    for bad in (doc, dict(doc, part='ALL'), dict(doc, part='OUT', pageSize=50), dict(doc, part='OUT', cursor=1)):
        assert not validator.is_valid(bad)


def handler():
    lua = LuaRuntime(unpack_returned_tuples=True)
    env = lua.globals()
    env.matches = lambda value, pattern, _: bool(re.fullmatch(pattern, value))
    lua.execute("""
        os.getenv = function(k) return ({OUF_CODELIST_CLIENT_CERT='cert', OUF_CODELIST_CLIENT_KEY='key'})[k] end
        calls, response, chunks = {}, {status=200, headers={ETag='tag', ['Set-Cookie']='private'}}, {'a','bc'}
        local client = {}
        function client:set_timeouts(connect, send, read) end
        function client:connect(options)
            assert(not connection)
            connection = options
            return not refused
        end
        function client:request(req) table.insert(calls, req) return response end
        function client:close() closed=true end
        require = function(name) assert(name=='resty.http') return {new=function() return client end} end
        function response.body_reader(size) return table.remove(chunks, 1) end
        ctx={plugins={}, var={ouf_open_data_client='peer'}}
        ngx={HTTP_OK=200, ERROR=-1, header={}, var={remote_addr='peer'}, re={find=matches},
             shared={ouf_open_data={safe_add=function() return true end, delete=function() end}},
             req={get_method=function() return 'GET' end, http_version=function() return 1.1 end,
                  get_headers=function() return {authorization='token', cookie='secret', ['x-ouf-user']='actor',
                                                 range='bytes=1-3', ['if-none-match']='tag'} end},
             now=function() return 10 end, on_abort=function() return 1 end,
             send_headers=function() ngx.headers_sent=true end,
             print=function(data) ngx.headers_sent=true output=(output or '')..data return 1 end,
             flush=function() return 1 end,
             thread={spawn=function(fn) return fn end, kill=function() end, wait=function(fn) return true,fn() end},
             exit=function(code) return code end}
    """)
    route = public_route(installation)['body']
    route['labels'] = {'ouf-total-limit': '3', 'ouf-address-limit': '1', 'ouf-duration': '60'}
    env.ctx.matched_route = lua.table_from({'value': route}, recursive=True)
    run = lua.execute(route['plugins']['serverless-post-function']['functions'][0])
    env.ngx.var.uri = env.ngx.var.request_uri = '/opendata/a/dati.csv'
    return env, lambda: run(None, env.ctx)


def test_verified_https():
    env, run = handler()
    upstream = env.ctx.matched_route.value.upstream
    upstream.scheme = 'https'
    upstream.nodes[1].host = 'owner.invalid'
    env.refused = True
    run()
    assert (env.connection.ssl_cert, env.connection.ssl_key) == ('cert', 'key')
    assert env.connection.scheme == 'https' and env.connection.ssl_verify
    assert env.connection.ssl_server_name == env.connection.host == 'owner.invalid'
    assert env.ngx.status == 503 and not len(env.calls)


def test_lua_stream_headers_and_errors():
    env, run = handler()
    assert run() == 200 and env.output == 'abc' and env.closed
    assert len(env.calls) == 1
    assert env.calls[1].path == '/api/public/v1/open-data/a/dati.csv'
    assert dict(env.calls[1].headers) == {'range': 'bytes=1-3', 'if-none-match': 'tag', 'Connection': 'close'}
    assert dict(env.ngx.header) == {'ETag': 'tag'}
    for status in (404, 410, 416, 503):
        env, run = handler()
        env.response.status = status
        env.response.headers['Retry-After'] = '17'
        run()
        assert env.ngx.status == status and env.ngx.header['Retry-After'] == '17'
        assert env.ngx.header['Set-Cookie'] is None and env.output != 'abc' and len(env.chunks) == 2
    for path, media, passes in (('a', 'text/html;charset=UTF-8', True), ('a', 'application/json', False),
                                ('a/dati.csv', 'text/html', False)):
        env, run = handler()
        env.ngx.var.uri = env.ngx.var.request_uri = '/opendata/' + path
        env.response.status, env.response.headers['Content-Type'] = 410, media
        run()
        assert (env.ngx.status, env.output) == (410, 'abc' if passes else TEXTS[410])
        assert env.ngx.header['Set-Cookie'] is None
    for status in (204, 302, 401, 403):
        env, run = handler()
        env.response.status = status
        run()
        assert (env.ngx.status, env.ngx.header['Retry-After'], env.output) == (503, '5', TEXTS[503])


@pytest.mark.parametrize('raw,status', [('a/dati.csv?', 400), ('a/dati.csv?q', 400), ('x/../a/dati.csv', 404),
                                        ('/a/dati.csv', 404), ('%61/dati.csv', 404), ('%2561/dati.csv', 404)])
def test_raw_target(raw, status):
    env, run = handler()
    env.ngx.var.request_uri = '/opendata/' + raw
    run()
    assert env.ngx.status == status and not len(env.calls)


def test_citizen_texts():
    assert set(TEXTS) == {400, 404, 410, 416, 429, 503}
    limit = public_route(installation)['body']['plugins']['limit-count']
    assert limit['rejected_code'] == 429 and limit['_meta']['error_response'] == TEXTS[429]
    for status, text in TEXTS.items():
        env, run = handler()
        env.response.status = status
        env.ngx.var.uri = env.ngx.var.request_uri = '/opendata/a/dati.csv'
        if status == 429:
            env.ngx.shared.ouf_open_data.safe_add = lambda *_: (False, 'exists')
        run()
        assert (env.ngx.status, env.output) == (status, text)
        assert env.ngx.header['Content-Length'] == len(text.encode())
        assert env.ngx.header['Content-Type'] == 'text/plain; charset=utf-8'


def client_key(address):
    """Python reads the addresses here. The live test uses the library of the runtime."""
    lua = LuaRuntime(unpack_returned_tuples=True)
    env = lua.globals()

    def words(kind, text):
        try:
            value = int(kind(text))
        except ValueError:
            return False
        if kind is ipaddress.IPv4Address:
            return value
        return lua.table(*(value >> shift & 0xffffffff for shift in (96, 64, 32, 0)))

    parser = lua.table(parse_ipv4=lambda text: words(ipaddress.IPv4Address, text),
                       parse_ipv6=lambda text: words(ipaddress.IPv6Address, text))
    env.require = lambda name: parser if name == 'resty.ipmatcher' else None
    env.ctx = lua.execute("return {plugins={'old', {}}, var={}}")
    env.ngx = lua.table(var=lua.table(remote_addr=address), header=lua.table())
    source, = public_route(installation)['body']['plugins']['serverless-pre-function']['functions']
    assert lua.execute(source)(None, env.ctx) is None
    assert len(env.ctx.plugins) == 4 and env.ctx.plugins[1] == 'old'
    return env.ctx.var.ouf_open_data_client


def test_client_key():
    same = [['2001:db8:1:2::1', '2001:DB8:1:2:0:0:0:1', '2001:0db8:0001:0002:ffff::'],
            ['198.51.100.7', '::ffff:198.51.100.7', '::ffff:c633:6407', '0:0:0:0:0:FFFF:C633:6407'],
            ['2001:db8:1:3::1'], ['198.51.100.8'], ['::1'], ['255.255.255.255']]
    keys = [{client_key(address) for address in group} for group in same]
    assert all(len(group) == 1 and None not in group for group in keys)
    assert len(set.union(*keys)) == len(same)
    for address in ('unix:', '', 'unknown', '198.51.100', '198.51.100.7:80', '2001:db8::1::2'):
        assert client_key(address) is None


def test_unreadable_client_is_refused():
    env, run = handler()
    env.ctx.var.ouf_open_data_client = None
    run()
    assert (env.ngx.status, env.ngx.header['Retry-After'], len(env.calls)) == (503, '5', 0)
