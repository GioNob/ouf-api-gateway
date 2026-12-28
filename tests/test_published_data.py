import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft7Validator
from lupa import LuaRuntime

from tools.gateway_release_bundle import generate
from tests.release_bundle_fixture import historical_ths_bundle
from tests.test_ths_page_route_contract import covers

PAGE = '/trusted-human/published-data/'
UDP = '/api/udp/v1/objects/published'


def bundle(**options):
    with tempfile.TemporaryDirectory() as folder:
        generate(Path(folder), '1' * 40, '.github/workflows/ci.yml', '246', **options)
        return {p.name: p.read_bytes() for p in Path(folder).iterdir()}


class PublishedDataTest(unittest.TestCase):
    def test_disabled(self):
        baseline = bundle()
        self.assertEqual({name: hashlib.sha256(data).hexdigest() for name, data in historical_ths_bundle(baseline).items()}, {
            'bundle.json': '9a4bd518ec23ed4bea322b087ba838cd13465cc6dcca22203a6378620d37e61c',
            'manifest.json': '311cea72959af4103b4bb728973af8158e7716e8fddc1973812342971079a76d',
            'SHA256SUMS': '749b6705cfefa2cc2d08292e5c94e8525876ad0ae813871fdb3d5df80d5cd922',
        })
        self.assertEqual(baseline, bundle(publishedData=False))
        self.assertNotIn(PAGE.encode(), baseline['bundle.json'])
        self.assertNotIn(UDP.encode(), baseline['bundle.json'])
        with self.assertRaises(ValueError):
            bundle(publishedData='false')

    def test_csv_profile_only_adds_three_routes(self):
        def resources(**options):
            data = bundle(include_row_model=True, include_row_model_v2=True, **options)
            return {r['id']: r for r in json.loads(data['bundle.json'])['resources']}

        enabled = resources(publishedData=True)
        enabled.pop('trusted-human-published-data')
        enabled.pop('trusted-human-published-data-post')
        enabled.pop('ths-published-data-read')
        self.assertEqual(enabled, resources())

    def test_routes(self):
        resources = json.loads(bundle(publishedData=True)['bundle.json'])['resources']
        routes = [r['body'] for r in resources]
        page, = [r for r in routes if PAGE in r.get('uris', [])]
        udp, = [r for r in routes if r.get('uri') == UDP]
        self.assertEqual(page['methods'], ['GET'])
        post, = [r for r in routes if PAGE + 'api/withdraw' in r.get('uris', [])]
        self.assertEqual(post['methods'], ['POST'])
        self.assertEqual(set(page['uris']), {PAGE + suffix for suffix in (
            '', 'review.js', 'review.css', 'api/rows', 'api/visibility', 'api/publications')})
        self.assertEqual(set(post['uris']), {PAGE + suffix for suffix in (
            'api/visibility', 'api/visibility/decide', 'api/visibility/confirm', 'api/visibility/seen', 'api/withdraw')})
        self.assertEqual(post['upstream'], page['upstream'])
        self.assertNotIn('uri', post)
        self.assertNotIn('proxy-rewrite', post['plugins'])
        self.assertNotIn('uri', page)
        self.assertEqual(udp['methods'], ['POST'])
        self.assertNotIn('uris', udp)
        allowed = {(p, 'GET') for p in page['uris']} | {(p, 'POST') for p in post['uris']} | {(UDP, 'POST')}
        for path in {p for p, _ in allowed} | {PAGE + 'api/unknown'}:
            for method in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'):
                self.assertEqual(sum(covers(r, method, path) for r in routes), int((path, method) in allowed))
                for suffix in ('/extra', '.bak'):
                    self.assertFalse(any(covers(r, method, path + suffix) for r in routes))
        self.assertEqual(udp['plugins']['proxy-rewrite']['uri'], UDP)
        for route, owner, limit in [(page, 'ouf-onboarding', 1024), (post, 'ouf-onboarding', 262144),
                                    (udp, 'ouf-udp-object-resolution', 65536)]:
            self.assertEqual(route['upstream']['nodes'][0]['host']['$installation'], 'services.bindings.' + owner)
            self.assertEqual(route['upstream']['retries'], 0)
            plugins = route['plugins']
            self.assertNotIn('proxy-cache', plugins)
            self.assertEqual(plugins['response-rewrite']['headers']['set']['Cache-Control'], 'no-store')
            self.assertEqual(plugins['client-control']['max_body_size'], limit)
            hook, = [p for p in plugins.values() if p.get('phase') == 'body_filter']
            lua = LuaRuntime()
            lua.execute('ngx={arg={}}; ctx={}')
            run = lua.execute(hook['functions'][0])
            def chunk(data, eof):
                lua.globals().ngx.arg = lua.table_from([data, eof])
                run(None, lua.globals().ctx)
                return lua.globals().ngx.arg[1]
            self.assertIsNone(chunk('a', False))
            self.assertEqual(chunk('b', True), 'ab')
            lua.execute('ctx={}')
            self.assertIsNone(chunk('x' * 4194304, False))
            self.assertFalse(chunk('y', True))

        lua = LuaRuntime()
        lua.execute("""
            headers={Authorization='a',['X-OUF-Actor']='b',Cookie='c'}
            ngx={var={uri='/trusted-human/published-data/'},exit=function(code) return code end,
                 req={get_headers=function() return headers end,
                      clear_header=function(k) headers[k]=nil end}}
        """)
        for source in page['plugins']['serverless-pre-function']['functions']:
            self.assertIsNone(lua.execute(source)())
        self.assertEqual(dict(lua.globals().headers), {'Cookie': 'c'})
        lua.globals().ngx.var.content_length = '1'
        self.assertEqual(lua.execute(source)(), 413)

        lua.execute("headers={Cookie='session',['X-XSRF-TOKEN']='token',Authorization='a',['X-OUF-Actor']='b'}")
        lua.globals().body = '{"commandId":"00000000-0000-4000-8000-000000000001"}'
        lua.execute("ngx.req.get_body_data=function() return body end")
        original = lua.globals().body
        for source in post['plugins']['serverless-pre-function']['functions']:
            self.assertIsNone(lua.execute(source)())
        self.assertEqual(dict(lua.globals().headers), {'Cookie': 'session', 'X-XSRF-TOKEN': 'token'})
        self.assertEqual(lua.globals().body, original)

        plugins = udp['plugins']
        self.assertEqual(plugins['openid-connect']['required_scopes'], ['urban.object.search'])
        self.assertTrue(plugins['openid-connect']['bearer_only'])
        guard = plugins['serverless-post-function']
        self.assertEqual(guard['phase'], 'access')
        lua = LuaRuntime()
        lua.execute("""
            ngx={var={http_authorization='Bearer a.b.c'},exit=function(code) return code end,
                 decode_base64=function() return 'claims' end,
                 req={get_headers=function() return {} end}}
            package.loaded['cjson.safe']={decode=function() return {ouf_actor_type=actor} end}
        """)
        for actor, expected in [('SERVICE', 403), ('HUMAN', None)]:
            lua.globals().actor = actor
            for source in guard['functions']:
                result = lua.execute(source)()
                if result:
                    break
            self.assertEqual(result, expected)
        schema = Draft7Validator(plugins['request-validation']['body_schema'])
        body = dict(sourceId='s', canonicalType='t', publicationRef='p', practiceRef='1' * 8 + '-1111-1111-1111-' + '1' * 12)
        self.assertTrue(schema.is_valid(body))
        self.assertTrue(schema.is_valid(dict(body, pageSize=100, cursor='opaque')))
        self.assertTrue(schema.is_valid(dict(body, contract='ouf.published-data.v2', pageSize=50)))
        for invalid in [dict(contract='ouf.published-data.v3'), dict(contract=None), dict(extra=True), dict(pageSize=0), dict(pageSize=101), dict(cursor=[])]:
            self.assertFalse(schema.is_valid({**body, **invalid}))
