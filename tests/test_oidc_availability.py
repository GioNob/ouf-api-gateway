import json

import pytest
from lupa.lua51 import LuaRuntime

from tools.oidc_availability import oidc_options
from tools.gateway_release_bundle import generate


def test_all_release_bearers(tmp_path):
    generate(tmp_path, '1' * 40, '.github/workflows/ci.yml', '33',
             include_source_api=True, include_schema_change=True, include_handoff_outcome_read=True,
             include_analysis_batch_start=True, include_row_model_v2=True, include_row_model_exchange=True,
             csv_local_key=True, csv_reader_proofs=True, publishedData=True, codelist_v2=True,
             codelist_v3=True, column_meaning=True, csv_meaning_review=True, codelist_doubts=True,
             lot_bulk=True, csv_version=True, open_data=True)
    resources = json.loads((tmp_path / 'bundle.json').read_bytes())['resources']
    guarded = {r['id']: r['body']['plugins']['openid-connect'] for r in resources
               if r['kind'] == 'routes' and 'openid-connect' in r['body']['plugins']}
    assert {'public-mcp-endpoint', 'r2b-publication-resolution', 'semantic-human-terms'} <= guarded.keys()
    for name, oidc in guarded.items():
        assert oidc.get('jwk_expires_in') == 900, name
        assert oidc['_meta']['pre_function'].startswith('return function')


@pytest.fixture
def iam():
    return worker()


def worker(*, directory=None):
    lua = LuaRuntime()
    g = lua.globals()
    g.guard = lua.execute(oidc_options()['_meta']['pre_function'])
    lua.execute("""
        now, calls, status, material = 0, 0, 200, 'first'
        local function dictionary()
            local values = {}
            return {
                safe_set=function(_, k, v, ttl)
                    assert(ttl > 0)
                    if cache_full and k:match(':pause$') then return false end
                    values[k] = {value=v, expires=now+ttl}
                    return true
                end,
                get=function(_, k)
                    local row = values[k]
                    if row and row.expires > now then return row.value end
                end,
                safe_add=function(self,k,v,ttl)
                    if self:get(k) then return false end
                    return self:safe_set(k,v,ttl)
                end,
                delete=function(_,k) values[k]=nil end
            }
        end
        local identity = function(x) return x end
        package.loaded['cjson.safe'] = {encode=identity, decode=identity}
        package.loaded['resty.jwt'] = {load_jwt=function(_, kid)
            return {valid=true, header={kid=kid}, payload={}}
        end}
        package.loaded['resty.http'] = {new=function() return {
            set_timeout=function() end,
            parse_uri=function(_,url) return {'https','iam',443,url:sub(12)} end,
            connect=function(_,opts) assert(opts.ssl_verify and opts.host=='iam') return true end,
            close=function() end,
            request=function(_,opts)
                local url='https://iam'..opts.path
                calls = calls + 1
                if url == failed then
                    if status == 0 then return nil, 'timeout' end
                    return {status=status, headers={['Retry-After']=delay or 'bad'}}
                end
                if url == 'https://iam/doc' then
                    return {status=200,read_body=function() return {issuer='iam',jwks_uri='https://iam/keys'} end}
                end
                assert(url == 'https://iam/keys')
                return {status=200,read_body=function() return {keys={{kid=published or 'one',kty='RSA',n=material,e='AQAB'}}} end}
            end
        } end}
        local oidc = {discovery='https://iam/doc',jwk_expires_in=900,client_id='gw'}
        local ctx = {matched_route={value={plugins={['openid-connect']=oidc}}}}
        ngx = {shared={jwks=dictionary(),discovery=dictionary()}, now=function() return now end,
               exit=identity,sleep=function() if waiting then waiting() end end,req={get_headers=function() return {Authorization=auth} end}}
        local disk = {}
        local open_file, move_file = io.open, os.rename
        function use_disk() io.open, os.rename = open_file, move_file end
        log_errors = 0
        ngx.log = function() log_errors = log_errors + 1 end
        ngx.md5 = function(url) return url:gsub('%W','') end
        function restart()
            ngx.shared = {jwks=dictionary(), discovery=dictionary()}
        end
        io.open = function(path,mode)
            if mode == 'rb' and not disk[path] then return nil, 'missing', 2 end
            return {read=function() return disk[path] end,
                    write=function(_,bytes) disk[path]=bytes return true end,
                    close=function() return true end}
        end
        os.rename = function(src,dst) disk[dst],disk[src]=disk[src],nil return true end
        function probe(kid)
            ngx.header = {['WWW-Authenticate']='old'}
            auth = kid and 'Bearer '..kid
            local code = guard(oidc,ctx)
            if code == 503 then
                assert(ngx.header['Retry-After'] and not ngx.header['WWW-Authenticate'])
            end
            if code == 401 then assert(ngx.header['WWW-Authenticate']:find('^Bearer realm=')) end
            return code
        end
    """)
    if directory is not None:
        g.os.getenv = {'OUF_OIDC_WAIT_DIR': directory.as_posix()}.get
        g.use_disk()
    return g


@pytest.mark.parametrize('status', [0, 408, 425, 429, *range(500, 600)])
@pytest.mark.parametrize('endpoint', ['doc', 'keys'])
def test_cold_failure_and_recovery(iam, status, endpoint):
    iam.failed, iam.status = 'https://iam/' + endpoint, status
    assert iam.probe(None) is None and iam.calls == 0  # native 401
    assert iam.probe('one') == (503 if status in (0, 408) else status)
    assert iam.ngx.header['Retry-After'] == '5'
    iam.now = 4 * 3600
    assert iam.probe('one') == (503 if status in (0, 408) else status)
    iam.failed = None
    assert iam.probe('one') is None  # proceed to native verification


@pytest.mark.parametrize('status', [408, 425, 429, 500, 502, 503, 504])
@pytest.mark.parametrize('endpoint', ['doc', 'keys'])
def test_owner_delay(iam, status, endpoint):
    iam.failed, iam.status, iam.delay = 'https://iam/' + endpoint, status, '137'
    assert iam.probe('one') == (503 if status == 408 else status)
    assert iam.ngx.header['Retry-After'] == '137'
    assert not iam.ngx.header['WWW-Authenticate']


def test_owner_date(iam):
    iam.failed, iam.status, iam.delay = 'https://iam/doc', 429, 'Thu, 01 Jan 1970 02:16:40 GMT'
    iam.ngx.time, iam.ngx.parse_http_time = lambda: 1000, lambda value: 8200
    assert iam.probe('one') == 429
    assert iam.ngx.header['Retry-After'] == '7200'


def test_deadline_and_rotation(iam):
    assert iam.probe('one') is None
    iam.failed, iam.status = 'https://iam/keys', 503
    iam.now = 870
    assert iam.probe('one') is None and iam.calls == 4
    iam.now = 899
    assert iam.probe('one') is None and iam.calls == 4
    iam.now = 900
    assert iam.probe('one') == 503
    iam.failed, iam.material = None, 'second'
    keys = iam.ngx.shared.jwks
    uri = 'https://iam/keys'
    keys.safe_set(keys, uri + '#one', 'old PEM', 86400)
    assert iam.probe('one') is None
    assert keys.get(keys, uri + '#one') is None
    assert keys.get(keys, uri)['keys'][1].n == 'second'


def test_unknown_kids_share_one_refresh(iam):
    assert iam.probe('one') is None
    iam.failed, iam.status = 'https://iam/keys', 429
    assert iam.probe('0') == 429  # Only this request actually called IAM.
    for i in range(1, 5000):
        assert iam.probe(str(i)) == 503
    assert iam.calls == 4 and iam.probe('one') is None
    iam.now, iam.failed = 30, None
    assert iam.probe('absent') == 401 and iam.calls == 6
    iam.now, iam.published = 60, 'two'
    assert iam.probe('two') is None and iam.probe('one') == 401
    assert iam.calls == 8


def test_inflight_refresh_does_not_block_known_key(iam):
    assert iam.probe('one') is None
    keys = iam.ngx.shared.jwks
    gate = 'ouf:oidc:1:https://iam/doc:refresh'
    keys.safe_add(keys, gate, 0, 15)
    assert iam.probe('new') == 503
    assert iam.probe('one') is None and iam.calls == 2
    iam.now, iam.published = 15, 'new'
    assert iam.probe('new') is None and iam.calls == 4


def test_first_requests_together_wait_for_the_one_that_asks(iam):
    keys = iam.ngx.shared.jwks
    gate = 'ouf:oidc:1:https://iam/doc:refresh'
    keys.safe_add(keys, gate, 0, 15)
    assert iam.probe('one') == 503 and iam.calls == 0  # nobody answers within the wait

    def answered():
        iam.waiting = None
        keys.delete(keys, gate)
        assert iam.probe('one') is None
    iam.waiting = answered
    assert iam.probe('one') is None and iam.calls == 2


@pytest.mark.parametrize('endpoint', ['doc', 'keys'])
@pytest.mark.parametrize('cache_full', [False, True])
def test_shared_deadline(iam, endpoint, cache_full):
    iam.cache_full = cache_full
    keys = iam.ngx.shared.jwks
    gate = 'ouf:oidc:1:https://iam/doc:refresh'
    keys.safe_add(keys, gate, 0, 15)
    iam.failed, iam.status, iam.delay = 'https://iam/' + endpoint, 503, '137'

    def first():
        iam.waiting = None
        keys.delete(keys, gate)
        assert iam.probe('one') == 503
        iam.now = 1.25

    iam.waiting = first
    assert iam.probe('one') == 503 and iam.ngx.header['Retry-After'] == '136'
    assert iam.log_errors == int(cache_full)
    calls = iam.calls
    iam.failed, iam.now = None, 100
    assert iam.probe('two') == 503 and iam.ngx.header['Retry-After'] == '37'
    assert iam.calls == calls
    iam.restart()
    iam.now = 136.5
    assert iam.probe('one') == 503 and iam.ngx.header['Retry-After'] == '1'
    assert iam.calls == calls
    iam.now = 137
    assert iam.probe('one') is None and iam.calls == calls + 2


def test_early_failure_never_renews_a_key(iam):
    assert iam.probe('one') is None
    iam.now, iam.failed, iam.status, iam.delay = 870, 'https://iam/keys', 429, '18000'
    assert iam.probe('one') is None
    iam.failed, iam.now = None, 899
    assert iam.probe('one') is None
    assert iam.probe('two') == 429 and iam.ngx.header['Retry-After'] == '17971'
    iam.now = 900
    assert iam.probe('one') == 429 and iam.calls == 4
    iam.restart()
    iam.now = 870 + 4 * 3600
    assert iam.probe('one') == 429 and iam.ngx.header['Retry-After'] == '3600'
    iam.now += 3600
    assert iam.probe('one') is None and iam.calls == 6


def test_new_worker_restores_only_the_deadline(tmp_path):
    first = worker(directory=tmp_path)
    first.failed, first.status, first.delay = 'https://iam/doc', 408, '2764800'
    assert first.probe('one') == 503 and first.ngx.header['Retry-After'] == '2678400'
    path, = tmp_path.iterdir()
    assert path.read_bytes() == b'408 2678400000'
    second = worker(directory=tmp_path)
    second.now = 30 * 86400
    assert second.probe('one') == 503 and second.ngx.header['Retry-After'] == '86400'
    assert second.calls == 0
    second.now += 86400
    assert second.probe('one') is None and second.calls == 2
    path.write_bytes(b'broken')
    third = worker(directory=tmp_path)
    assert third.probe('one') == 503 and third.calls == 0 and third.log_errors == 1


def test_installation_ttl(monkeypatch):
    monkeypatch.setenv('OUF_OIDC_JWK_TTL_SECONDS', '120')
    assert oidc_options()['jwk_expires_in'] == 120
    monkeypatch.setenv('OUF_OIDC_JWK_TTL_SECONDS', '0')
    with pytest.raises(ValueError):
        oidc_options()
