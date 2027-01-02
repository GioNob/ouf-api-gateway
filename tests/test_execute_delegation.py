import base64
import copy
import hashlib
import hmac
import json
import re
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from jsonschema import Draft7Validator, FormatChecker
from lupa.lua54 import LuaRuntime

from tests.release_bundle_fixture import development_upload_media_types
from tools.delegation_functions import function
from tools.analysis_batch_protocol import (
    Denied as StartDenied, START_DOMAIN, file_unit_plan_validator, sign_binding, verify_binding, verify_start,
)
from tools.materialize_apisix_execute_runtime import materialize
from tools.compile_config import compile_config
from tools.apply_installation_projection import apply_projection

ROOT=Path(__file__).resolve().parents[1]
KEY='ab'*32
INSTALL={'issuerUrl':'https://auth.test/realms/ouf','gatewayAudience':'gateway','mcpServiceIdentity':'workload'}

def cjson_text(raw):
    """cjson does not check UTF-8: the bytes reach the guards that refuse them."""
    return raw.decode('utf-8', 'surrogateescape') if isinstance(raw, bytes) else raw


def runtime():
    projection = json.loads((ROOT/'tests/fixtures/installation-projection-lab.json').read_text())
    projection['gateway']['managedUploadMediaTypes'] = development_upload_media_types()
    return apply_projection(compile_config(ROOT/'ouf-config'), projection)

def human():
    return dict(iss=INSTALL['issuerUrl'],aud='gateway',exp=1300,sub='human-a',tenant_id='tenant-a',acr='1',azp='chatgpt',scope='mcp.connect operations.status.read',ouf_actor_type='HUMAN')

def workload():
    return dict(iss=INSTALL['issuerUrl'],aud='gateway',exp=1300,sub='service',tenant_id='tenant-a',azp='workload',ouf_actor_type='SERVICE')

def envelope():
    return dict(GatewayBindingRef='capability://ouf.system.status',CapabilityID='ouf.system.status',Owner='mcp',OperationClass='READ',Arguments={},Identity=dict(ServicePrincipalID='chatgpt',PrincipalID='human-a',TenantID='tenant-a',ActorType='HUMAN',AuthenticationContextRef='1'),AuthorizationDecisionRef='bundle:6:ouf.system.status',CorrelationID='corr',IdempotencyKey='idem',AttemptID='11111111-1111-4111-8111-111111111111',RequestHash=hashlib.sha256(b'{}').hexdigest(),MaxResultBytes=262144)

class Denied(Exception): pass

def deny_python_attribute(obj, name, is_setting):
    raise AttributeError('Python attribute access is disabled in the Lua test harness')

class Engine:
    """Execute actual generated Lua; Python supplies ngx and crypto/OpenSSL equivalents.

    OIDC signature enforcement is covered separately by the APISIX container gate.
    """
    def __init__(self,claims,headers=None,body=None,now=1000,key=KEY,uri=''):
        self.lua=LuaRuntime(encoding=None,unpack_returned_tuples=True,
                            register_builtins=False,register_eval=False,
                            attribute_filter=deny_python_attribute)
        self.headers={k.lower().encode():v.encode() for k,v in (headers or {}).items()}
        self.response_body = b''
        raw=base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b'=')
        self.headers[b'authorization']=b'Bearer e30.'+raw+b'.test'
        self.body=json.dumps(body if body is not None else envelope()).encode()
        self.modules={}
        self.modules[b'resty.openssl.x509'] = self.lua.eval(
            b'({new=function() return {get_subject_alt_name=function() return nil end} end})')
        self.modules[b'apisix.core'] = self.lua.table_from({
            b'request': self.lua.table_from({b'get_body': lambda limit: self.body if len(self.body) <= limit else None})
        })
        is_array = self.lua.eval(b'function(v, mt) return getmetatable(v) == mt end')
        def primitive(v):
            if isinstance(v,bytes): return v.decode('utf-8', 'surrogateescape')
            if hasattr(v,'items') and is_array(v, array_mt):
                return [primitive(v[i]) for i in range(1, len(v)+1)]
            if hasattr(v,'items'): return {primitive(k):primitive(val) for k,val in v.items()}
            return v
        array_mt = self.lua.table()
        setmetatable = self.lua.globals()[b'setmetatable']
        def lua_value(v):
            if isinstance(v,str):return v.encode('utf-8', 'surrogateescape')
            if isinstance(v,dict):return self.lua.table_from({lua_value(k):lua_value(val) for k,val in v.items()})
            if isinstance(v,list):return setmetatable(self.lua.table_from([lua_value(val) for val in v]), array_mt)
            return v
        cjson = self.lua.table_from({b'encode':lambda v:json.dumps(primitive(v),separators=(',',':')).encode(),b'decode':lambda v:lua_value(json.loads(cjson_text(v))),b'array_mt':array_mt})
        cjson[b'decode_invalid_numbers'] = lambda enabled: None
        cjson[b'new'] = lambda: cjson
        cjson[b'decode_array_with_array_mt'] = lambda enabled: None
        self.modules[b'cjson.safe'] = cjson
        def new(key,algorithm):
            return self.lua.table_from({b'final':lambda _,data:hmac.new(key,data,hashlib.sha256).digest()})
        self.modules[b'resty.openssl.hmac']=self.lua.table_from({b'new':new})
        self.modules[b'resty.openssl.digest']=self.lua.table_from({b'new':lambda _:self.lua.table_from({b'final':lambda _,data:hashlib.sha256(data).digest()})})
        self.modules[b'resty.string']=self.lua.table_from({b'to_hex':lambda data:data.hex().encode()})
        self.modules[b'bit']=self.lua.eval(b'{bor=function(a,b) return a|b end,bxor=function(a,b) return a~b end}')
        self.lua.globals()[b'require']=lambda name:self.modules[name]
        self.lua.execute(b'os.getenv=function(name) return TEST_KEY end')
        self.lua.globals()[b'TEST_KEY']=key.encode() if key else None
        def denied(code):
            error = Denied(code)
            error.response_body = self.response_body
            error.response_content_type = ngx[b'header'][b'content_type']
            error.response_status = ngx[b'status']
            raise error
        def set_header(name,value): self.headers[name.lower()]=value
        def clear_header(name): self.headers.pop(name.lower(),None)
        self.lua.globals()[b'ngx']=self.lua.table_from({b'exit':denied,b'time':lambda:now,b'sleep':lambda seconds:None,b'encode_base64':base64.b64encode,b'decode_base64':lambda v:base64.b64decode(v),b'var':self.lua.table_from({b'http_authorization':self.headers[b'authorization'],b'uri':uri.encode()}),b'req':self.lua.table_from({b'get_headers':lambda *args:self.lua.table_from(self.headers),b'set_header':set_header,b'clear_header':clear_header,b'read_body':lambda:None,b'get_body_data':lambda:self.body,b'set_body_data':lambda v:setattr(self,'body',v)})})
        ngx = self.lua.globals()[b'ngx']
        ngx[b'header'] = self.lua.table()
        ngx[b'say'] = lambda value: setattr(self, 'response_body', value + b'\n')
        def re_find(value, pattern, options):
            flags = re.DOTALL if b's' in options else 0
            # Python str patterns already use Unicode properties (PCRE *UCP).
            expression = pattern.decode().removeprefix('(*UCP)').replace(r'\z', r'\Z')
            try:
                match = re.search(expression, value.decode(), flags)
            except UnicodeDecodeError:
                if b'u' in options:
                    return None, None, b'invalid UTF-8'
                raise
            return (match.start() + 1, match.end()) if match else None
        ngx[b're'] = self.lua.table_from({b'find': re_find})
    def run(self,kind): self.lua.execute(function(kind,INSTALL,'TEST_KEY').encode())(None,None)

def test_lua_harness_blocks_python_builtins_eval_and_callback_introspection():
    engine=Engine(human())
    assert engine.lua.eval(b'python.builtins == nil and python.eval == nil')
    for expression in [b'ngx.time.__class__', b'ngx.time.__globals__']:
        with pytest.raises(AttributeError):
            engine.lua.eval(expression)

def proof(claims=None):
    engine=Engine(claims or human());engine.run('issue_delegation')
    return engine.headers[b'x-ouf-delegation'].decode()

def execute(proof_value=None,body=None,claims=None,**kwargs):
    e=body if body is not None else envelope()
    headers={'X-OUF-Delegation':proof_value or proof(),'X-Correlation-ID':e['CorrelationID'],'Idempotency-Key':e['IdempotencyKey'],'X-Tool-Attempt-ID':e['AttemptID'],'X-OUF-Principal-ID':'forged','Cookie':'secret'}
    engine=Engine(claims or workload(),headers,e,**kwargs);engine.run('execute_status');return engine

def test_signed_context_roundtrip_and_owner_headers():
    e=execute()
    assert e.body==b'{}'
    assert e.headers[b'x-ouf-principal-id']==b'human-a'
    assert e.headers[b'x-ouf-service-principal']==b'workload'
    assert e.headers[b'x-ouf-granted-scopes']==b'mcp.connect operations.status.read'
    assert all(k not in e.headers for k in [b'authorization',b'cookie',b'x-ouf-delegation'])

def test_roles_come_from_iam_and_survive_signed_delegation():
    claims=human();claims['externalRoleRefs']=['ouf:viewer','ouf:reader']
    ingress=Engine(claims,{'X-OUF-External-Role-Refs':'ouf:admin'})
    ingress.run('issue_delegation')
    assert ingress.headers[b'x-ouf-external-role-refs']==b'ouf:reader ouf:viewer'
    signed=ingress.headers[b'x-ouf-delegation'].decode()
    owner=execute(signed)
    assert owner.headers[b'x-ouf-external-role-refs']==b'ouf:reader ouf:viewer'
    payload,signature=signed.split('.')
    content=json.loads(base64.urlsafe_b64decode(payload+'='*(-len(payload)%4)))
    content['roles']='ouf:admin'
    forged=base64.urlsafe_b64encode(json.dumps(content).encode()).decode().rstrip('=')+'.'+signature
    with pytest.raises(Denied): execute(forged)

def test_missing_roles_clear_forged_header_and_do_not_gain_authority():
    ingress=Engine(human(),{'X-OUF-External-Role-Refs':'ouf:admin'})
    ingress.run('issue_delegation')
    assert b'x-ouf-external-role-refs' not in ingress.headers
    body=envelope()
    headers={'X-OUF-Delegation':proof(),'X-OUF-External-Role-Refs':'ouf:admin',
             'X-Correlation-ID':'corr','Idempotency-Key':'idem','X-Tool-Attempt-ID':body['AttemptID']}
    owner=Engine(workload(),headers,body);owner.run('execute_status')
    assert b'x-ouf-external-role-refs' not in owner.headers

@pytest.mark.parametrize('roles',['ouf:admin',{'admin':'yes'},['a','a'],['bad role'],['a\nadmin'],['x'*129],list(map(str,range(33)))])
def test_malformed_role_claim_rejected(roles):
    claims=human();claims['externalRoleRefs']=roles
    with pytest.raises(Denied):Engine(claims).run('issue_delegation')

@pytest.mark.parametrize('kind',['signature','tenant','principal','client','actor','acr','workload','scope','audience','issuer','expired','future','key'])
def test_invalid_context_never_reaches_owner(kind):
    p=proof();body=envelope();claims=workload();kwargs={}
    if kind=='signature': p=p[:-2]+('aa' if p[-2:]!='aa' else 'bb')
    elif kind in ['tenant','principal','client','actor','acr']:
        field={'tenant':'TenantID','principal':'PrincipalID','client':'ServicePrincipalID','actor':'ActorType','acr':'AuthenticationContextRef'}[kind];body['Identity'][field]='forged'
    elif kind=='workload': claims['azp']='other'
    elif kind=='scope': c=human();c['scope']='mcp.connect';p=proof(c)
    elif kind=='audience': claims['aud']='wrong'
    elif kind=='issuer': claims['iss']='https://wrong'
    elif kind=='expired': kwargs['now']=1061
    elif kind=='future': kwargs['now']=999
    elif kind=='key': kwargs['key']='cd'*32
    with pytest.raises(Denied): execute(p,body,claims,**kwargs)

def test_missing_signing_key_and_missing_human_claim_fail_closed():
    with pytest.raises(Denied): Engine(human(),key=None).run('issue_delegation')
    c=human();del c['tenant_id']
    with pytest.raises(Denied): Engine(c).run('issue_delegation')

def test_closed_materialization_and_schema():
    result=materialize(runtime(),'$ENV://OIDC_SECRET','DELEGATION_KEY')
    r=next(r for r in result['routes'] if r['uri'].endswith('/execute'))
    schema=r['plugins']['request-validation']['body_schema']
    validator=Draft7Validator(schema,format_checker=FormatChecker())
    validator.validate(envelope())
    for key,value in [('Arguments',{'url':'https://attacker'}),('CapabilityID','other'),('Identity',{'PrincipalID':'forged'})]:
        e=envelope();e[key]=value;assert list(validator.iter_errors(e))
    assert r['upstream']['retries']==0
    assert r['plugins']['openid-connect']['ssl_verify'] is True
    assert 'required_scopes' not in r['plugins']['openid-connect']
    assert KEY not in json.dumps(result)
    for field in ['serviceIdentity','serviceIdentityRef']:
        rtime=runtime();m=next(r for r in rtime['routes'] if r['uri'].endswith('/execute'))
        if field=='serviceIdentity':
            m['x-ouf-mediation'][field]='wrong'
            with pytest.raises(ValueError):materialize(rtime,'$ENV://OIDC','KEY')

@pytest.mark.parametrize('field',['CorrelationID','IdempotencyKey','AttemptID'])
def test_governance_headers_must_match_admission_envelope(field):
    body=envelope()
    headers={'X-OUF-Delegation':proof(),'X-Correlation-ID':'corr','Idempotency-Key':'idem','X-Tool-Attempt-ID':body['AttemptID']}
    body[field]='different'
    with pytest.raises(Denied) as denied:Engine(workload(),headers,body).run('execute_status')
    assert denied.value.args==(409,)

@pytest.mark.parametrize('value',[None,'malformed','one.two.three'])
def test_missing_or_malformed_delegation_rejected(value):
    headers={} if value is None else {'X-OUF-Delegation':value}
    with pytest.raises(Denied) as denied:Engine(workload(),headers).run('execute_status')
    assert denied.value.args==(403,)


@pytest.mark.parametrize('unit', [None, 'collection:0', 'table:0', 'sheet:3'], ids=['legacy', 'api', 'csv', 'xlsx'])
def test_analysis_start_is_opt_in_and_only_a_human_batch_plan_gets_a_proof(unit):
    resolved = runtime()
    installation = resolved['x-ouf-installation']
    baseline = materialize(resolved, '$ENV://OIDC', 'DELEGATION_KEY')
    enabled = materialize(resolved, '$ENV://OIDC', 'DELEGATION_KEY', analysis_start_key_env='START_KEY')
    before, = (row for row in baseline['routes'] if row['uri'] == '/mcp')
    ingress, = (row for row in enabled['routes'] if row['uri'] == '/mcp')
    access = ingress['plugins']['serverless-post-function']['functions']
    assert access[:2] + access[3:] == before['plugins']['serverless-post-function']['functions']
    hook = access[2].encode()
    strip = ingress['plugins']['serverless-pre-function']['functions'][-1].encode()
    claims = dict(human(), iss=installation['issuerUrl'], aud=installation['gatewayAudience'], auth_time=977)
    plan = dict(mode='BATCH_V1', commandKey=str(uuid4()))
    profile, digest = str(uuid4()), hashlib.sha256(b'profile').hexdigest()
    if unit is not None:
        plan['unitProfileRef'] = dict(profileId=profile, profileVersion=1, unitRef=unit,
                                      schemaHash='sha256:' + digest)
    if unit != 'collection:0':
        plan.update(assetId=str(uuid4()), profileId=profile, schemaHash=digest)
    header = b'x-ouf-analysis-batch-start'

    for name, arguments in [('source.analysis.plan', {**plan, 'mode': 'INTERACTIVE'}), ('source.analysis.read', plan)]:
        engine = Engine(claims, {header.decode(): 'forged'},
                        dict(method='tools/call', params=dict(name=name, arguments=arguments)))
        engine.lua.execute(strip)(None, None)
        engine.lua.execute(hook)(None, None)
        assert header not in engine.headers

    rpc = dict(method='tools/call', params=dict(name='source.analysis.plan', arguments=plan))
    engine = Engine(claims, body=rpc)
    engine.lua.execute(hook)(None, None)
    settings = SimpleNamespace(start_key=KEY.encode(), installation=installation['installationId'],
                               issuer=claims['iss'], audience=claims['aud'], workload=installation['mcpServiceIdentity'])
    result = verify_start(engine.headers[header].decode(), settings, 1_000_000)
    assert result['plan'] == plan
    assert result['subject'] == claims['sub']
    assert result['authTime'] == claims['auth_time']
    assert result['exp'] == 1060
    if unit == 'collection:0':
        ref = plan['unitProfileRef']
        for invalid_plan in (
            dict(plan, assetId=str(uuid4())),
            dict(plan, unitProfileRef=dict(ref, unitRef='other:0')),
            dict(plan, unitProfileRef=dict(ref, unitRef='sheet:0')),
            dict(plan, unitProfileRef=dict(ref, unitRef='collection:1')),
            dict(plan, unitProfileRef=dict(ref, profileVersion=0)),
            dict(plan, unitProfileRef=dict(ref, schemaHash=digest)),
        ):
            invalid_rpc = dict(method='tools/call', params=dict(name='source.analysis.plan', arguments=invalid_plan))
            malformed = Engine(claims, body=invalid_rpc)
            with pytest.raises(Denied) as denied:
                malformed.lua.execute(hook)(None, None)
            assert denied.value.args == (400,)
            assert header not in malformed.headers
    if unit is None:
        extra = Engine(claims, body=dict(method='tools/call', params=dict(
            name='source.analysis.plan', arguments=dict(plan, descriptions={'0': 'Address'}))))
        with pytest.raises(Denied) as denied:
            extra.lua.execute(hook)(None, None)
        assert denied.value.args == (400,)
    service = Engine(dict(claims, ouf_actor_type='SERVICE'), body=rpc)
    with pytest.raises(Denied) as denied:
        service.lua.execute(hook)(None, None)
    assert denied.value.args == (403,)
    for invalid in (None, '977', 1001):
        unavailable = Engine(dict(claims, auth_time=invalid), body=rpc)
        with pytest.raises(Denied) as denied:
            unavailable.lua.execute(hook)(None, None)
        assert denied.value.args == (403,)


def test_file_unit_analysis_start_validates_metadata_without_growing_the_proof():
    resolved = runtime()
    installation = resolved['x-ouf-installation']
    enabled = materialize(resolved, '$ENV://OIDC', 'DELEGATION_KEY', analysis_start_key_env='START_KEY')
    ingress, = (row for row in enabled['routes'] if row['uri'] == '/mcp')
    hook = ingress['plugins']['serverless-post-function']['functions'][2].encode()
    claims = dict(human(), iss=installation['issuerUrl'], aud=installation['gatewayAudience'], auth_time=977)
    settings = SimpleNamespace(start_key=KEY.encode(), installation=installation['installationId'],
                               issuer=claims['iss'], audience=claims['aud'], workload=installation['mcpServiceIdentity'])
    profile, digest = str(uuid4()), hashlib.sha256(b'profile').hexdigest()
    ref = dict(unitRef='sheet:3', profileId=profile, profileVersion=1, schemaHash='sha256:' + digest)
    plan = dict(mode='BATCH_V1', commandKey=str(uuid4()), assetId=str(uuid4()), profileId=profile,
                schemaHash=digest, unitProfileRef=ref)
    header = b'x-ouf-analysis-batch-start'
    validator = file_unit_plan_validator()
    validator.check_schema(validator.schema)

    def request(arguments):
        rpc = dict(method='tools/call', params=dict(name='source.analysis.plan', arguments=arguments))
        return Engine(claims, body=rpc)

    engine = request(plan)
    engine.lua.execute(hook)(None, None)
    proof = engine.headers[header].decode()
    payload = verify_binding(proof, settings.start_key, START_DOMAIN, 'ANALYSIS_START_PROOF_DENIED')

    small_metadata = dict(descriptions={'0': 'Citt\u00e0\n' * 83, '1023': ''}, rowClass='urn:test:Row')
    signed_plan = dict(plan, **small_metadata)
    signed = sign_binding(settings.start_key, START_DOMAIN, dict(payload, plan=signed_plan))
    assert verify_start(signed, settings, 1_000_000)['plan'] == signed_plan

    for metadata in (small_metadata, dict(descriptions={}),
                     dict(descriptions={str(i): 'x' * 500 for i in range(1024)}, rowClass='\u00e9' * 500)):
        arguments = dict(plan, **metadata)
        assert validator.is_valid(arguments)
        engine = request(arguments)
        original_body = engine.body
        engine.lua.execute(hook)(None, None)
        assert engine.body == original_body
        assert verify_start(engine.headers[header].decode(), settings, 1_000_000)['plan'] == plan

    for unit in ('sheet:0', 'sheet:9999'):
        selected = dict(plan, unitProfileRef=dict(ref, unitRef=unit))
        engine = request(selected)
        engine.lua.execute(hook)(None, None)
        assert verify_start(engine.headers[header].decode(), settings, 1_000_000)['plan'] == selected

    for unit in ('table:0', 'sheet:3'):
        compact = dict(mode='BATCH_V1', commandKey=plan['commandKey'], tableDiscoveryVersion=1,
                       assetId=plan['assetId'], unitProfileRef=dict(ref, unitRef=unit))
        for selected in (compact, dict(compact, profileId=profile), dict(compact, schemaHash=digest),
                         dict(compact, profileId=profile, schemaHash=digest)):
            assert validator.is_valid(selected)
            engine = request(selected)
            original_body = engine.body
            engine.lua.execute(hook)(None, None)
            assert engine.body == original_body
            assert verify_start(engine.headers[header].decode(), settings, 1_000_000)['plan'] == selected

        for invalid in (
            {k: v for k, v in compact.items() if k != 'assetId'},
            dict(compact, assetId='invalid'),
            dict(compact, extra=True),
            dict(compact, unitProfileRef=dict(compact['unitProfileRef'], extra=True)),
            dict(compact, profileId=str(uuid4())),
            dict(compact, schemaHash='f' * 64),
            dict(compact, unitProfileRef=dict(compact['unitProfileRef'], schemaHash='f' * 64)),
            dict(compact, tableDiscoveryVersion=2),
            dict(compact, tableDiscoveryVersion='1'),
            dict(compact, tableDiscoveryVersion=True),
            dict(compact, unitProfileRef=dict(ref, unitRef='collection:0')),
            dict(plan, tableDiscoveryVersion=2),
        ):
            malformed = request(invalid)
            with pytest.raises(Denied) as denied:
                malformed.lua.execute(hook)(None, None)
            assert denied.value.args == (400,)
            assert header not in malformed.headers
            signed = sign_binding(settings.start_key, START_DOMAIN, dict(payload, plan=invalid))
            with pytest.raises(StartDenied) as rejected:
                verify_start(signed, settings, 1_000_000)
            assert (rejected.value.status, rejected.value.code) == (403, 'ANALYSIS_START_PROOF_DENIED')

    for invalid in (
        dict(plan, extra=True),
        dict(plan, assetId='invalid'),
        dict(plan, commandKey='11111111-1111-1111-8111-111111111111'),
        dict(plan, profileId=str(uuid4())),
        dict(plan, schemaHash='f' * 64),
        dict(plan, unitProfileRef=dict(ref, profileVersion=2**31)),
        dict(plan, unitProfileRef=dict(ref, schemaHash='sha256:' + 'f' * 63)),
        dict(plan, unitProfileRef=dict(ref, unitRef='table:1')),
        dict(plan, unitProfileRef=dict(ref, unitRef='sheet:10000')),
        dict(plan, unitProfileRef=dict(ref, unitRef='sheet:03')),
        dict(plan, unitProfileRef=dict(ref, unitRef='sheet:3\n')),
        dict(plan, unitProfileRef=dict(ref, unitRef='layer:0')),
        {k: v for k, v in plan.items() if k != 'assetId'},
        dict(plan, descriptions=[]),
        dict(plan, descriptions={'0': 7}),
        dict(plan, descriptions={'00': 'Address'}),
        dict(plan, descriptions={'1024': 'Address'}),
        dict(plan, descriptions={'0': '\u00e9' * 501}),
        dict(plan, descriptions={str(i): 'x' for i in range(1025)}),
        dict(plan, rowClass=['Row']),
        dict(plan, rowClass='x' * 501),
    ):
        malformed = request(invalid)
        with pytest.raises(Denied) as denied:
            malformed.lua.execute(hook)(None, None)
        assert denied.value.args == (400,)
        assert header not in malformed.headers
        assert validator.is_valid(invalid) == (invalid['profileId'] != profile or invalid['schemaHash'] != digest)
        signed = sign_binding(settings.start_key, START_DOMAIN, dict(payload, plan=invalid))
        with pytest.raises(StartDenied) as rejected:
            verify_start(signed, settings, 1_000_000)
        assert (rejected.value.status, rejected.value.code) == (403, 'ANALYSIS_START_PROOF_DENIED')
