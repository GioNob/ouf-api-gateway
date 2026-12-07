import base64
import hashlib
import hmac
import json
import sys
import pytest
from jsonschema import Draft202012Validator, FormatChecker

from tests.test_execute_delegation import Engine, Denied, human, workload, envelope, proof, runtime, INSTALL, KEY
from tools.delegation_functions import function
from tools.managed_discovery_functions import owner_function
from tools.materialize_managed_file_mcp import materialize
from ops.apisix.deploy_managed_file_mcp import anonymous_probe, select
from ops.apisix.deploy_internal_m2m_routes import apply
from ops.apisix import deploy_managed_file_mcp

PROFILE='ouf.managed-source.file.profile'
PREVIEW='ouf.managed-source.preview'
CREATE='ouf.managed-source.onboarding.create'
UPLOAD='ouf.managed-source.file.upload'
ISSUE='ouf.managed-source.file.handoff-issue'
ASSET='00000000-0000-4000-8000-000000000001'
OTHER='00000000-0000-4000-8000-000000000002'

def request(mode='profile'):
    cap={'profile':PROFILE,'preview':PREVIEW,'create':CREATE,'handoff':UPLOAD,'handoff-issue':ISSUE}.get(mode,PROFILE)
    args={'assetId':ASSET}
    if mode=='preview':args['profileId']=OTHER
    if mode=='handoff':args={'handoffId':ASSET}
    if mode=='handoff-issue':args={'commandKey':ASSET}
    if mode=='create':args.update(profileId=OTHER,sourceId='cinema',name='Cinema',owner='Comune',targetClassIri='https://example.org/Cinema',semanticRefs=['core@1'],sourceObjectKeyFields=[],fields=[{'fieldName':'cinema','extractionDecision':'INCLUDE','dataAccessLabel':'OPEN','targetPropertyIri':'https://example.org/name'}])
    e=envelope()
    if mode=='handoff-issue':e['IdempotencyKey']=ASSET
    e.update(CapabilityID=cap,GatewayBindingRef='capability://'+cap,Owner='onboarding',
             OperationClass='READ' if mode=='preview' else 'COMMAND',Arguments=args)
    return e

def execute(mode='profile',body=None,delegation=None,uri=None):
    e=request(mode) if body is None else body
    proof_value=delegation or proof(dict(human(),scope='mcp.connect '+e['CapabilityID']))
    headers={'X-OUF-Delegation':proof_value,'X-Correlation-ID':e['CorrelationID'],
             'Idempotency-Key':e['IdempotencyKey'],'X-Tool-Attempt-ID':e['AttemptID'],
             'X-OUF-Managed-File-Receipt':'forged','Authorization':'Bearer forged'}
    engine=Engine(workload(),headers,e,uri=uri or '/internal/capabilities/v1/execute/managed.file/'+mode)
    engine.modules[b'resty.openssl.digest']=engine.lua.table_from({b'new':lambda algorithm:engine.lua.table_from({b'final':lambda _,data:hashlib.sha256(data).digest()})})
    engine.modules[b'resty.string']=engine.lua.table_from({b'to_hex':lambda data:data.hex().encode()})
    source = (owner_function('execute_managed_file_retained', INSTALL, 'TEST_KEY', 'OWNER_KEY')
              if mode in ('handoff', 'review-read') else function(
                  'execute_managed_file', INSTALL, 'TEST_KEY', 'OWNER_KEY', spatial_review=mode == 'review-prepare'))
    engine.lua.execute(source.encode())(None,None)
    return engine

def test_signed_managed_file_receipt_is_domain_and_owner_bound():
    engine=execute()
    encoded,sig=engine.headers[b'x-ouf-managed-file-receipt'].split(b'.')
    pad=lambda s:s+b'='*((4-len(s)%4)%4)
    assert hmac.compare_digest(base64.urlsafe_b64decode(pad(sig)),hmac.new(KEY.encode(),b'ouf-managed-file-owner-v1.'+encoded,hashlib.sha256).digest())
    payload=json.loads(base64.urlsafe_b64decode(pad(encoded)))
    assert payload['purpose']=='managed-file-owner'
    assert payload['path']=='/api/internal/v1/onboarding/managed-file-mcp/profile'
    assert payload['capability']==PROFILE and payload['subject']=='human-a'
    assert payload['bodyHash']==hashlib.sha256(engine.body).hexdigest()
    assert b'authorization' not in engine.headers and b'x-ouf-delegation' not in engine.headers

def test_managed_file_lua_embeds_owner_key_environment_name():
    source = function('execute_managed_file', INSTALL, 'TEST_KEY', 'OWNER_KEY')
    assert 'local OWNER_KEY_ENV = "OWNER_KEY"' in source
    with pytest.raises(ValueError, match='owner receipt key environment required'):
        function('execute_managed_file', INSTALL, 'TEST_KEY')

def test_proxy_rewrite_uri_keeps_exact_delegation_binding():
    engine=execute(uri='/api/internal/v1/onboarding/managed-file-mcp/profile')
    assert b'x-ouf-managed-file-receipt' in engine.headers
    with pytest.raises(Denied):
        execute(uri='/api/internal/v1/onboarding/managed-file-mcp/delete')

def test_create_receipt_is_bound_to_draft_owner_route_and_scope():
    engine=execute('create',uri='/api/internal/v1/onboarding/managed-file-mcp/create')
    encoded,_=engine.headers[b'x-ouf-managed-file-receipt'].split(b'.')
    payload=json.loads(base64.urlsafe_b64decode(encoded+b'='*((4-len(encoded)%4)%4)))
    assert payload['path']=='/api/internal/v1/onboarding/managed-file-mcp/create'
    assert payload['capability']==CREATE and payload['subject']=='human-a'
    assert payload['idempotencyKey']==engine.headers[b'idempotency-key'].decode()

def test_handoff_receipt_uses_existing_upload_capability_and_exact_owner_path():
    engine=execute('handoff')
    encoded,_=engine.headers[b'x-ouf-managed-file-receipt'].split(b'.')
    payload=json.loads(base64.urlsafe_b64decode(encoded+b'='*((4-len(encoded)%4)%4)))
    assert payload['capability']==UPLOAD
    assert payload['path']=='/api/internal/v1/onboarding/managed-file-mcp/handoff'

@pytest.mark.parametrize('mode,mutation',[
    ('profile',{'CapabilityID':PREVIEW}),('profile',{'Owner':'authorization'}),
    ('profile',{'OperationClass':'READ'}),('preview',{'CapabilityID':PROFILE}),
    ('create',{'CapabilityID':PREVIEW}),('create',{'OperationClass':'READ'}),
])
def test_wrong_capability_or_owner_never_reaches_managed_file(mode,mutation):
    e=request(mode);e.update(mutation)
    with pytest.raises(Denied):execute(mode,e)

def test_missing_human_scope_and_arbitrary_mode_are_rejected():
    with pytest.raises(Denied):execute(delegation=proof(dict(human(),scope='mcp.connect')))
    with pytest.raises(Denied):execute(mode='delete')

def test_closed_internal_routes_and_payloads():
    doc=materialize(runtime(),'$ENV://OIDC_SECRET','DELEGATION_KEY','OWNER_KEY')
    routes=[r for r in doc['routes'] if '/execute/managed.file/' in r.get('uri','')]
    legacy={'mcp-managed-file-profile','mcp-managed-file-preview','mcp-managed-file-create'}
    assert {r['id'] for r in select(doc)} == legacy - {'mcp-managed-file-profile'}
    assert {r['id'] for r in routes}==legacy | {'mcp-managed-file-handoff','mcp-managed-file-handoff-issue'}
    for r in routes:
        assert r['upstream']['nodes']=={'ouf-onboarding:8080':1}
        assert r['upstream']['retries']==0
        mode=r['id'].removeprefix('mcp-managed-file-')
        validator=Draft202012Validator(r['plugins']['request-validation']['body_schema'],format_checker=FormatChecker())
        assert validator.is_valid(request(mode))
        invalid=request(mode);invalid['Arguments']['url']='https://attacker.invalid/file.csv'
        assert not validator.is_valid(invalid)
    preview=next(r for r in routes if r['id'].endswith('preview'))
    job=request('preview');job['Arguments']={'assetId':ASSET,'jobId':OTHER}
    assert Draft202012Validator(preview['plugins']['request-validation']['body_schema'],format_checker=FormatChecker()).is_valid(job)
    create=next(r for r in routes if r['id'].endswith('create'))
    validator=Draft202012Validator(create['plugins']['request-validation']['body_schema'],format_checker=FormatChecker())
    invalid=request('create');invalid['Arguments']['semanticRefs']=[]
    assert not validator.is_valid(invalid)
    invalid=request('create');del invalid['Arguments']['fields']
    assert not validator.is_valid(invalid)
    invalid=request('create');invalid['Arguments']['fields']=[{'fieldName':'cinema','extractionDecision':'INCLUDE','dataAccessLabel':'UNKNOWN'}]
    assert not validator.is_valid(invalid)


def test_anonymous_install_probe_reaches_authentication_and_rolls_back_on_failure(tmp_path):
    routes=select(materialize(runtime(),'$ENV://OIDC_SECRET','DELEGATION_KEY','OWNER_KEY'))
    class Admin:
        def __init__(self, failure=False):
            self.installed={}
            self.probes=[]
            self.failure=failure
            self.work=tmp_path

        def route(self, method, route_id, data=None):
            if method=='GET':
                return (200,{'value':self.installed[route_id]}) if route_id in self.installed else (404,{})
            if method=='PUT':
                self.installed[route_id]=data
                return 201,{}
            if method=='DELETE':
                self.installed.pop(route_id,None)
                return 204,{}
            raise AssertionError(method)

        def curl(self, path, method, data=None, admin=False):
            route=next(r for r in routes if r['uri']==path)
            assert method=='POST' and not admin
            schema=route['plugins']['request-validation']['body_schema']
            valid=Draft202012Validator(schema,format_checker=FormatChecker()).is_valid(data)
            self.probes.append((route['id'],valid))
            return (500 if self.failure else 401, {}) if valid else (400,{})

    ok=Admin()
    apply(routes,ok,anonymous_probe=anonymous_probe)
    assert len(ok.probes)==2 and all(valid for _,valid in ok.probes)
    denied=Admin(failure=True)
    with pytest.raises(RuntimeError,match='anonymous protected route HTTP 500'):
        apply(routes,denied,anonymous_probe=anonymous_probe)
    assert denied.installed=={}


@pytest.mark.parametrize('with_handoff', [True, False])
def test_legacy_snapshot_restore_keeps_governed_handoff(tmp_path, monkeypatch, with_handoff):
    """GW-51I-LEGACY. Historical backups leave the governed profile and handoff alone."""
    previous = dict.fromkeys(deploy_managed_file_mcp.IDS)
    previous['mcp-managed-file-profile'] = {'uri': '/previous-profile'}
    if with_handoff:
        previous['mcp-managed-file-handoff'] = {'uri': '/previous-handoff'}
    snapshot = tmp_path / 'backup.json'
    snapshot.write_text(json.dumps(previous))
    calls = []

    class Admin:
        def route(self, method, route_id, data):
            calls.append((method, route_id))
            return 204, {}

        def close(self):
            pass

    monkeypatch.setattr(deploy_managed_file_mcp, 'Admin', lambda *_: Admin())
    monkeypatch.setattr(deploy_managed_file_mcp.os, 'umask', lambda _: None)
    monkeypatch.setattr(sys, 'argv', ['deploy', '--restore', str(snapshot), '--admin-key', 'unused'])
    deploy_managed_file_mcp.main()
    assert calls == [('DELETE', route_id) for route_id in sorted(deploy_managed_file_mcp.IDS)]

@pytest.mark.parametrize('count', [300,400,1024])
def test_wide_create_preserves_every_column_and_receipt_body_hash(count):
    e=request('create')
    e['Arguments']['fields']=[{'fieldName':f'campo_{n}','extractionDecision':'INCLUDE','dataAccessLabel':'RESTRICTED','targetPropertyIri':f'urn:fixture:property:{n}'} for n in range(count)]
    doc=materialize(runtime(),'$ENV://OIDC_SECRET','DELEGATION_KEY','OWNER_KEY')
    route=next(r for r in doc['routes'] if r['id']=='mcp-managed-file-create')
    validator=Draft202012Validator(route['plugins']['request-validation']['body_schema'])
    assert validator.is_valid(e)
    engine=execute('create',e)
    encoded,_=engine.headers[b'x-ouf-managed-file-receipt'].split(b'.')
    receipt=json.loads(base64.urlsafe_b64decode(encoded+b'='*((4-len(encoded)%4)%4)))
    assert receipt['bodyHash']==hashlib.sha256(engine.body).hexdigest()
    assert len(json.loads(engine.body)['Arguments']['fields'])==count
    assert route['plugins']['request-validation']['max_req_body_size']==3*1024*1024
    assert route['plugins']['client-control']['max_body_size']==3*1024*1024
    assert route['upstream']['timeout']['read']==10
    e['Arguments']['fields']*=4
    assert not validator.is_valid(e)

def test_immutable_column_page_schema_bounds_and_other_views_unchanged():
    doc=materialize(runtime(),'$ENV://OIDC_SECRET','DELEGATION_KEY','OWNER_KEY')
    route=next(r for r in doc['routes'] if r['id']=='mcp-managed-file-preview')
    validator=Draft202012Validator(route['plugins']['request-validation']['body_schema'])
    e=request('preview');e['Arguments']={'view':'COLUMNS','assetId':ASSET,'profileId':OTHER,'offset':896,'limit':128}
    assert validator.is_valid(e)
    assert execute('preview',e).headers[b'x-ouf-managed-file-receipt']
    for key,value in [('limit',129),('offset',1024),('assetId',None),('url','https://invalid/')]:
        bad=json.loads(json.dumps(e));bad['Arguments'][key]=value
        assert not validator.is_valid(bad)
    assert route['plugins']['request-validation']['max_req_body_size']==65536
