"""Exercise the Lua actually released, with synthetic owners and real MACs."""
import base64
import hashlib
import io
import json
from copy import deepcopy

import pytest
from jsonschema import Draft7Validator

from tests import test_csv_version as csv
from tests import test_row_model_gateway as gw
from tests.test_codelist_exchange import preserve_nulls
from tests.test_execute_delegation import Denied, Engine, envelope, human, proof, workload

DISCOVERY = 'mcp-semantic-discovery-request'
RELATED = 'mcp-related-search'
INSTALL = 'row-model-udp-onboarding-references'
READ = 'ths-reference-doubts-read'
DECIDE = 'ths-reference-doubts-decide'
ARGS = ('1'*40, '.github/workflows/ci.yml', '11')


def fixture(name):
    return json.loads((csv.FIXTURES / (name+'.json')).read_bytes())


def canonical(doc):
    return json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()


def digest(doc):
    return hashlib.sha256(doc if isinstance(doc, bytes) else canonical(doc)).hexdigest()


def test_frozen():
    metadata = fixture('d-meaning-metadata')
    assert metadata.pop('evidenceHash') == 'sha256:'+digest(metadata)
    assert 'sha256:'+digest(fixture('e-definition')) == fixture('e-binding')['spec']['definitionHash']
    event = fixture('e-install')
    assert 'sha256:'+digest(event) == fixture('e-receipt')['bodyHash']
    preview, reply = fixture('e-preview'), fixture('e-preview-response')
    assert event['binding'] == fixture('e-binding') == preview['binding']
    sample, = preview.pop('samples')
    effects, = reply.pop('effects')
    assert event['previewHash'] == 'sha256:'+digest(dict(preview, **reply, examples=[dict(sample, **effects)]))


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    folder = tmp_path_factory.mktemp('g1254')
    gw.generate(folder, *ARGS, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, references=True, verified_meaning_terms=True)
    return gw.resolve_routes(folder, ARGS, v2=True, exchange=False, overrides={
        'gateway.rowModel.referenceReceiptKeyEnv': 'OWNER',
        'gateway.rowModel.meaningVerifyPort': '18080',
        'gateway.rowModel.meaningTokenFile': '/run/test-token',
    })


def test_switches(tmp_path):
    gw.generate(tmp_path, *ARGS, include_row_model_v2=True)
    data = (tmp_path/'bundle.json').read_bytes()
    for name in (b'MCP_ONBOARDING_METADATA_V1', b'meaningEvidence', b'reference-doubts', INSTALL.encode()):
        assert name not in data
    gw.generate(tmp_path, *ARGS, include_row_model_v2=True, references=False, verified_meaning_terms=False)
    assert (tmp_path/'bundle.json').read_bytes() == data


def test_routes(routes):
    for suffix in ('', '-lookup', '-preview'):
        route = routes[INSTALL+suffix]
        assert route['uri'] == '/api/internal/v1/udp/row-model/onboarding/references'+suffix.replace('-', '/')
        assert route['methods'] == ['POST'] and route['labels']['ouf-exposure'] == 'internal'
        scope = 'ouf.udp.onboarding.references.'+('preview' if suffix == '-preview' else 'write')
        assert route['plugins']['openid-connect']['required_scopes'] == [scope]
    assert routes[READ]['uri'].endswith('/references/doubts/read')
    assert routes[DECIDE]['uri'].endswith('/references/doubts/decide')
    assert routes[RELATED]['plugins']['proxy-rewrite']['uri'] == '/api/udp/v1/objects/related-search'


def test_schemas(routes):
    for name, valid in ((INSTALL,'e-install'), (INSTALL+'-preview','e-empty-preview'), (DECIDE,'e-decision'),
                        (RELATED,'e-related-search'), (DISCOVERY,'d-discovery-request')):
        schema = routes[name]['plugins']['request-validation']['body_schema']
        if name in (RELATED, DISCOVERY):
            schema = schema['properties']['Arguments']
        check = Draft7Validator(schema)
        doc = fixture(valid)
        check.validate(doc)
        assert not check.is_valid(dict(doc, actor='HUMAN'))
        for key in doc:
            assert not check.is_valid({k:v for k,v in doc.items() if k != key})
            assert not check.is_valid(dict(doc, **{key:None}))


def signed_document(token, domain, key):
    part = token.split(b'.')[0]
    raw = base64.urlsafe_b64decode(part+b'==')
    assert token.decode() == csv.signed(raw, domain, key)
    return json.loads(raw)


def service_proof(route, body, now=1000):
    doc = json.loads(body)
    preview = 'samples' in doc or doc.get('contract') == 'ReferenceKeysV1'
    fields = ['sourceId', 'practiceRef', 'revision', 'ruleId', 'configurationHash' if preview else 'expectedVersion']
    binding = {key: doc['binding'][key] for key in fields}
    if not preview:
        binding.update(decisionRef=doc['decisionRef'], previewHash=doc['previewHash'])
        if doc['action'] == 'INSTALL':
            binding['keyId'] = fixture('e-discovery-keys-page')['items'][0]['keyId']
    scopes = 'ouf.managed-source.onboarding.read ouf.managed-source.onboarding.review.prepare'
    if not preview:
        scopes += ' ouf.onboarding.configuration.write'
    base = csv.delegation(route, csv.PAGE_BYTES, now)
    return dict(base, tenant=doc['binding']['tenant'], path=route['uri'], binding=binding,
                scope=scopes, capability=scopes.split()[1 if preview else 2], bodyHash=digest(body), requestHash=digest(doc))


def dispatch(route, args, scope=None):
    cap = {DISCOVERY: 'ouf.semantic.discovery', RELATED: 'urban.object.related_search',
           'row-model-read': 'ouf.managed-source.onboarding.read'}[route['id']]
    doc = envelope()
    doc.update(CapabilityID=cap, GatewayBindingRef='capability://'+cap, Arguments=args,
               OperationClass='SEARCH' if route['id'] == RELATED else 'COMMAND' if route['id'] == DISCOVERY else 'READ',
               Owner='udp' if route['id'] == RELATED else 'semantic' if route['id'] == DISCOVERY else 'onboarding',
               CorrelationID=gw.uid(), MaxResultBytes=65536, RequestHash=digest(args),
               IdempotencyKey=args.get('idempotencyKey', gw.uid()))
    doc['Identity']['TenantID'] = 't1'
    grants = scope or cap+' ouf.managed-source.onboarding.read'
    return doc, {'X-OUF-Delegation': proof(dict(human(), scope=grants, tenant_id='t1')),
                 'X-Correlation-ID':doc['CorrelationID'], 'X-Tool-Attempt-ID':doc['AttemptID'],
                 'Idempotency-Key':doc['IdempotencyKey']}


class Request:
    def __init__(self, route, doc, headers=None, *, raw=None, claims=None, certificate=None, now=1000):
        self.route = route
        self.calls = []
        self.output = []
        labels = route['labels']
        who = 'mcp' if route['id'] in (RELATED, DISCOVERY, 'row-model-read') else 'onboarding'
        actor = dict(workload(), azp=labels['ouf-'+who+'-workload'])
        if route['id'] in (READ,DECIDE):
            actor = dict(human(), azp=labels['ouf-ths-client-id'])
        actor.update(tenant_id='t1', scope=' '.join(route['plugins']['openid-connect'].get('required_scopes', [])))
        if route['id'] == 'row-model-read':
            actor.update(scope='ouf.managed-source.onboarding.read')
        actor.update(claims or {})
        engine = self.engine = Engine(actor, {'Content-Type':'application/json', **(headers or {})},
                                      doc, uri=route['uri'], now=now)
        engine.body = raw if raw is not None else canonical(doc)
        preserve_nulls(engine)
        lua = engine.lua
        ngx = self.ngx = lua.globals()[b'ngx']
        ngx[b'var'][b'request_uri'] = route['uri'].encode()
        ngx[b'var'][b'ouf_source_api_tls_verified'] = b'1'
        ngx[b'var'][b'ssl_client_verify'] = b'SUCCESS'
        ngx[b'var'][b'ssl_client_raw_cert'] = (certificate or who).encode()
        ngx[b'req'][b'get_method'] = lambda: b'POST'
        ngx[b'print'] = self.output.append
        ngx[b'say'] = self.output.append
        original = ngx[b're'][b'find']
        # The Python harness uses re, which has no PCRE Unicode general category escape.
        ngx[b're'][b'find'] = lambda v,p,o: original(v,p.replace(br'\p{L}',br'[^\W\d_]'),o)
        core = engine.modules[b'apisix.core']
        core[b'json'] = engine.modules[b'cjson.safe']
        validator = Draft7Validator(route['plugins']['request-validation']['body_schema'])
        core[b'schema'] = lua.table_from({b'check': lambda *_: validator.is_valid(json.loads(engine.body))})
        engine.modules[b'ngx.ssl'] = lua.table_from({b'cert_pem_to_der':lambda pem:pem})
        keys = dict(csv.IDENTITY)
        for label, key in [('ouf-delegation-key-env',gw.lua.KEY), ('ouf-owner-key-env',gw.OWNER_KEY),
                           ('ouf-verify-key-env','cd'*32)]:
            if label in labels:
                keys[labels[label].encode()] = key.encode()
        lua.globals()[b'os'][b'getenv'] = keys.get
        lua.execute(b"io.open=function(path) assert(path=='/run/test-token'); return {read=function() return 'service-token' end,close=function() end} end")
        self.answer = {}
        self.status = 200
        self.connected = True

        def connect(_, options):
            assert options[b'ssl_verify'] and options[b'ssl_server_name'] == options[b'host']
            assert options[b'ssl_cert'] == csv.IDENTITY[b'OUF_CODELIST_CLIENT_CERT']
            return self.connected

        def request(_, outbound):
            self.calls.append(outbound)
            data = self.answer if isinstance(self.answer,bytes) else canonical(self.answer)
            fields = {b'Content-Type':b'application/json', b'Content-Length':str(len(data)).encode(),
                      b'Retry-After':getattr(self, 'retry_after', b'137')}
            return lua.table_from({b'status':self.status, b'body_reader':io.BytesIO(data).read, b'headers':lua.table_from(fields)})

        client = lua.table_from({b'connect':connect,b'request':request,b'set_timeouts':lambda *_:None,b'close':lambda *_:None})
        engine.modules[b'resty.http'] = lua.table_from({b'new':lambda:client})

    def run(self, status=None):
        try:
            phases = ['serverless-pre-function','serverless-post-function']
            gw.execute(self.engine, self.route, [p for p in phases if self.route['plugins'][p]['phase'] != 'body_filter'])
        except Denied as end:
            assert end.args[0] == status, (end.args, self.output)
        else:
            assert status is None
        return self.engine


def test_discovery(routes):
    route = routes[DISCOVERY]
    args = fixture('d-discovery-request')
    doc, headers = dispatch(route,args)
    for _ in range(2):
        req = Request(route,doc,headers)
        req.answer = fixture('d-meaning-metadata')
        engine = req.run()
        verify, = req.calls
        assert verify[b'path'] == b'/api/internal/v2/onboarding/row-model/meaning-metadata/verify'
        assert verify[b'headers'][b'Authorization'] == b'Bearer service-token'
        assert json.loads(verify[b'body']) == args['meaningEvidence']
        delegated = signed_document(verify[b'headers'][b'X-OUF-Source-Api-Receipt'],'ouf-source-api-owner-v1.','cd'*32)
        assert delegated['bodyHash'] == digest(verify[b'body']) and delegated['subject'] == 'human-a'
        after = json.loads(engine.body)
        sent = {k:v for k,v in args.items() if k != 'meaningEvidence'}
        assert after == dict(doc,Arguments=sent,RequestHash=digest(sent))
        receipt = signed_document(engine.headers[b'x-ouf-semantic-discovery-receipt'],
                                  'ouf-semantic-discovery-owner-v1.',gw.OWNER_KEY)
        assert receipt['termsOrigin'] == 'MCP_ONBOARDING_METADATA_V1' and receipt['capability'] == doc['CapabilityID']
        assert receipt['bodyHash'] == digest(engine.body)
        assert engine.request_context[b'ouf_meaning_admission'][b'requestHash'] == doc['RequestHash'].encode()
        assert b'authorization' not in engine.headers


def test_metadata_view(routes):
    route = routes['row-model-read']
    doc, headers = dispatch(route,fixture('d-meaning-read'))
    for answer in (fixture('d-meaning-metadata'),dict(contract='MeaningMetadataV1',state='LOCAL_ONLY',reasonCode='COLUMN_RESTRICTED')):
        req = Request(route,doc,headers)
        req.answer = answer
        req.run(200)
        assert json.loads(req.output[0]) == answer


def test_delivery(routes):
    for suffix, sample, answer in [('', 'e-install','e-receipt'),('-preview','e-empty-preview','e-empty-preview-response')]:
        route, doc = routes[INSTALL+suffix], fixture(sample)
        raw = json.dumps(doc,indent=2).encode()
        p = service_proof(route,raw)
        kind = 'Preview' if suffix else 'Binding'
        header = 'X-OUF-UDP-Reference-'+kind+'-Receipt'
        req = Request(route,doc,{csv.DELEGATION:csv.signed(p),header:'forged'},raw=raw)
        req.answer = fixture(answer)
        req.run(200)
        call, = req.calls
        assert call[b'body'] == raw and call[b'headers'][b'Authorization']
        assert not call[b'headers'][csv.DELEGATION.encode()]
        purpose = 'udp-reference-'+kind.lower()+'-owner'
        token = call[b'headers'][header.encode()]
        assert signed_document(token,'ouf-'+purpose+'-v1.',gw.OWNER_KEY) == dict(p,purpose=purpose)


def test_lookup(routes):
    receipt = fixture('e-receipt')
    doc = dict(tenant='t1',sourceId=fixture('e-binding')['sourceId'],eventId=receipt['eventId'],bodyHash=receipt['bodyHash'])
    for answer in (dict(receipt,duplicate=True),dict(eventId=doc['eventId'],bodyHash=doc['bodyHash'],status='ABSENT',state=None)):
        req = Request(routes[INSTALL+'-lookup'],doc)
        req.answer = answer
        req.run(200)
        assert json.loads(req.output[0]) == answer


def test_doubts(routes):
    doc = fixture('e-decision')
    page = fixture('e-doubt-page')
    for args in (dict(contract=page['contract']),dict(contract=page['contract'],listId=doc['listId'],page=1)):
        req = Request(routes[READ],args)
        req.answer = page
        req.run(200)
    req = Request(routes[DECIDE],doc)
    req.answer = dict(commandKey=doc['commandKey'],groupId=doc['groupId'],version=2,decisionRef=gw.uid(),state='APPLYING',affected=3)
    req.status = 202
    req.run(202)


def test_related(routes):
    for direction in ('OUTBOUND','INBOUND'):
        route = routes[RELATED]
        args = dict(fixture('e-related-search'),direction=direction,continuation='c29tZS10b2tlbg')
        req = Request(route,*dispatch(route,args))
        engine = req.run()
        assert json.loads(engine.body) == args
        assert engine.headers[b'x-ouf-continuation'] == args['continuation'].encode()
        receipt = signed_document(engine.headers[b'x-ouf-udp-search-receipt'], 'ouf-udp-search-owner-v1.', gw.OWNER_KEY)
        assert receipt['bodyHash'] == digest(engine.body) and receipt['requestHash'] == digest(args)


def test_local_and_no_self_attestation(routes):
    route = routes[DISCOVERY]
    args = fixture('d-discovery-request')
    local = {k:v for k,v in args.items() if k not in ('meaningEvidence','classTerms','meaningTerms')}
    req = Request(route,*dispatch(route,local))
    engine = req.run()
    assert not req.calls and b'termsOrigin' not in base64.urlsafe_b64decode(
        engine.headers[b'x-ouf-semantic-discovery-receipt'].split(b'.')[0]+b'==')
    for bad in (dict(local, termsOrigin='MCP_ONBOARDING_METADATA_V1'), dict(args,sampleValues=['x']),
                dict(args, rowClass='x'),dict(args,description='x'),dict(args,classTerms={}),
                dict(args,preferredLanguages=['it','it']),dict(args,preferredLanguages=['de']),
                dict(args,meaningEvidence=None),dict(args,meaningTerms=['a']),dict(args,meaningTerms=['a']*4),
                *(dict(args,meaningEvidence=dict(args['meaningEvidence'],**change)) for change in (
                    dict(ordinal=-1),dict(ordinal=512),dict(revision=1.0),dict(revision='1'),
                    dict(revision=0),dict(revision=2147483648),dict(practiceRef='bad'),dict(evidenceHash='bad')))):
        req = Request(route,*dispatch(route,bad))
        req.run(400)
        assert not req.calls
    for term in ('testo libero','uno_due_tre_quattro','ab1','e\u0301x','\u212bngstrom'):
        req = Request(route,*dispatch(route,dict(args,meaningTerms=[term],intent=term)))
        req.run(422)
        assert not req.calls
    doc, headers = dispatch(route,args)
    for name in ('X-OUF-Terms-Origin','termsOrigin','X-OUF-Semantic-Discovery-Receipt'):
        req = Request(route,doc,{**headers,name:'forged'})
        req.run(403)
        assert not req.calls
    for raw in (canonical(doc)+b'{}',canonical(doc).replace(b'"ordinal":1',b'"ordinal":0,"ordinal":1')):
        Request(route,doc,headers,raw=raw).run(400)
    Request(route,doc,headers,now=1060).run(403)
    Request(route,dict(doc,RequestHash='0'*64),headers).run(400)
    Request(route,dict(doc,Identity=dict(doc['Identity'],PrincipalID='other')),headers).run(403)


def test_current_origin_only(routes):
    args, metadata = fixture('d-discovery-request'), fixture('d-meaning-metadata')
    for change in (dict(ordinal=2),dict(revision=2),dict(field='RAW'),dict(classField=None),dict(extra='x'),
                   dict(tenant='other'),dict(practiceRef=gw.uid()),dict(evidenceHash='sha256:'+'1'*64),
                   dict(unitProfileRef=dict(metadata['unitProfileRef'],profileVersion=2)),dict(meaningTerms=['alfa'])):
        route = routes[DISCOVERY]
        req = Request(route,*dispatch(route,args))
        req.answer = dict(metadata,**change)
        req.run(403)
        assert b'x-ouf-semantic-discovery-receipt' not in req.engine.headers
    for change in (dict(meaningTerms=['alfa'],intent='alfa'),dict(classTerms=[])):
        req = Request(route,*dispatch(route,dict(args,**change)))
        req.answer = metadata
        req.run(403)


@pytest.mark.parametrize('status',[408,425,429,500,502,503,504,None])
def test_wait(status,routes):
    for name, args in [(DISCOVERY,fixture('d-discovery-request')), (READ,dict(contract='ReferenceDoubtsV1')),
                       (DECIDE,fixture('e-decision'))]:
        route = routes[name]
        req = Request(route,*dispatch(route,args)) if name == DISCOVERY else Request(route,args)
        req.connected = status is not None
        req.status = status
        req.answer = dict(status='REJECTED',code='REFERENCE_GROUP_CHANGED',secret='private')
        req.run(429 if status == 429 else 503)
        if name == DECIDE:
            assert len(req.calls) == int(req.connected)
        result = json.loads(req.output[0])
        assert result['status'] == 'WAITING' and b'private' not in req.output[0]
        assert result['retryAfterSeconds'] == int(req.ngx[b'header'][b'Retry-After']) == (137 if status else 5)


def test_reference_authority(routes):
    route, event = routes[INSTALL], fixture('e-install')
    p = service_proof(route,canonical(event))
    for mutation in (dict(tenant='other'),dict(audience='bad'),dict(issuer='bad'),dict(iat=970,exp=1000),
                     dict(subject=None),dict(scope=p['capability']),dict(path=route['uri']+'/lookup'),
                     dict(bodyHash='0'*64),dict(requestHash='0'*64),dict(binding=dict(p['binding'],revision=2)),
                     dict(binding=dict(p['binding'],decisionRef=gw.uid())),dict(extra=True)):
        req = Request(route,event,{csv.DELEGATION:csv.signed(dict(p,**mutation))})
        req.run(403)
        assert not req.calls
    headers = {csv.DELEGATION:csv.signed(p)}
    Request(route,event).run(403)
    Request(route,event,headers,certificate='mcp').run(403)
    Request(route,event,headers,claims=dict(tenant_id='other')).run(403)
    Request(route,dict(event,decisionRef=gw.uid()),headers).run(403)
    Request(route,event,headers,raw=canonical(event)+b' ').run(403)
    for change in (dict(expectedVersion=1.0),dict(expectedVersion=2**53),dict(expectedVersion=-1),
                   dict(configurationHash='bad'),dict(ruleId=None),dict(revision=False)):
        Request(route,dict(event,binding=dict(event['binding'],**change)),headers).run(400)
    for name,sample in [(INSTALL,'e-install'),(INSTALL+'-preview','e-empty-preview'),(DECIDE,'e-decision')]:
        doc = fixture(sample)
        key = next(iter(doc))
        for raw in (canonical(doc)+b'{}',canonical(doc)[:-1]+b',"'+key.encode()+b'":null}'):
            Request(routes[name],doc,raw=raw).run(400)
    req = Request(route,event,headers)
    req.status = 409
    req.answer = dict(status='REJECTED',code='REFERENCE_VERSION_CONFLICT',extra='private')
    req.run(409)
    assert b'private' not in req.output[0]


def test_doubt_authority(routes):
    doc = fixture('e-decision')
    route = routes[DECIDE]
    for scope in ('reference.doubt.read', 'reference.doubt.decide', 'authority.override',
                  'reference.doubt.read authority.override', 'reference.doubt.decide authority.override'):
        denied = Request(route, doc, claims=dict(scope=scope))
        denied.run(403)
        assert not denied.calls
    allowed = Request(route, doc, claims=dict(scope='reference.doubt.read reference.doubt.decide'))
    allowed.answer = dict(commandKey=doc['commandKey'], groupId=doc['groupId'], version=doc['expectedVersion']+1,
                          decisionRef=gw.uid(), state='DECIDED', affected=3)
    allowed.run(200)
    call, = allowed.calls
    assert call[b'body'] == canonical(doc)
    assert json.loads(allowed.output[0]) == allowed.answer
    Request(route,doc,certificate='udp').run(403)
    for change in (dict(actor='HUMAN'),dict(decisionRef=gw.uid()),dict(optionId=None),dict(reason='NO_VALID_TARGET'),
                   dict(choice='REJECT'),dict(page=0),dict(page=1000001),dict(expectedVersion=0),dict(groupHash='bad')):
        Request(route,dict(doc,**change)).run(400)
    for choice, reason in [('REJECT','NOT_A_REFERENCE'),('REVIEW_RULE','WRONG_PROFILE')]:
        req = Request(route,dict(doc,choice=choice,reason=reason,optionId=None))
        req.status = 409
        req.answer = dict(code='REFERENCE_GROUP_CHANGED',status='REJECTED')
        req.run(409)
    page = dict(contract='ReferenceDoubtsV1',listId=doc['listId'],page=2)
    Request(routes[READ],page,claims=dict(scope='reference.doubt.read')).run(403)
    for bad in (dict(page,page=1.0),dict(page,page=1000001),dict(page,listId=None),dict(page,actor='HUMAN')):
        Request(routes[READ],bad).run(400)


def test_related_bounds(routes):
    route, args = routes[RELATED], fixture('e-related-search')
    for change in (dict(anchorTypeCode='*'),dict(anchorTypeCode='A B'),dict(direction='BOTH'),dict(limit=1.0),
                   dict(targetTypeCodes=['A','A']),dict(targetTypeCodes=['%']),dict(targetTypeCodes=[]),dict(limit=201),
                   dict(relationIri='urn:'+'a'*253),dict(continuation='x'*257),dict(continuation='x+')):
        refused = Request(route,*dispatch(route,dict(args,**change)))
        refused.run(400)
        assert b'"code":"INVALID_TOOL_ARGUMENTS"' in b''.join(refused.output)
    doc, headers = dispatch(route,dict(args,continuation='abc'))
    Request(route,doc,{**headers,'X-OUF-Continuation':'wrong'}).run(400)
    count = dict(sourceId=fixture('e-binding')['sourceId'],practiceRef=fixture('e-binding')['practiceRef'],
                 canonicalType='T1',publicationRef='bundle-a:1:'+fixture('e-binding')['configurationHash'])
    Request(route,*dispatch(route,dict(count,continuation='abc'))).run(400)
    assert json.loads(Request(route,*dispatch(route,count)).run().body) == count


def test_definition(routes):
    doc = fixture('e-definition')
    route = routes['row-model-reference-definitions-read']
    for who in ('udp','onboarding'):
        req = Request(route,dict(definitionId=doc['definitionId'],version=doc['version']),
                      claims=dict(azp=route['labels']['ouf-'+who+'-workload']),certificate=who)
        req.answer = dict(definition=doc,definitionHash='sha256:'+digest(doc))
        req.run(200)


def test_analysis_batch(routes, tmp_path, monkeypatch):
    from tests import test_csv_discovery_gateway as batch
    from tools.analysis_batch_protocol import verify_binding
    from types import SimpleNamespace
    monkeypatch.setattr(batch,'SCOPES',' '.join(sorted(batch.SCOPES.split()+[batch.CSV_READ])))
    peers = batch.Peers()
    peers.start({True:routes})
    args = fixture('d-discovery-request')
    proof_doc = dict(fixture('d-meaning-metadata'), tenant=batch.TENANT,
                     unitProfileRef=batch.UNIT, assetId=peers.plan['assetId'])
    del proof_doc['evidenceHash']
    proof_doc['evidenceHash'] = 'sha256:'+digest(proof_doc)
    args['meaningEvidence']['evidenceHash'] = proof_doc['evidenceHash']
    peers.dispatch(batch.REMOTE,args,400)
    calls, sent = [], []
    def verify(path,raw,headers,*_,**kwargs):
        calls.append(raw)
        assert json.loads(raw) == args['meaningEvidence'] and headers['Authorization'] == 'Bearer service-token'
        assert verify_binding(headers['X-OUF-Source-Api-Receipt'],b'a'*64,'ouf-source-api-owner-v1','denied')['bodyHash'] == digest(raw)
        return 200, canonical(proof_doc), {}
    def send(path,raw,headers,*_,**kwargs):
        receipt = verify_binding(headers['X-OUF-Semantic-Discovery-Receipt'],b'y'*64,'ouf-semantic-discovery-owner-v1','denied')
        assert receipt['termsOrigin'] == 'MCP_ONBOARDING_METADATA_V1' and receipt['bodyHash'] == digest(raw)
        doc = json.loads(raw)
        assert 'meaningEvidence' not in doc['Arguments'] and doc['RequestHash'] == digest(doc['Arguments'])
        sent.append(doc['IdempotencyKey'])
        return 200,canonical(dict(requestId=peers.remote)),{}
    token = tmp_path/'service'
    token.write_bytes(b'service-token')
    peers.settings.meaning = SimpleNamespace(client=SimpleNamespace(post=verify),key=b'a'*64,token_file=str(token))
    peers.api.semantic = SimpleNamespace(send=send)
    for _ in range(2):
        peers.dispatch(batch.REMOTE,args)
    assert len(calls) == 2 and len(sent) == 2 and len(set(sent)) == 1
    proof_doc['ordinal'] += 1
    peers.dispatch(batch.REMOTE,args,403)
    assert len(sent) == 2


@pytest.fixture
def related_response(routes):
    route = routes[RELATED]
    args = fixture('e-related-search')

    def send(doc, query=args, status=200):
        req = Request(route,*dispatch(route,query))
        engine = req.run()
        plugin = route['plugins']['serverless-pre-function']
        assert plugin['phase'] == 'body_filter'
        fn = engine.lua.execute(plugin['functions'][0].encode())
        req.ngx[b'status'] = status
        raw = canonical(doc)
        for chunk, eof in ((raw[:10],False),(raw[10:],True)):
            arg = req.ngx[b'arg'] = engine.lua.table_from([chunk,eof])
            fn(None,engine.request_context)
            if not eof:
                assert not arg[1]
        return arg[1]
    return send


def test_related_response(related_response):
    send = related_response
    args, page = fixture('e-related-search'), fixture('e-related-page')
    for obj in [page,dict(page,partial=True,hits=[],nextCursor='c1')]:
        assert send(obj) == canonical(obj)
    for obj in [dict(page,partial=True),dict(page,truncated=True,nextCursor='c2'),dict(page,nextCursor='c3'),
                dict(page,plan=dict(page['plan'],direction='INBOUND')),dict(page,values=['private']),
                dict(page,hits=[dict(page['hits'][0],canonicalType='T3')])]:
        assert not send(obj)
    count = dict(sourceId=fixture('e-binding')['sourceId'],practiceRef=fixture('e-binding')['practiceRef'],
                 canonicalType='T1',publicationRef='bundle-a:1:'+fixture('e-binding')['configurationHash'])
    assert send(dict(unit='LINKS',count=0),count)
    assert not send(page,count)
    stale = dict(status='REJECTED',code='REFERENCE_CURSOR_STALE')
    assert json.loads(send(dict(stale,private='a'),dict(args,continuation='c1'),409)) == stale


def test_related_truncated(related_response):
    page = fixture('e-related-page')
    hit, = page['hits']
    page.update(truncated=True, hits=[dict(hit, relationshipId=gw.uid(), urbanObjectId=gw.uid())
                                     for _ in range(page['plan']['maxResults'])])
    assert related_response(page) == canonical(page)


@pytest.mark.parametrize('length,suffix', [(64, '%2f'), (256, 'x'), (256, '%2F')])
def test_related_iri(routes, related_response, length, suffix):
    keys = fixture('e-keys')
    anchor, target = [keys[name].ljust(length-len(suffix), 'x') + suffix for name in ('recordType', 'targetType')]
    args = dict(fixture('e-related-search'), anchorTypeCode=anchor, targetTypeCodes=[target])
    route = routes[RELATED]
    schema = Draft7Validator(route['plugins']['request-validation']['body_schema']['properties']['Arguments'])
    assert schema.is_valid(args)
    page = fixture('e-related-page')
    page['plan'].update(anchorType=anchor, targetTypes=[target])
    page['hits'][0].update(canonicalType=target)
    assert related_response(page, args) == canonical(page)
    for bad in [dict(args, anchorTypeCode=anchor.ljust(257, 'x')), dict(args, targetTypeCodes=[target.ljust(257, 'x')]),
                dict(args, anchorTypeCode=keys['recordType']+'%2'), dict(args, targetTypeCodes=[keys['targetType']+'%GG'])]:
        assert not schema.is_valid(bad)
        Request(route, *dispatch(route, bad)).run(400)


def test_browser(routes):
    from tests.test_ths_page_route_contract import covers, guard
    page = routes['trusted-human-reference-doubts']
    assert guard(page,'GET','/trusted-human/reference-doubts/')() is None
    get = '/trusted-human/reference-doubts/api/page'
    assert guard(page,'GET',get,cookie=None)() == 401
    assert guard(page,'GET',get)('actor=forged') == 400
    rule = routes['trusted-human-onboarding-review']
    binding = fixture('e-binding')
    root = '/trusted-human/onboarding/api/'+binding['practiceRef']+'/references'
    assert covers(rule,'GET',root)
    assert guard(rule,'GET',root,cookie=None)() == 401
    assert guard(rule,'POST',root+'/preview',csrf=None)() == 403
    decision = dict(commandKey=gw.uid(),expectedVersion=8,revision=1,ruleId=binding['ruleId'],
                    previewHash=fixture('e-install')['previewHash'],decision='CONFIRM')
    def post(path, doc, expected):
        command = '/trusted-human/reference-doubts/api/decide'
        route = routes['trusted-human-reference-doubts-decide'] if path == command else rule
        assert covers(route,'POST',path)
        engine = Engine(human(),{'Cookie':'session','X-CSRF-TOKEN':'csrf','Content-Type':'application/json'},doc,uri=path)
        preserve_nulls(engine)
        ngx = engine.lua.globals()[b'ngx']
        ngx[b'var'][b'request_uri'] = path.encode()
        ngx[b'var'][b'request_method'] = b'POST'
        ngx[b'req'][b'get_method'] = lambda: b'POST'
        try:
            gw.execute(engine,route,['serverless-pre-function'])
        except Denied as end:
            assert end.args[0] == expected
        else:
            assert expected is None
    for path, doc in ((root+'/preview',binding),(root+'/decide',decision),
                      ('/trusted-human/reference-doubts/api/decide',fixture('e-decision'))):
        post(path, doc, None)
        post(path, dict(doc, decisionRef=gw.uid()),400)
    post(root+'/preview', dict(binding,practiceRef=gw.uid()),403)
    post(root+'/decide',binding,400)


def test_revocation_and_lost_receipt(routes):
    page = fixture('e-doubt-page')
    read = dict(contract=page['contract'],listId=page['listId'],page=2)
    req = Request(routes[READ],read)
    req.status = 403
    req.answer = dict(status='REJECTED',code='REFERENCE_TARGET_DENIED',private='value')
    req.run(403)
    assert json.loads(req.output[0]) == dict(status='REJECTED',code='REFERENCE_TARGET_DENIED')
    event = fixture('e-install')
    route = routes[INSTALL]
    headers = {csv.DELEGATION:csv.signed(service_proof(route,canonical(event)))}
    lost = Request(route,event,headers)
    lost.answer = b''
    lost.run(503)
    receipt = fixture('e-receipt')
    body = dict(tenant='t1',sourceId=event['binding']['sourceId'],eventId=event['eventId'],bodyHash=receipt['bodyHash'])
    for key in ('bodyHash','tenant'):
        wrong = dict(body,**{key:'sha256:'+'1'*64 if key == 'bodyHash' else 'other'})
        req = Request(routes[INSTALL+'-lookup'],wrong)
        req.status = 409
        req.answer = dict(code='REFERENCE_EVENT_CONFLICT')
        req.run(409 if key == 'bodyHash' else 403)
    req = Request(routes[INSTALL+'-lookup'],body)
    req.answer = dict(receipt,duplicate=True)
    req.run(200)
    assert len(lost.calls) == len(req.calls) == 1


def test_plugin_failures(routes):
    for name, denied, unavailable in ((INSTALL,'REFERENCE_AUTHORITY','REFERENCE_INSTALL_WAIT'),
                                      (DECIDE,'REFERENCE_AUTHORITY','REFERENCE_POLICY_WAIT'),
                                      (DISCOVERY,'MEANING_ORIGIN_DENIED','MEANING_VERIFICATION_UNAVAILABLE')):
        for status in (400,403,408,425,429,503):
            raw, retry, media = csv.refusals(routes[name],status,b'{"code":"private"}',
                                             headers=[('Retry-After','207')])
            assert media == b'application/json'
            if status in (400,403):
                expected = 'SEM_DISCOVERY_ARGUMENTS_INVALID' if name == DISCOVERY else 'REFERENCE_ARGUMENTS'
                assert json.loads(raw) == dict(status='REJECTED', code=denied if status == 403 else expected)
            else:
                assert retry == b'207'
                assert json.loads(raw) == dict(status='WAITING',code='RATE_LIMITED' if status == 429 else unavailable,
                                               retryAfterSeconds=207)


def test_utf16_and_boundaries(routes):
    route = routes[DISCOVERY]
    args = fixture('d-discovery-request')
    for term in ('\U00010400', '\U00010400'*16):
        metadata = dict(fixture('d-meaning-metadata'),meaningTerms=[term],classTerms=[],classField=None)
        del metadata['evidenceHash']
        metadata['evidenceHash'] = 'sha256:'+digest(metadata)
        modified = dict(args,meaningTerms=[term],intent=term,classTerms=[],
                        meaningEvidence=dict(args['meaningEvidence'],evidenceHash=metadata['evidenceHash']))
        req = Request(route,*dispatch(route,modified))
        req.answer = metadata
        req.run()
        assert len(req.calls) == 1
    for terms in (['\U00010400'*17],['a'*24,'b'*24],['Voce','voce']):
        req = Request(route,*dispatch(route,dict(args,meaningTerms=terms,intent=' '.join(terms))))
        req.run(422)
        assert not req.calls


def test_expired_list_and_repeated_scope(routes):
    page = fixture('e-doubt-page')
    req = Request(routes[READ],dict(contract=page['contract']))
    req.answer = dict(page,expiresAt='1970-01-01T00:16:40Z')
    req.run(410)
    assert json.loads(req.output[0])['code'] == 'REFERENCE_LIST_EXPIRED'
    route = routes[DISCOVERY]
    args = fixture('d-discovery-request')
    doc, headers = dispatch(route,args,'ouf.semantic.discovery ouf.managed-source.onboarding.read ouf.semantic.discovery')
    req = Request(route,doc,headers)
    req.answer = fixture('d-meaning-metadata')
    req.run(403)
    assert not req.calls


def test_batch_wait_and_reverification(tmp_path):
    from types import SimpleNamespace
    from tools.analysis_batch_meaning import verify
    from tools.analysis_batch_protocol import Denied as BatchDenied
    token = tmp_path / 'service'
    token.write_bytes(b'old')
    args = fixture('d-discovery-request')
    metadata = fixture('d-meaning-metadata')
    binding = {key:metadata[key] for key in ('tenant','assetId','unitProfileRef')}
    claims = dict(scope=['ouf.managed-source.onboarding.read'], issuer='issuer',workload='service',tenant='t1',
                  subject='human',acr='session',roles=[])
    observed = []
    def post(path, raw, headers, *_, **kwargs):
        observed.append(headers['Authorization'])
        if len(observed) == 1:
            return 425,b'private',{'Retry-After':'137'}
        return 200,canonical(metadata),{}
    peer = SimpleNamespace(client=SimpleNamespace(post=post),key=b'c'*64,token_file=str(token))
    def attempt():
        verify(peer,binding,claims,args,'audience',1000,1030,{})
    with pytest.raises(BatchDenied) as err:
        attempt()
    assert err.value.retry_after == '137'
    token.write_bytes(b'rotated')
    attempt()
    claims['scope'] = []
    with pytest.raises(BatchDenied) as err:
        attempt()
    assert err.value.status == 403 and observed == ['Bearer old','Bearer rotated']


def test_closed_owner_messages(routes):
    event, receipt = fixture('e-install'), fixture('e-receipt')
    lookup = dict(tenant='t1',sourceId=event['binding']['sourceId'],eventId=event['eventId'],bodyHash=receipt['bodyHash'])
    definition = fixture('e-definition')
    selector = dict(definitionId=definition['definitionId'],version=definition['version'])
    command = fixture('e-decision')
    decided = dict(commandKey=command['commandKey'],groupId=command['groupId'],version=2,
                   decisionRef=gw.uid(),state='DECIDED',affected=3)
    for name, doc, result in [
            ('row-model-reference-definitions-read',selector,dict(definition=definition,definitionHash='sha256:'+digest(definition))),
            (INSTALL+'-lookup',lookup,dict(receipt,duplicate=True)),
            (INSTALL+'-lookup',lookup,dict(eventId=lookup['eventId'],bodyHash=lookup['bodyHash'],status='ABSENT',state=None)),
            (INSTALL,event,receipt), (INSTALL+'-preview',fixture('e-empty-preview'),fixture('e-empty-preview-response')),
            (READ,dict(contract='ReferenceDoubtsV1'),fixture('e-doubt-page')), (DECIDE,command,decided)]:
        route = routes[name]
        key = next(iter(doc))
        headers = {csv.DELEGATION:csv.signed(service_proof(route,canonical(doc)))} if 'binding' in doc else {}
        for malformed in (dict(doc,unexpected=True),{k:v for k,v in doc.items() if k != key},dict(doc,**{key:None})):
            req = Request(route,malformed,headers)
            req.run(400)
            assert not req.calls
        output = next(k for k,v in result.items() if v is not None)
        for malformed in (dict(result,private='value'),{k:v for k,v in result.items() if k != output},
                          dict(result,**{output:None}),canonical(result)[:-1]+b',"'+output.encode()+b'":null}'):
            req = Request(route,doc,headers)
            req.answer = malformed
            req.run(503)
            assert json.loads(req.output[0])['status'] == 'WAITING' and b'private' not in req.output[0]
    Request(routes[INSTALL+'-lookup'],lookup,raw=canonical(lookup).ljust(4097)).run(413)
    req = Request(routes[INSTALL+'-lookup'],lookup,raw=canonical(lookup).ljust(4096))
    req.answer = dict(receipt,duplicate=True)
    req.run(200)


def test_mcp_original_bytes_and_independent_admission_key(routes):
    for name, request in ((DISCOVERY,'d-discovery-request'),('row-model-read','d-meaning-read')):
        route, args = routes[name],fixture(request)
        doc, headers = dispatch(route,args)
        doc['IdempotencyKey'] = headers['Idempotency-Key'] = gw.uid()
        raw = json.dumps(args,separators=(',',':')).encode()
        assert raw != canonical(args)
        doc['RequestHash'] = digest(raw)
        req = Request(route,doc,headers,raw=canonical(doc).replace(canonical(args),raw))
        req.answer = fixture('d-meaning-metadata')
        engine = req.run(None if name == DISCOVERY else 200)
        if name == DISCOVERY:
            result = json.loads(engine.body)
            assert result['IdempotencyKey'] == doc['IdempotencyKey']
            assert result['Arguments']['idempotencyKey'] == args['idempotencyKey']
            assert result['RequestHash'] == digest(result['Arguments'])
            assert engine.request_context[b'ouf_meaning_admission'][b'requestHash'] == digest(raw).encode()
