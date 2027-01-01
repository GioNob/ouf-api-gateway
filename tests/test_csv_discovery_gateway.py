"""Task 106. In-memory HTTP peers and deployed Lua, no listener sockets."""
import base64
import copy
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from jsonschema import Draft7Validator, FormatChecker

from tests import test_row_model_gateway as gw, test_row_model_v2_gateway as v2
from tests.release_bundle_fixture import before_csv_policy, before_request_alignment, canonical_json, historical_ths_bundle
from tests.test_dispatch_schema_contract import wave2_dispatch_cases
from tests.test_execute_delegation import Denied, Engine, KEY, envelope, human, proof, workload
from tools.analysis_batch_mandate import DISCOVERY_BINDING_HEADER
from tools.analysis_batch_protocol import Denied as BatchDenied
from tools.analysis_batch_protocol import arguments, digest, exact, parse, table_arguments, verify_binding, wire

CSV = v2.vector('esempi/liste')
SOURCE = CSV['source']
UNIT = SOURCE['unitProfileRef']
TENANT = CSV['tenant']
PREVIEW = 'ouf.managed-source.preview'
SEARCH = 'ouf.semantic.search'
DISCOVERY = 'ouf.semantic.discovery'
SCOPES = ' '.join(sorted([PREVIEW, SEARCH, DISCOVERY]))
REVIEW = 'ouf.managed-source.onboarding.review.prepare'
CSV_READ = 'ouf.managed-source.onboarding.read'
CLASS = 'semantic.discovery.row-classes'
ASSESS = 'semantic.discovery.assess'
REMOTE = 'semantic.discovery.request'
PROFILE = dict(UNIT, schemaHash=UNIT['schemaHash'][7:], profileDigest=v2.H(SOURCE)[7:])
CATALOG = CSV['catalog']['hash'][7:]
ROW = 'urn:example:Class'
COLUMN = dict(ordinal=0, dataType='STRING', nonNullCount=2)
TARGET = dict(COLUMN, subjectRef=ROW, invalidCount=0)
CONTEXT = dict(profile=PROFILE, catalogHash=CATALOG, rowClassRef=ROW,
               targetContextDigest=v2.H(TARGET)[7:], targetProfile=TARGET)
ARGS = dict(analysisId=gw.BATCH, expectedRevision=1, candidate=dict(termRef=gw.uid()),
            target=dict(ordinal=0, subjectRef=ROW, path=['urn:example:property'],
                        transform=dict(id='IDENTITY', version=1, args={})))
CLASSES = dict(analysisId=gw.BATCH, profile=PROFILE, catalogHash=CATALOG, hints=[],
               profileSummary=dict(rowCount=2, columns=[dict(COLUMN, name='Identità')]))
QUERY = dict(intent='Identità', requestedArtifactType='PROPERTY', preferredLanguages=['it'])
REQUEST = dict(QUERY, idempotencyKey='batch:' + 'e' * 64, rowClass=ROW, description='Meaning')
BATCH = dict(contract='ouf.semantic.published-batch.v1', limitPerIntent=5,
             intents=[dict(QUERY, intentId='0', context=dict(domain=ROW))])
BASIS = {k: v for k, v in CSV.items() if k != 'result'}
MODEL = dict(practiceRef=gw.uid(), analysisId=CSV['analysisId'], expectedVersion=2)
ASSESSMENT = dict(MODEL, basis=BASIS)
PROPOSAL = dict(ASSESSMENT, batchId=gw.BATCH, commandKey=gw.uid())


@pytest.fixture(scope='module')
def routes(tmp_path_factory):
    return (gw.release_routes(tmp_path_factory, False, conversation=False),
            gw.release_routes(tmp_path_factory, True, conversation=False, v2=True))


class Peers(gw.Peers):
    def __init__(self, *, v2_enabled=True):
        super().__init__(dict(mode='BATCH_V1', unitProfileRef=UNIT, assetId=gw.uid(),
                              commandKey=gw.uid(), tableDiscoveryVersion=1))
        self.settings.row_model_v2_enabled = v2_enabled
        self.table = v2_enabled
        self.settings.owner_keys = dict(read=b'x'*64, discovery=b'y'*64)
        self.settings.max_result_bytes = 65536
        self.sent = []
        self.outage = False
        self.omit_work = False
        self.saved = {}
        self.remote = gw.uid()

    def restart(self):
        super().restart()
        self.api.semantic = self

    def evidence(self, raw):
        q = parse(raw)
        if self.outage:
            raise BatchDenied(503, 'ANALYSIS_AUTHORITY_UNAVAILABLE')
        fields = ('contract action installation issuer tenant subject client workload startRef mode assetId '
                  'profileId schemaHash commandKey scope analysisId generation version nonce')
        if self.table:
            fields += ' tableDiscoveryVersion'
        if q['action'] == 'dispatch':
            fields += ' operation argumentsHash attemptId'
            if q['operation'].split('.')[-1] in ('status', 'candidates'):
                fields += ' requestId'
        assert exact(q, fields) and q.get('tableDiscoveryVersion') == (1 if self.table else None)
        assert q['profileId'] == UNIT['profileId'] and q['assetId'] == self.plan['assetId']
        self.queries.append(q)
        result = dict(clockSynchronized=True, observedAtMs=self.now, validUntilMs=self.now + 10000,
                      requestHash=digest(raw), bound=True, phase=self.phase, analysisId=gw.BATCH,
                      policyEpoch=gw.EPOCH)
        op = q.get('operation')
        if not op or self.phase != 'FIRST_ROUND':
            return result
        if op == REMOTE:
            result['discoveryArgumentsHash'] = q['argumentsHash']
        elif op.endswith(('status', 'candidates')):
            # These reads use the original discovery receipt.
            result.update(self.saved)
            op = REMOTE
        if not self.omit_work and (self.table or op == REMOTE):
            if self.table:
                fingerprint = result.get('discoveryArgumentsHash', q['argumentsHash'])
                result['workRef'] = digest(wire([q['analysisId'], op, fingerprint]))
            else:
                result['workRef'] = digest(wire(['table.v1', q['analysisId'], ROW, 0, 0]))
        return result

    def post(self, path, raw, headers, *args, **kwargs):
        action = path.removeprefix(gw.AUTHORIZATION_PATH)
        q = parse(raw)
        self.calls.append((action, q))
        view = self.view.copy()
        if action == 'issue':
            fields = ('analysisId assetId profileId schemaHash issuer tenant subject client workload startRef '
                      'commandKey scope generation unitProfileRef issueKey expectedVersion policyEpoch')
            if self.table:
                fields += ' tableDiscoveryVersion'
            assert exact(q, fields) or exact(q, fields + ' proof')
            assert q['unitProfileRef'] == UNIT
            if self.table:
                assert q['tableDiscoveryVersion'] == 1
            stable = {k: v for k, v in q.items() if k != 'proof'}
            if 'proof' in q:
                assert exact(q['proof'], 'actorType mode phase authenticatedAtMs observedAtMs validUntilMs')
            previous = {k: v for k, v in self.calls[0][1].items() if k != 'proof'}
            if stable != previous:
                return 409, wire(dict(code='ISSUE_KEY_CONFLICT')), {}
            if self.table and 'proof' in q:
                self.view['tableDiscoveryVersion'] = q['tableDiscoveryVersion']
                view = self.view.copy()
        elif action == 'admit':
            fields = ('mandateRef generation expectedVersion analysisId workload policyEpoch operation '
                      'argumentsHash attemptId correlationId')
            assert exact(q, fields + (' requestId' if q['operation'].endswith(('status', 'candidates')) else ''))
            if view['state'] != 'ACTIVE':
                return 403, wire(dict(code='MANDATE_REVOKED')), {}
            view['receiptContext'] = dict(issuer=gw.ISSUER, tenant=TENANT, subject=human()['sub'],
                                          client=human()['azp'], workload=gw.MCP, actorType='HUMAN',
                                          decisionRef='decision', acr='1', scope=SCOPES.split(),
                                          roles=[], validUntilMs=self.now + 5000)
        elif action == 'expire':
            assert exact(q, 'mandateRef generation analysisId expectedVersion reason correlationId tableDiscoveryVersion')
            assert q['tableDiscoveryVersion'] == self.calls[0][1]['tableDiscoveryVersion']
            self.view.update(state='EXPIRED', version=2)
            view = self.view
        else:
            assert action == 'read' and exact(q, 'mandateRef generation')
        return 200, wire(view), {}

    def send(self, path, raw, headers, limit, *, columns=False):
        doc = parse(raw)
        assess = path.endswith('/assess')
        if columns and 'rowCount' not in doc['Arguments']:
            assert doc.pop('verification') == 'PROFILE_VERIFIED'
        assert exact(doc, 'GatewayBindingRef CapabilityID Owner OperationClass Arguments Identity '
                     'AuthorizationDecisionRef CorrelationID IdempotencyKey AttemptID RequestHash MaxResultBytes'
                     + (' TableContext' if assess else ''))
        assert exact(doc['Identity'], 'ServicePrincipalID PrincipalID TenantID ActorType AuthenticationContextRef')
        assert doc['Identity']['TenantID'] == TENANT and doc['Identity']['ActorType'] == 'HUMAN'
        family = 'read' if 'consultation' in path else 'discovery'
        assert set(headers) == {'Content-Type', 'X-Correlation-ID', 'X-Tool-Attempt-ID', 'Idempotency-Key',
                                f'X-OUF-Semantic-{family.title()}-Receipt'}
        receipt = verify_binding(headers[f'X-OUF-Semantic-{family.title()}-Receipt'],
                                 self.settings.owner_keys[family], f'ouf-semantic-{family}-owner-v1', 'invalid')
        assert receipt['bodyHash'] == digest(raw) and receipt['path'] == path
        expected = v2.H(doc['Arguments'])[7:] if self.table else digest(wire(doc['Arguments']))
        assert doc['RequestHash'] == self.calls[-1][1]['argumentsHash'] == expected
        if assess:
            assert doc['TableContext'] == getattr(self, 'expected_context', CONTEXT) and doc['OperationClass'] == 'COMMAND'
        self.sent.append(doc)
        args = doc['Arguments']
        if path.endswith('/request'):
            expected = REQUEST if self.table else QUERY
            assert args == dict(expected, idempotencyKey=headers['Idempotency-Key'])
            result = dict(requestId=self.remote)
        elif path.endswith('/status'):
            assert args == dict(requestId=self.remote)
            result = dict(requestId=self.remote, state='SUCCEEDED', attemptCount=1, recoveryState='ACTIVE',
                          nextAttemptAt=None, budgetDeadline='2026-01-15T09:30:00Z', createdAt='2026-01-15T09:00:00Z',
                          completedAt='2026-01-15T09:00:03Z', candidateCount=0, completedCandidateCount=0,
                          sourceProviderIds=[], excludedCandidates=dict(CANDIDATE_RDF_INVALID=0, CANDIDATE_RDF_BOUND=0,
                          CANDIDATE_FETCH_DENIED=0, CANDIDATE_NAMESPACE_EXCLUDED=0), allowedActions=['NONE'])
        elif path.endswith('/candidates'):
            assert args == dict(requestId=self.remote)
            result = []
        elif path.endswith('/row-classes'):
            assert args == CLASSES
            result = dict(catalogHash=CATALOG, candidates=[], recommendedRef=None)
        elif path.endswith('/search-batch') and hasattr(self, 'column_response'):
            assert columns and args == self.expected_args
            return 200, self.column_response, {}
        elif path.endswith('/search-batch'):
            assert args in (BATCH, dict(BATCH, publicationSetId=CSV['catalog']['publicationSetId']))
            result = dict(contract=BATCH['contract'], results=[
                dict(intentId='0', state='MATCH', hasMore=False, hits=[
                    dict(semanticId=ARGS['target']['path'][0], semanticVersion='1.0.0',
                         revisionId=ARGS['candidate']['termRef'], publicationSetId=CSV['catalog']['publicationSetId'],
                         score=100, reasons=['LEXICAL_MATCH'])])])
        else:
            assert assess and args == getattr(self, 'expected_args', ARGS)
            result = dict(verdict='FIT', assessRef=gw.uid(), bindingHash='f'*64, expiresAt='2026-01-15T10:00:00Z',
                          evidence=[dict(code='IDENTITY_TRANSFORM', ordinal=0, details=dict(version=1))],
                          gaps=[], reasonCodes=[])
        return 200, wire(result), {}

    def start(self, routes, status=200):
        signed = gw.sign(routes, self.plan, claims=dict(human(), scope=SCOPES, auth_time=970, tenant_id=TENANT))
        pending = self.request('prepare', dict(startProof=signed))
        self.issue = dict(mandateRef=pending['mandateRef'], startBinding=pending['startBinding'], generation=1,
                          commandKey=self.plan['commandKey'], analysisId=gw.BATCH, policyEpoch=gw.EPOCH)
        active = self.request('issue', dict(self.issue, startProof=signed), status)
        if status != 200:
            return
        self.read = {k: active[k] for k in ('mandateRef', 'generation', 'mandateBinding')}

    def dispatch(self, name, args, status=200, **extra):
        return self.request('dispatch', dict(self.read, analysisId=gw.BATCH, operation=name, arguments=args,
                                             attemptId=gw.uid(), correlationId=gw.uid(), **extra), status)


def test_c03_c04_c05_c07_c08_restart_recovery_and_fencing(routes):
    peers = Peers()
    peers.start(routes)
    peers.restart()
    assert peers.request('read', peers.read)['tableDiscoveryVersion'] == 1
    with ThreadPoolExecutor(2) as pool:
        copies = list(pool.map(lambda _: peers.request('issue', peers.issue), range(2)))
    assert all(x['mandateBinding'] == peers.read['mandateBinding'] for x in copies)
    peers.request('issue', dict(peers.issue, analysisId='b'*64), 409)
    peers.dispatch(CLASS, CLASSES)
    peers.dispatch('semantic.search.batch', BATCH)
    peers.dispatch(ASSESS, ARGS, tableContext=CONTEXT)
    peers.dispatch(REMOTE, REQUEST)
    peers.saved = dict(discoveryArgumentsHash=peers.queries[-1]['argumentsHash'],
                       discoveryBinding=peers.last_headers[DISCOVERY_BINDING_HEADER.lower()])
    peers.restart()
    for name in ('status', 'candidates'):
        peers.dispatch('semantic.discovery.' + name, dict(requestId=peers.remote))
    # A stale job receipt must never authorize another requestId.
    peers.dispatch('semantic.discovery.status', dict(requestId=gw.uid()), 403)
    # Simulate the old job evidence being returned for a changed intent.
    evidence = peers.evidence
    peers.evidence = lambda raw: dict(evidence(raw), discoveryArgumentsHash=peers.saved['discoveryArgumentsHash'])
    peers.dispatch(REMOTE, dict(REQUEST, description='changed'), 409)
    peers.evidence = evidence
    peers.phase = 'CANCELLED'
    peers.dispatch(CLASS, CLASSES, 403)
    assert peers.request('read', peers.read)['state'] == 'EXPIRED'
    assert len(peers.sent) == 6


def test_worker_denials(routes):
    peers = Peers()
    peers.start(routes)
    for name in ('semantic.discovery.adopt', 'source.analysis.confirm'):
        peers.dispatch(name, {}, 403)
    for change in (dict(profileRef=PROFILE), dict(profile=dict(PROFILE, profileVersion=2)),
                   dict(profileSummary=dict(rowCount=1, columns=[dict(COLUMN, name='x')])),
                   dict(analysisId='1'*64), dict(profile=dict(PROFILE, unknown=1))):
        peers.dispatch(CLASS, dict(CLASSES, **change), 400)
    for change in (dict(candidate=dict(termRef=ROW)), dict(candidate=dict(ARGS['candidate'], requestId=gw.uid())),
                   dict(target=dict(ARGS['target'], transform=dict(id='identity', version=1, args={}))),
                   dict(TableContext=CONTEXT)):
        peers.dispatch(ASSESS, dict(ARGS, **change), 400, tableContext=CONTEXT)
    peers.dispatch(ASSESS, ARGS, 400)
    peers.dispatch(ASSESS, ARGS, 400, tableContext=dict(CONTEXT, targetContextDigest='0'*64))
    peers.dispatch(REMOTE, dict(REQUEST, sample=['x']), 400)
    peers.omit_work = True
    peers.dispatch(CLASS, CLASSES, 503)
    peers.dispatch(ASSESS, ARGS, 503, tableContext=CONTEXT)
    peers.settings.row_model_enabled = False
    peers.restart()
    peers.dispatch(CLASS, CLASSES, 403)
    assert not peers.sent


def test_live_catalog_batch_binds_only_the_optional_pin(routes):
    peers = Peers()
    peers.start(routes)
    pin = CSV['catalog']['publicationSetId']
    pinned = dict(BATCH, publicationSetId=pin)
    with pytest.raises(BatchDenied):
        arguments('semantic.search.batch', pinned)
    batch_route = routes[1]['mcp-semantic-search-batch']
    schema = batch_route['plugins']['request-validation']['body_schema']['properties']['Arguments']
    check = Draft7Validator(schema, format_checker=FormatChecker())
    _, accepted, rejected = wave2_dispatch_cases(list(routes[1].values()))[batch_route['uri']]
    assert all(check.is_valid(candidate) for candidate in accepted)
    assert not any(check.is_valid(candidate) for candidate in rejected)
    assert check.is_valid(pinned)
    for bad in (None, '', pin + '\n', pin.replace('-', ''), 'A' + pin[1:], 1, [pin]):
        peers.dispatch('semantic.search.batch', dict(BATCH, publicationSetId=bad), 400)
    for extra in ('terms', 'published', 'generation'):
        peers.dispatch('semantic.search.batch', dict(pinned, **{extra: []}), 400)
    peers.dispatch(CLASS, dict(CLASSES, publicationSetId=pin), 400)
    peers.dispatch(ASSESS, dict(ARGS, published=None), 400, tableContext=CONTEXT)
    assert not peers.sent
    for args in (BATCH, pinned):
        peers.dispatch('semantic.search.batch', args)
        assert peers.sent[-1]['RequestHash'] == v2.H(args)[7:]
    assert peers.sent[0]['RequestHash'] != peers.sent[1]['RequestHash']


def test_live_catalog_returns_publication_and_term_receipts_unchanged(routes):
    peers = Peers()
    peers.start(routes)
    send = peers.send
    pin = dict(semanticId=ROW, semanticVersion='1.0.0', revisionId=gw.uid(),
               publicationSetId=CSV['catalog']['publicationSetId'])
    for name, args, extra, response in (
        (CLASS, CLASSES, {}, dict(catalogHash=CATALOG, recommendedRef=ROW, candidates=[
            dict(classRef=ROW, publicationRef=pin, published=pin)])),
        (ASSESS, ARGS, dict(tableContext=CONTEXT), dict(verdict='FIT', published=None, terms=[
            dict(semanticId=ROW, artifactType='CLASS', role='ROW_CLASS', published=pin,
                 assessRef=gw.uid(), bindingHash='4'*64),
            dict(semanticId=ARGS['target']['path'][0], artifactType='PROPERTY', role='COLUMN',
                 published=None, assessRef=gw.uid(), bindingHash='5'*64)])),
    ):
        def reply(*params, **kwargs):
            send(*params, **kwargs)  # verify the signed request at the peer
            return 200, wire(response), {}
        peers.send = reply
        assert peers.dispatch(name, args, **extra) == response


def test_remote_candidate_and_context_checks():
    binding = dict(analysisId=gw.BATCH, unitProfileRef=UNIT, schemaHash=PROFILE['schemaHash'])
    args = dict(ARGS, candidate=dict(requestId=gw.uid(), candidateId=gw.uid()))
    assert table_arguments(ASSESS, args, CONTEXT, binding) == v2.H(args)[7:]
    for changes in (dict(ordinal=1), dict(subjectRef='urn:example:Other')):
        target = dict(TARGET, **changes)
        with pytest.raises(BatchDenied):
            table_arguments(ASSESS, args, dict(CONTEXT, targetProfile=target, targetContextDigest=v2.H(target)[7:]),
                            binding)


def service(route, caller, scope, body=None, *, source=SOURCE['sourceId'], token=None, **kw):
    claims = dict(workload(), tenant_id=TENANT, azp=route['labels']['ouf-' + caller + '-workload'], scope=scope,
                  source_id=source)
    return gw.mediate(route, {**claims, **(token or {})}, body, kw.pop('headers', {}), **kw)


PIN_READ = 'ouf.onboarding.row-model.pin.read'
SELECTORS = '?profileId=' + UNIT['profileId'] + '&profileVersion=' + str(UNIT['profileVersion'])
PIN_QUERY = (SELECTORS + '&practiceRef=' + gw.uid() + '&batchId=' + gw.BATCH
             + '&analysisId=' + gw.uid() + '&expectedRevision=0')


@pytest.mark.parametrize('action', ['pin', 'source'])
def test_private_pin(routes, action):
    route = routes[1]['row-model-' + action]
    assert route['uri'] == gw.ONBOARDING + action and route['methods'] == ['GET']
    if action == 'source':
        assert int(route['labels']['ouf-owner-response-limit']) == 2**21
    target = route['uri'] + SELECTORS
    identity = dict(human(), tenant_id=TENANT, scope=PREVIEW)
    delegation = proof(identity)

    def get(uri=target, caller='mcp', credential=delegation, headers=None, **kw):
        h = {'X-OUF-Source-Api-Receipt': 'forged', **(headers or {})}
        if credential is not None:
            h['X-OUF-Delegation'] = credential
        return service(route, caller, PIN_READ, uri=uri, headers=h, source=None, **kw)

    for bad in (None, delegation + 'x', proof(dict(identity, scope=CSV_READ)), proof(dict(identity, scope=PIN_READ)),
                proof(dict(identity, tenant_id=gw.uid())), proof(dict(identity, ouf_actor_type='SERVICE')),
                [delegation, delegation]):
        with pytest.raises(Denied):
            get(credential=bad)
    if action == 'source':
        with pytest.raises(Denied):
            get(caller='semantic', credential=None)
    else:
        assert get(caller='semantic', credential=None).headers.keys() == {b'authorization'}
    for bad in (target + '&profileVersion=1', target + '&profileId=' + UNIT['profileId'],
                target + '&x=1', target[:-1] + '0', target.replace('Id=', 'Id=x'),
                target.replace('&', '&&'), target.replace('&', ';'), target.replace('Id=', '%49d='),
                target[:-1] + '01', target[:-1] + '2147483648', target + '#', target + '&',
                route['uri'] + '?profileVersion=1&profileId=' + UNIT['profileId']):
        with pytest.raises(Denied):
            get(bad)
    for kw in (dict(certificate='onboarding'), dict(headers={'Idempotency-Key': 'x'}), dict(raw=b'{}')):
        with pytest.raises(Denied):
            get(**kw)
    sent = get()
    assert sent.headers.keys() == {b'authorization', b'x-ouf-source-api-receipt'} and not sent.body
    claims = parse(base64.urlsafe_b64decode(sent.headers[b'authorization'].split(b'.')[1] + b'=='))
    assert claims['tenant_id'] == TENANT and 'source_id' not in claims
    receipt = verify_binding(sent.headers[b'x-ouf-source-api-receipt'].decode(), gw.OWNER_KEY.encode(),
                             'ouf-source-api-owner-v1', 'invalid')
    assert receipt['purpose'] == 'source-api-owner' and receipt['method'] == 'GET'
    assert receipt['path'] == target and receipt['bodyHash'] == digest(b'')
    assert receipt['scope'] == PREVIEW
    assert receipt['capability'] == PIN_READ and receipt['subject'] == identity['sub']
    assert receipt['tenant'] == TENANT and receipt['workload'] == gw.MCP
    assert receipt['exp'] == 1030 and 'idempotencyKey' not in receipt


def test_d147_get_owner_rechecks_source_rule_and_revocation(routes):
    route = routes[1]['row-model-source']
    identity = dict(human(), tenant_id=TENANT, scope=PREVIEW)
    a = route['uri'] + SELECTORS
    b = a.replace(UNIT['profileId'], gw.uid())
    registry = {a: gw.uid(), b: gw.uid()}
    allowed, denied = set(), set()

    def call(target):
        sent = service(route, 'mcp', PIN_READ, uri=target, source=None, headers={'X-OUF-Delegation': proof(identity)})
        return sent.headers[b'x-ouf-source-api-receipt'].decode()

    def owner(target, signed):
        # Simulated Onboarding decisions, using real Gateway receipts.
        r = verify_binding(signed, gw.OWNER_KEY.encode(), 'ouf-source-api-owner-v1', 'invalid')
        rule = (r['tenant'], r['workload'], r['capability'])
        if (r['path'] != target or r['subject'] != identity['sub'] or rule not in allowed
                or registry[target] in denied):
            raise PermissionError
        return registry[target]

    with pytest.raises(PermissionError):
        owner(a, call(a))
    allowed.add((TENANT, gw.MCP, PIN_READ))
    assert owner(a, call(a)) != owner(b, call(b))
    with pytest.raises(PermissionError):
        owner(b, call(a))
    denied.add(registry[b])
    with pytest.raises(PermissionError):
        owner(b, call(b))
    assert owner(a, call(a)) == registry[a]
    allowed.clear()
    with pytest.raises(PermissionError):
        owner(a, call(a))


def test_c15_c16_exact_scope_and_headers(routes):
    for action, caller, scope, body in (
            ('catalog', 'onboarding', 'ouf.semantic.row-model.read', None),
            ('assess', 'onboarding', 'ouf.semantic.row-model.assess', ASSESSMENT),
            ('csv-evidence', 'semantic', 'ouf.onboarding.row-model.evidence.read', v2.request('csv-evidence')['body']),
            ('codelist', 'onboarding', 'ouf.semantic.row-model.assess', v2.request('codelist')['body'])):
        route = routes[1]['row-model-' + action]
        def call(token=scope, doc=body, **kw):
            kw.setdefault('source', body.get('sourceId', SOURCE['sourceId']) if body else None)
            return service(route, caller, token, doc, **kw)
        call()
        for extra in (' other', ' ' + scope):
            with pytest.raises(Denied):
                call(token=scope + extra)
        for headers in ({'Idempotency-Key': 'x'}, {'Accept': ['one', 'two']}):
            with pytest.raises(Denied):
                call(headers=headers)
        if body:
            with pytest.raises(Denied):
                call(doc=dict(body, extra=1))
        else:
            with pytest.raises(Denied):
                call(doc={})
    with pytest.raises(Denied):
        service(routes[1]['row-model-assess'], 'onboarding', 'ouf.semantic.row-model.assess',
                ASSESSMENT, source='other')


def delegated(route, cap, args, *, context=None, source=SOURCE['sourceId'], scope=None, padding=0,
              maximum=65536, request_hash=None, **kw):
    read = cap in ('ouf.semantic.consultation.read', CSV_READ, 'ouf.source.api.read')
    body = envelope()
    body.update(Owner='semantic' if cap.startswith('ouf.semantic.') else 'onboarding',
                GatewayBindingRef='capability://' + cap, CapabilityID=cap, Arguments=args,
                IdempotencyKey=args.get('commandKey', gw.uid()), OperationClass='READ' if read else 'COMMAND',
                RequestHash=request_hash or v2.H(args)[7:], MaxResultBytes=maximum)
    body['Identity']['TenantID'] = TENANT
    if context is not None:
        body['TableContext'] = context
    required = DISCOVERY if cap.startswith(DISCOVERY + '.') else cap
    headers = {'X-OUF-Delegation': proof(dict(human(), tenant_id=TENANT, scope=scope or required)),
               'X-Correlation-ID': body['CorrelationID'], 'X-Tool-Attempt-ID': body['AttemptID'],
               'Idempotency-Key': body['IdempotencyKey']}
    kw.setdefault('raw', json.dumps(body, indent=1).encode().ljust(padding))
    typed = 'readerProofsContract' in args or args.get('target', {}).get('transform', {}).get('id', 'IDENTITY') != 'IDENTITY'
    length = kw.pop('length', str(len(kw['raw'])) if typed else None)
    if length is not None:
        headers['Content-Length'] = length
    return service(route, 'mcp', required, body, source=source, headers=headers, **kw)


PRIVATE_CSV_CASES = [
    ('create', 'ouf.managed-source.onboarding.create',
     dict(assetId=gw.uid(), unitProfileRef=UNIT, commandKey=gw.uid(), contract=CSV['contract']), None),
    ('managed-review-prepare', REVIEW,
     dict(sourceId=SOURCE['sourceId'], onboardingVersionId=gw.uid(), expectedVersion=1, commandKey=gw.uid(),
          unitProfileRef=UNIT, rowModelBinding=dict(contract=CSV['contract'], batchId=gw.BATCH,
                                                   analysisId=MODEL['analysisId'])), None),
    ('propose', REVIEW, PROPOSAL, None),
    ('read', CSV_READ, dict(batchId=gw.BATCH, analysisId=MODEL['analysisId'], practiceRef=MODEL['practiceRef'],
                            contract=CSV['contract'], unitProfileRef=UNIT, view='ROW_MODEL'), None),
    ('reconcile', CSV_READ, dict(batchId=gw.BATCH, analysisId=MODEL['analysisId'], operation='PROPOSE',
                                  commandKey=PROPOSAL['commandKey'], requestHash=v2.H(['PROPOSE', PROPOSAL])), None),
    ('discovery-assess', 'ouf.' + ASSESS, ARGS, CONTEXT),
    ('adopt', DISCOVERY + '.adopt', dict(assessRef=gw.uid(), analysisId=gw.BATCH, commandKey=gw.uid()),
     dict(profileDigest=PROFILE['profileDigest'], catalogHash=CATALOG, rowClassRef=ROW)),
    ('get', 'ouf.semantic.consultation.read', dict(semanticId=ROW, revisionId=gw.uid(), publicationSetId=gw.uid()), None),
]


@pytest.mark.parametrize('action,cap,args,context', PRIVATE_CSV_CASES)
def test_d147_private_csv_dispatch(routes, action, cap, args, context):
    route = routes[1]['row-model-' + action]
    sent = delegated(route, cap, args, context=context, source=None)
    assert parse(sent.body)['Arguments'] == args
    with pytest.raises(Denied):
        delegated(route, cap, args, context=context, source='')
    required = DISCOVERY if cap.startswith(DISCOVERY + '.') else cap
    for bad in (dict(scope=None), dict(scope=required + ' ' + required), dict(scope=required + ' extra'),
                dict(scope='other'), dict(aud='other'), dict(tenant_id=gw.uid()), dict(sub=None),
                dict(azp=route['labels']['ouf-semantic-workload']), dict(client_id='other'), dict(exp=1000)):
        with pytest.raises(Denied):
            delegated(route, cap, args, context=context, source=None, token=bad)
    with pytest.raises(Denied):
        delegated(route, cap, args, context=context, source=None, certificate='semantic')


@pytest.mark.parametrize('action,caller', [('pin', 'mcp'), ('pin', 'semantic'), ('source', 'mcp')])
def test_d147_get_identity(routes, action, caller):
    route = routes[1]['row-model-' + action]
    headers = {'X-OUF-Delegation': proof(dict(human(), tenant_id=TENANT, scope=PREVIEW))} if caller == 'mcp' else {}
    for bad in (dict(token=dict(scope=PIN_READ + ' extra')), dict(token=dict(scope=PIN_READ + ' ' + PIN_READ)),
                dict(token=dict(scope=None)), dict(token=dict(aud='other')), dict(token=dict(tenant_id=None)),
                dict(token=dict(client_id='other')), dict(token=dict(azp=route['labels']['ouf-onboarding-workload'])),
                dict(mtls=False), dict(certificate='onboarding'), dict(token=dict(exp=1000))):
        with pytest.raises(Denied):
            service(route, caller, PIN_READ, uri=route['uri'] + SELECTORS, headers=headers, source=None, **bad)


def test_d147_api_dispatch_still_needs_source(routes):
    intent = v2.vector('intento')
    proposal = intent['propose']
    common = dict(batchId=proposal['batchId'], analysisId=proposal['analysisId'], unitProfileRef=gw.UNIT)
    intent.update(project=dict(common, expectedVersion=0),
                  read=dict(common, practiceRef=proposal['practiceRef'], contract=CSV['contract'], view='ROW_MODEL'))
    for action, args in intent.items():
        route = routes[1]['row-model-' + action]
        cap = 'ouf.source.api.' + ('prepare' if action in ('project', 'propose') else 'read')
        delegated(route, cap, args, scope=v2.RIGHTS)
        with pytest.raises(Denied):
            delegated(route, cap, args, scope=v2.RIGHTS, source=None)
        with pytest.raises(Denied):
            delegated(route, cap, args, scope=v2.RIGHTS, token=dict(scope=cap + ' extra'))


def test_c10_adopt_and_published(routes):
    route = routes[1]['row-model-adopt']
    assert route['plugins']['proxy-rewrite']['uri'] == '/api/semantic/v1/proposal-commands/adopt'
    args = dict(assessRef=gw.uid(), analysisId=gw.BATCH, commandKey=gw.uid())
    context = dict(profileDigest=PROFILE['profileDigest'], catalogHash=CATALOG, rowClassRef=ROW)
    cap = DISCOVERY + '.adopt'
    engine = delegated(route, cap, args, context=context)
    receipt = verify_binding(engine.headers[b'x-ouf-semantic-proposal-receipt'].decode(), gw.OWNER_KEY.encode(),
                             'ouf-semantic-proposal-owner-v1', 'invalid')
    assert receipt['bodyHash'] == digest(engine.body)
    adopted = delegated(route, cap, args, context=context, source=None)
    assert parse(adopted.body)['Arguments'] == args
    for invalid in ('x', 'csv-1-class-41', '', 'bad key', 'k' * 129, 'bad\n'):
        with pytest.raises(Denied, match='400'):
            delegated(route, cap, dict(args, commandKey=invalid), context=context, source=None)
    with pytest.raises(Denied, match='400'):
        delegated(route, cap, args, context=context, request_hash=v2.H([args, context])[7:])
    for invalid, ctx in ((args, None), (args, dict(context, extra=True)), (dict(args, **context), None)):
        with pytest.raises(Denied):
            delegated(route, cap, invalid, context=ctx)
    get = routes[1]['row-model-get']
    assert get['plugins']['proxy-rewrite']['uri'] == '/api/internal/v1/semantic/consultation/get'
    ref = dict(semanticId=ROW, revisionId=gw.uid(), publicationSetId=gw.uid())
    delegated(get, 'ouf.semantic.consultation.read', ref)
    with pytest.raises(Denied):
        delegated(get, 'ouf.semantic.consultation.read', dict(ref, extra=1))


def test_get_receipts_distinguish_csv_from_ordinary_consultation(routes):
    private, ordinary = routes[1]['row-model-get'], routes[1]['mcp-semantic-get']
    cap = 'ouf.semantic.consultation.read'
    ref = dict(semanticId=ROW, revisionId=gw.uid(), publicationSetId=gw.uid())
    csv = delegated(private, cap, ref, source=None)
    body = parse(csv.body)
    headers = {'X-OUF-Delegation': proof(dict(human(), tenant_id=TENANT, scope='ouf.semantic.read')),
               'X-Correlation-ID': body['CorrelationID'], 'X-Tool-Attempt-ID': body['AttemptID'],
               'Idempotency-Key': body['IdempotencyKey']}
    regular = Engine(dict(workload(), tenant_id=TENANT), headers, body, uri=ordinary['uri'])
    regular.body = csv.body
    gw.execute(regular, ordinary, ('serverless-pre-function', 'serverless-post-function'), reencode=True)

    def receipt(engine):
        signed = verify_binding(engine.headers[b'x-ouf-semantic-read-receipt'].decode(), KEY.encode(),
                                'ouf-semantic-read-owner-v1', 'invalid')
        assert signed.pop('bodyHash') == digest(engine.body)
        return signed

    normal, verification = receipt(regular), receipt(csv)
    assert parse(regular.body) == body
    assert normal['purpose'] == 'semantic-read-owner'
    assert verification == dict(normal, purpose='semantic-row-model-read-owner', scope=cap)


def test_129_mixed_review_reaches_semantic_without_reclassifying_columns(routes):
    model = v2.vector('casi-riferimento/esclusione')['model']
    model.pop('result')
    model['plan']['roots']['dataset'] = 'http://www.w3.org/ns/dcat#Dataset'
    for leaf in model['plan']['leaves']:
        opened = leaf['field'] == 'titolo'
        leaf.update(dataAccessLabel='OPEN' if opened else 'RESTRICTED',
                    accessReason='Apertura esplicita in THS.' if opened else 'Riservata per difetto.',
                    policyRef='urn:ouf:csv:access:v1')
    request = dict(MODEL, analysisId=model['analysisId'], basis=model)
    route = routes[1]['row-model-assess']
    forwarded = service(route, 'onboarding', 'ouf.semantic.row-model.assess', request, source=None)
    assert parse(forwarded.body) == request
    del model['plan']['leaves'][-1]['dataAccessLabel']
    with pytest.raises(Denied):
        service(route, 'onboarding', 'ouf.semantic.row-model.assess', request, source=None)


def test_create_and_propose_csv(routes):
    create = routes[1]['row-model-create']
    assert create['plugins']['proxy-rewrite']['uri'] == '/api/internal/v1/onboarding/managed-file-mcp/create'
    args = dict(assetId=gw.uid(), unitProfileRef=UNIT, commandKey=gw.uid(), contract=CSV['contract'])
    delegated(create, 'ouf.managed-source.onboarding.create', args)
    route = routes[1]['row-model-propose']
    sent = delegated(route, REVIEW, PROPOSAL, padding=2**21)
    receipt = verify_binding(sent.headers[b'x-ouf-source-api-receipt'].decode(), gw.OWNER_KEY.encode(),
                             'ouf-source-api-owner-v1', 'bad')
    assert receipt['bodyHash'] == digest(sent.body) and receipt['capability'] == REVIEW
    for changes in (dict(padding=2**21+1), dict(scope='ouf.source.api.prepare'), dict(source='wrong'),
                    dict(certificate='semantic')):
        with pytest.raises(Denied):
            delegated(route, REVIEW, PROPOSAL, **changes)
    for basis in (CSV, dict(BASIS, tenant='other'), dict(BASIS, source=dict(SOURCE, mode='SCHEMA')),
                  dict(BASIS, grant={}), dict(BASIS, plan=dict(BASIS['plan'], extra='x'))):
        with pytest.raises(Denied):
            delegated(route, REVIEW, dict(PROPOSAL, basis=basis))
    assert 'row-model-create' not in routes[0]
    assert 'row-model-pin' not in routes[0]


def test_outage_restart_revocation_and_historical_binding(routes):
    peers = Peers()
    peers.start(routes)
    peers.outage = True
    peers.dispatch(CLASS, CLASSES, 503)
    assert len(peers.calls) == 1
    peers.now += 3 * 3600_000
    peers.outage = False
    peers.restart()
    peers.dispatch(CLASS, CLASSES)
    peers.view.update(state='REVOKED', version=2)
    peers.restart()
    peers.dispatch(ASSESS, ARGS, 403, tableContext=CONTEXT)
    assert len(peers.sent) == 1
    assert peers.request('read', peers.read)['state'] == 'REVOKED'
    peers.view['expiresAtMs'] += 1000
    peers.request('read', peers.read, 502)
    peers.view['expiresAtMs'] -= 1000
    del peers.view['tableDiscoveryVersion']
    peers.request('read', peers.read, 502)
    # A compact start from the historical listener never conveyed six rights.
    plan = dict(peers.plan, unitProfileRef=dict(gw.UNIT, unitRef='table:0'))
    old = gw.Peers(plan, enabled=False)
    signed = gw.sign(routes, plan, enabled=False)
    pending = old.request('prepare', dict(startProof=signed))
    active = old.request('issue', dict(mandateRef=pending['mandateRef'], startBinding=pending['startBinding'],
                                       commandKey=plan['commandKey'], generation=1, analysisId=gw.BATCH,
                                       policyEpoch=gw.EPOCH, startProof=signed))
    old.settings.row_model_enabled = True
    old.restart()
    old.request('dispatch', dict(mandateRef=active['mandateRef'], mandateBinding=active['mandateBinding'],
                                 generation=1, analysisId=gw.BATCH, operation=CLASS, arguments=CLASSES,
                                 attemptId=gw.uid(), correlationId=gw.uid()), 403)


def test_container_has_worker_schemas():
    root = Path(__file__).resolve().parents[1]
    inputs = ['tools/owner_timeouts.py', 'contracts/ouf.exchange-extensions.v1/deadlines.json'] + [f'schemas/semantic-table-{action}.json'
                                          for action in ('request-v1', 'assess-v1', 'assess-v2', 'row-classes-v1')]
    for name in inputs:
        assert (root / name).is_file()
        assert name in (root / 'deploy/authority/Dockerfile').read_text()
        assert '!' + name in (root / 'deploy/authority/Dockerfile.dockerignore').read_text()


def test_strict_json_and_callback_matrix(routes):
    result = {k: v for k, v in CSV['result'].items() if k != 'approval'}
    manifest = v2.vector('catalogo')
    attest = dict(MODEL, model=dict(BASIS, result=result), manifest=manifest, generation='generation')
    changed = dict(eventId=gw.uid(), catalog=CSV['catalog'], generation='generation')
    for name, body, scope in [('attest', attest, 'ouf.onboarding.row-model.attest'),
                              ('catalog-changed', changed, 'ouf.onboarding.row-model.invalidate')]:
        route = routes[1]['row-model-' + name]
        service(route, 'semantic', scope, body)
        for kw in (dict(certificate='onboarding'), dict(headers={'Idempotency-Key': 'x'}),
                   dict(raw=b'{"generation":"x",' + wire(body)[1:])):
            with pytest.raises(Denied):
                service(route, 'semantic', scope, body, **kw)
    for name in ('ingestion-mapping-compatibility', 'udp-mapping-compatibility'):
        with pytest.raises(Denied):
            v2.forward(routes, name, headers={'Idempotency-Key': gw.uid()}, **v2.request(name))
    route = routes[1]['row-model-assess']
    for raw in (wire(ASSESSMENT).replace(b'"expectedVersion":2', b'"expectedVersion":2.0'),
                wire(ASSESSMENT).replace(b'"expectedVersion":2', b'"expectedVersion":9007199254740992'),
                wire(ASSESSMENT).replace(b'"expectedVersion":2', b'"expectedVersion":1,"expectedVersion":2')):
        with pytest.raises(Denied):
            service(route, 'onboarding', 'ouf.semantic.row-model.assess', ASSESSMENT, raw=raw)


def test_closed_headers_and_unchanged_api_limit(routes):
    catalog = routes[1]['row-model-catalog']
    sent = service(catalog, 'onboarding', 'ouf.semantic.row-model.read',
                   headers={'X-Extra': 'drop', 'Accept': 'application/json', 'X-Correlation-ID': 'flow'})
    assert sent.headers.keys() == {b'authorization', b'accept', b'x-correlation-id'}
    args = v2.vector('intento')['propose']
    route = routes[1]['row-model-propose']
    delegated(route, 'ouf.source.api.prepare', args, padding=65536)
    with pytest.raises(Denied):
        delegated(route, 'ouf.source.api.prepare', args, padding=65537)
    with pytest.raises(Denied):
        delegated(route, 'ouf.source.api.prepare', PROPOSAL)
    with pytest.raises(Denied):
        delegated(route, REVIEW, args)
    body = delegated(route, REVIEW, PROPOSAL).body
    duplicate = body.replace(b'"basis":', b'"basis":{},"basis":')
    assert duplicate != body
    with pytest.raises(Denied):
        delegated(route, REVIEW, PROPOSAL, raw=duplicate)


def test_discovery_limits_untrusted_fields_and_inactive_start(routes):
    peers = Peers()
    with pytest.raises(Denied):
        gw.sign(routes, peers.plan, claims=dict(human(), scope=DISCOVERY, auth_time=970))
    peers.start(routes)
    for count, status in ((512, 200), (513, 400)):
        columns = [dict(COLUMN, ordinal=i, name=str(i)) for i in range(count)]
        sample = dict(CLASSES, profileSummary=dict(rowCount=2, columns=columns))
        if status == 200:
            assert table_arguments(CLASS, sample, None, dict(peers.plan, analysisId=gw.BATCH,
                                   schemaHash=PROFILE['schemaHash'])) == v2.H(sample)[7:]
        else:
            peers.dispatch(CLASS, sample, status)
    peers.dispatch(ASSESS, dict(ARGS, expectedRevision=1.0), 400, tableContext=CONTEXT)
    peers.dispatch(CLASS, dict(CLASSES, hints=[{'unknown': 1}]), 400)
    assert not peers.sent

@pytest.mark.parametrize('enabled,sha', [
    (False, '82a0ca0a1c986d00d09b2c222bcbc7d48e04f692fb859959f68b2123f7dffc8f'),
    (True, '991b28eee770a458feddbf2e83abc239c270f86a2e514f8cea016df76df8820d'),
])
def test_pre_csv_bundle_bytes(tmp_path, enabled, sha):
    gw.generate(tmp_path, '1'*40, '.github/workflows/ci.yml', '11', include_analysis_batch_start=True,
                include_source_api_conversation=True, include_row_model=enabled)
    bundle = json.loads((tmp_path / 'bundle.json').read_bytes())
    bundle['resources'] = before_request_alignment(bundle['resources'])
    bundle['resourcesSha256'] = digest(canonical_json(bundle['resources']))
    assert digest(canonical_json(bundle)) == sha


@pytest.mark.parametrize('where', ['hints', 'path', 'rowClass', 'column', 'target', 'counts', 'intent', 'samples'])
def test_semantic_boundaries(where):
    binding = dict(analysisId=gw.BATCH, unitProfileRef=UNIT, schemaHash=PROFILE['schemaHash'])
    def validate(bad):
        ctx = None
        if where in ('column', 'hints'):
            op, args = CLASS, copy.deepcopy(CLASSES)
            args['hints'] = ['x'] * (8 + int(bad and where == 'hints'))
            if bad and where == 'column':
                args['profileSummary']['columns'][0]['dataType'] = 'OTHER'
        elif where == 'samples':
            op, args = REMOTE, dict(REQUEST, sampleValues=['x' * (128 + int(bad))] * 8)
        elif where in ('rowClass', 'intent'):
            op, args = REMOTE, dict(REQUEST, rowClass='x' * (512 + int(bad and where == 'rowClass')))
            if bad and where == 'intent':
                args['intent'] = '   '
        else:
            op, args = ASSESS, copy.deepcopy(ARGS)
            target = dict(TARGET, invalidCount=2 + int(bad and where == 'counts'))
            if bad and where == 'target':
                target['dataType'] = 'OTHER'
            ctx = dict(CONTEXT, targetProfile=target, targetContextDigest=v2.H(target)[7:])
            args['target']['path'] = ['urn:p'] * (8 + int(bad and where == 'path'))
        return table_arguments(op, args, ctx, binding)
    assert validate(False)
    with pytest.raises(BatchDenied):
        validate(True)


def test_terms(routes):
    route = routes[1]['row-model-terms']
    assert route['uri'] == '/api/internal/v1/semantic/row-model/terms'
    scope = 'ouf.semantic.row-model.read'
    terms = [f'urn:t:{i:03}' for i in range(512)]
    doc = dict(catalog=CSV['catalog'], generation='test', terms=terms)
    def call(body=doc, token=scope, **kw):
        return service(route, 'onboarding', token, body, source=None, **kw)
    assert json.loads(call().body) == doc
    call(dict(doc, terms=['urn:\U00010000', 'urn:\ue000']))
    for bad in ([], terms[::-1], ['urn:a']*2, ['relative'], terms + ['urn:z'],
                ['urn:' + 'x'*2045], ['urn:\ue000', 'urn:\U00010000']):
        with pytest.raises(Denied):
            call(dict(doc, terms=bad))
    for kw in (dict(token=scope+' extra'), dict(headers={'Idempotency-Key': 'x'}),
               dict(body=dict(doc, unknown=1)), dict(certificate='mcp')):
        with pytest.raises(Denied):
            call(**kw)


def test_csv_reads(routes):
    read = dict(batchId=gw.BATCH, analysisId=MODEL['analysisId'], practiceRef=MODEL['practiceRef'],
                contract=CSV['contract'], unitProfileRef=UNIT, view='ROW_MODEL')
    lookup = dict(batchId=gw.BATCH, analysisId=MODEL['analysisId'], operation='PROPOSE',
                  commandKey=PROPOSAL['commandKey'], requestHash=v2.H(['PROPOSE', PROPOSAL]))
    for action, args in [('read', read), ('reconcile', lookup)]:
        route = routes[1]['row-model-' + action]
        sent = delegated(route, CSV_READ, args, maximum=2**21, padding=65536)
        receipt = verify_binding(sent.headers[b'x-ouf-source-api-receipt'].decode(), gw.OWNER_KEY.encode(),
                                 'ouf-source-api-owner-v1', 'invalid')
        assert receipt['capability'] == CSV_READ and receipt['bodyHash'] == digest(sent.body)
        assert parse(sent.body)['Arguments'] == args
        for changes in (dict(maximum=2**21+1), dict(scope='ouf.source.api.read'), dict(source=' '),
                        dict(padding=65537), dict(certificate='semantic')):
            with pytest.raises(Denied):
                delegated(route, CSV_READ, args, **changes)
        invalid = dict(args, unitProfileRef=gw.UNIT) if action == 'read' else dict(args, operation='PROJECT')
        for bad in (invalid, dict(args, extra=True)):
            with pytest.raises(Denied):
                delegated(route, CSV_READ, bad)
    with pytest.raises(Denied):
        delegated(routes[1]['row-model-read'], 'ouf.source.api.read', read)


def test_human_assess(routes):
    route = routes[1]['row-model-discovery-assess']
    assert route['uri'] == '/internal/capabilities/v1/execute/semantic/discovery/assess'
    cap = 'ouf.' + ASSESS
    sent = delegated(route, cap, ARGS, context=CONTEXT, maximum=131072)
    receipt = verify_binding(sent.headers[b'x-ouf-semantic-discovery-receipt'].decode(), gw.OWNER_KEY.encode(),
                             'ouf-semantic-discovery-owner-v1', 'invalid')
    assert receipt['bodyHash'] == digest(sent.body) and receipt['capability'] == cap
    assert receipt['path'] == route['plugins']['proxy-rewrite']['uri'] == '/api/internal/v1/semantic/discovery/assess'
    assert parse(sent.body)['RequestHash'] == v2.H(ARGS)[7:]
    with pytest.raises(Denied, match='400'):
        delegated(route, cap, ARGS, context=CONTEXT, request_hash=v2.H([ARGS, CONTEXT])[7:])
    bad = dict(TARGET, invalidCount=3)
    for context in (None, dict(CONTEXT, extra=True), dict(CONTEXT, targetContextDigest='0'*64),
                    dict(CONTEXT, targetProfile=bad, targetContextDigest=v2.H(bad)[7:])):
        with pytest.raises(Denied):
            delegated(route, cap, ARGS, context=context)
    for kw in (dict(certificate='semantic'), dict(scope=SEARCH), dict(source=' ')):
        with pytest.raises(Denied):
            delegated(route, cap, ARGS, context=CONTEXT, **kw)


def test_csv_dynamic_column_keys(routes):
    route = routes[1]['row-model-propose']
    proposal = copy.deepcopy(PROPOSAL)
    source = proposal['basis']['source']
    for name in ('url', 'origin', 'headers', 'token'):
        source['projection']['header'].append(name)
        for part in ('projection', 'observed'):
            columns = source[part]['columns']
            columns[name] = next(iter(columns.values())).copy()
    schema_hash = v2.H({k: source[k] for k in ('schemaVersion', 'projection')})
    source['schemaHash'] = source['unitProfileRef']['schemaHash'] = schema_hash
    delegated(route, REVIEW, proposal)
    source['projection']['columns']['url']['description'] = 'Bearer synthetic'
    with pytest.raises(Denied) as err:
        delegated(route, REVIEW, proposal)
    assert err.value.response_status == 422


def test_v1_only_d129(tmp_path_factory):
    from tools.analysis_batch_protocol import OPERATIONS
    routes = (None, gw.release_routes(tmp_path_factory, True, conversation=False))
    plan = dict(mode='BATCH_V1', commandKey=gw.uid(), unitProfileRef=dict(gw.UNIT, unitRef='table:0'),
                tableDiscoveryVersion=1, assetId=gw.uid())
    peers = gw.Peers(plan)
    signed = gw.sign(routes, plan, claims=dict(human(), scope=DISCOVERY, tenant_id=gw.TENANT, auth_time=970))
    pending = peers.request('prepare', dict(startProof=signed))
    assert 'tableMandate' not in peers.api.verify(pending['startBinding'], gw.START_BINDING)
    issue = dict(mandateRef=pending['mandateRef'], startBinding=pending['startBinding'], generation=1,
                 commandKey=plan['commandKey'], analysisId=gw.BATCH, policyEpoch=gw.EPOCH)
    active = peers.request('issue', dict(issue, startProof=signed))
    assert 'tableDiscoveryVersion' not in active
    peers.restart()
    assert peers.request('issue', issue) == active
    assert set(OPERATIONS) == {'semantic.search.batch', REMOTE, 'semantic.discovery.status',
                               'semantic.discovery.candidates'}
    legacy = Peers(v2_enabled=False)
    legacy.start(routes)
    legacy.restart()
    legacy.dispatch('semantic.search.batch', BATCH)
    legacy.dispatch(REMOTE, dict(QUERY, idempotencyKey=REQUEST['idempotencyKey']))
    legacy.saved = dict(discoveryArgumentsHash=legacy.queries[-1]['argumentsHash'],
                        discoveryBinding=legacy.last_headers[DISCOVERY_BINDING_HEADER.lower()])
    for name in ('status', 'candidates'):
        legacy.dispatch('semantic.discovery.' + name, dict(requestId=legacy.remote))
    assert [q['operation'] for action, q in legacy.calls if action == 'admit'] == list(OPERATIONS)
    for op in (CLASS, ASSESS):
        peers.request('dispatch', dict(mandateRef=active['mandateRef'], mandateBinding=active['mandateBinding'],
                      generation=1, analysisId=gw.BATCH, operation=op, arguments=CLASSES,
                      attemptId=gw.uid(), correlationId=gw.uid(), **({'tableContext': CONTEXT} if op == ASSESS else {})), 403)


def test_incomplete_or_legacy_peers_are_denied(routes):
    peers = Peers()
    peers.start(routes)
    peers.request('issue', dict(peers.issue, tableDiscoveryVersion=1), 400)
    peers.omit_work = True
    peers.dispatch(CLASS, CLASSES, 503)
    peers.dispatch(ASSESS, ARGS, 503, tableContext=CONTEXT)
    peers.dispatch('semantic.search.batch', BATCH, 503)
    assert not peers.sent


def test_missing_discriminator_on_issue(routes):
    peers = Peers()
    send = peers.post

    def old_view(*args, **kwargs):
        status, raw, headers = send(*args, **kwargs)
        view = parse(raw)
        view.pop('tableDiscoveryVersion', None)
        return status, wire(view), headers

    peers.api.authorization.post = old_view
    peers.start(routes, status=502)


def test_v2_off_after_prepare(routes):
    peers = Peers()
    peers.start(routes)
    peers.settings.row_model_v2_enabled = False
    peers.restart()
    peers.dispatch(CLASS, CLASSES, 403)
    assert not peers.sent


def test_old_signed_proof_cannot_upgrade_during_rollout(routes):
    peers = Peers()
    signed = gw.sign(routes, peers.plan, enabled=False, claims=dict(human(), scope=SCOPES, auth_time=970))
    pending = peers.request('prepare', dict(startProof=signed))
    assert 'tableMandate' not in peers.api.verify(pending['startBinding'], gw.START_BINDING)


def test_listener_context_without_sockets(monkeypatch):
    from unittest.mock import Mock
    from tools import analysis_batch_service as service

    config = dict(contract='ouf.analysis.batch.installation.v2', installationId='fixture', issuer=gw.ISSUER,
                  audience=gw.AUDIENCE, workload=gw.MCP, authorization={}, rights={}, semantic={}, mcpState={},
                  clockSkewMs=500, timeoutSeconds=3, readinessSeconds=10, maxResultBytes=65536, dispatchCapacity=2,
                  listen=dict(host='fixture', port=8443, caFile='', certFile='', keyFile='',
                              mcpCertSha256='a'*64, humanRelayCertSha256='b'*64), rowModelEnabled=True)
    for name in ('Authorization', 'HTTPS', 'tls_context'):
        monkeypatch.setattr(service, name, Mock())
    monkeypatch.setattr(service, 'credential', lambda _, key, env: digest(key.encode()))
    monkeypatch.setattr(service, 'Listener', lambda address, api, *args: api)
    for flags, enabled in (({}, False), (dict(rowModelV2Enabled=False), False), (dict(rowModelV2Enabled=True), True)):
        api, interval = service.application(dict(config, **flags))
        assert interval == 10 and api.config.row_model_v2_enabled is enabled
    assert api.config.csv_reader_proofs is False
    assert api.config.column_meaning is False
    columns, _ = service.application(dict(config, rowModelV2Enabled=True, columnMeaningEnabled=True))
    assert columns.config.column_meaning is True
    for invalid in (1, 'true', True):
        with pytest.raises(ValueError, match='columnMeaningEnabled'):
            service.application(dict(config, columnMeaningEnabled=invalid))
    enabled, _ = service.application(dict(config, rowModelV2Enabled=True, csvReaderProofsEnabled=True))
    assert enabled.config.csv_reader_proofs is True
    for invalid in (1, 'true', True):
        with pytest.raises(ValueError, match='csvReaderProofsEnabled'):
            service.application(dict(config, csvReaderProofsEnabled=invalid))
    with pytest.raises(ValueError, match='rowModelV2Enabled'):
        service.application(dict(config, rowModelV2Enabled=1))


def test_utf8_and_historical_fingerprints():
    from tools.analysis_batch_protocol import arguments
    query = dict(QUERY, intent='Identit\u00e0 Citt\u00e0 \u00e8 \U0001f600', idempotencyKey=REQUEST['idempotencyKey'])
    assert arguments(REMOTE, query) == digest(wire(query)) != v2.H(query)[7:]
    extended = dict(query, rowClass=ROW)
    assert table_arguments(REMOTE, extended, None, {}) == v2.H(extended)[7:] != digest(wire(extended))


@pytest.mark.parametrize('action', ['admit', 'expire'])
def test_authority_view_must_keep_table_version(routes, action):
    peers = Peers()
    peers.start(routes)
    del peers.view['tableDiscoveryVersion']
    if action == 'admit':
        peers.dispatch(CLASS, CLASSES, 502)
    else:
        peers.phase = 'CANCELLED'
        peers.request('expire', dict(peers.read, expectedVersion=1), 502)
    assert not peers.sent


@pytest.mark.parametrize('committed', [False, True])
def test_csv_lost_response_preserves_proposal_identity(routes, committed):
    from tests.test_csv_chat_projection import continuation
    from tests.test_csv_version import ask

    proposed = delegated(routes[1]['row-model-propose'], REVIEW, PROPOSAL)
    saved = parse(proposed.body)['Arguments']
    query = dict(operation='PROPOSE', analysisId=saved['analysisId'], batchId=saved['batchId'],
                 commandKey=saved['commandKey'], requestHash=v2.H(['PROPOSE', saved]), practiceRef=saved['practiceRef'])
    pin = dict(practiceRef=query['practiceRef'], sourceId=SOURCE['sourceId'], profileHash=v2.H(SOURCE))
    reply = continuation(pin, 'VERIFYING' if committed else 'UNKNOWN', int(committed), saved['expectedVersion'])
    reply.update(requestHash=query['requestHash'], status='SUCCEEDED' if committed else 'UNKNOWN')
    if not committed:
        reply['next'] = dict(contract='ouf.next-step.v1', action='BLOCKED', actor='AGENT', alternatives=[],
                             reasonCode='CSV_COMMAND_UNKNOWN',
                             userMessage='Verifica la richiesta originale con la stessa chiave e la stessa impronta. '
                                         'Non avviare un nuovo comando.')

    def reconcile(request):
        # A fresh Lua VM for each read, including two readers of the same lost reply.
        sent = delegated(routes[1]['row-model-reconcile'], CSV_READ, request, maximum=2**21)
        assert parse(sent.body)['Arguments'] == request
        status, body, _ = ask(sent, sent.owner_hook, reply)
        return status, json.loads(body)

    assert reconcile(query) == (200, reply)
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(reconcile, [query, query])) == [(200, reply)] * 2
    for changes in (dict(practiceRef=gw.uid()), dict(requestHash=v2.H(saved))):
        assert reconcile(dict(query, **changes))[0] == 502
    for changes in (dict(practiceRef='bad'), dict(commandKey='bad'), dict(requestHash='bad'), dict(extra=True)):
        with pytest.raises(Denied):
            reconcile(dict(query, **changes))


def test_interactive_unicode_and_closed_context(routes):
    route = routes[1]['row-model-discovery-assess']
    cap = 'ouf.' + ASSESS
    subject = 'urn:example:Citt\u00e0\U0001f600'
    target = dict(TARGET, subjectRef=subject)
    ctx = dict(CONTEXT, targetProfile=target, targetContextDigest=v2.H(target)[7:], rowClassRef=subject)
    args = dict(ARGS, target=dict(ARGS['target'], subjectRef=subject, path=['urn:example:a'] * 8))
    sent = delegated(route, cap, args, context=ctx)
    assert parse(sent.body)['TableContext'] == ctx
    for changes in (dict(path=['urn:example:a'] * 9), dict(ordinal=1), dict(extra=True)):
        with pytest.raises(Denied):
            delegated(route, cap, dict(args, target=dict(args['target'], **changes)), context=ctx)
    for field in ('Arguments', 'TableContext'):
        key = ('"' + field + '":').encode()
        raw = sent.body.replace(key, key + b'{},' + key)
        assert raw != sent.body
        with pytest.raises(Denied, match='400'):
            delegated(route, cap, args, context=ctx, raw=raw)


PROOFS = v2.ROOT.with_name('ouf.csv-reader-proofs.v1')
VECTOR = json.loads((PROOFS / '01.json').read_bytes())


def typed_bundle(tmp_path_factory):
    directory = tmp_path_factory.mktemp('typed')
    args = ('1' * 40, '.github/workflows/ci.yml', '11')
    gw.generate(directory, *args, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, csv_reader_proofs=True)
    return directory, args


@pytest.fixture(scope='module')
def typed_routes(tmp_path_factory):
    directory, args = typed_bundle(tmp_path_factory)
    return gw.resolve_routes(directory, args, v2=True, exchange=False)


def test_reader_enabled_bytes(tmp_path_factory):
    directory, _ = typed_bundle(tmp_path_factory)
    manifest = json.loads(historical_ths_bundle(directory)['manifest.json'])
    frozen = json.loads((PROOFS.parents[1] / 'evidence/csv-reader-proofs-v1.json').read_bytes())
    # Reader profile with the verified chat projection. Retirements stay frozen.
    assert manifest['retiredSha256'] == frozen['bundles']['enabled']['retiredSha256']
    assert manifest['resourcesSha256'] == '841b14c0d24ce05c5dd42aa7ba5a6d60eef7844cfb46413b26807ec4a908ad3a'
    assert manifest['bundleSha256'] == '4303875747c366c88a9f4a503719968b6980d9dbd65cd0015d60d116a1b6cce4'


def test_reader_disabled_bytes(tmp_path):
    gw.generate(tmp_path, '1'*40, '.github/workflows/ci.yml', '11', include_analysis_batch_start=True,
                include_row_model=True, include_row_model_v2=True, csv_reader_proofs=False)
    raw = historical_ths_bundle(tmp_path)['bundle.json']
    # CSV baseline with the public projection even when typed readers are off.
    assert digest(raw) == 'bea0057949ad4aa504ec148195f6881f041ccc5fb5f32857cef048308740502b'


@pytest.mark.parametrize('caller', ['mcp', 'semantic'])
def test_reader_pin_query(typed_routes, caller):
    route = copy.deepcopy(typed_routes['row-model-pin'])
    route['plugins']['serverless-post-function']['functions'].pop()  # owner response
    headers = {}
    if caller == 'mcp':
        headers['X-OUF-Delegation'] = proof(dict(human(), tenant_id=TENANT, scope=PREVIEW))

    def get(query):
        return service(route, caller, PIN_READ, uri=route['uri'] + query, headers=headers, source=None)

    if caller == 'mcp':
        with pytest.raises(Denied, match='400'):
            service(route, caller, PIN_READ, uri=route['uri'] + SELECTORS, source=None)
    parts = PIN_QUERY[1:].split('&')
    for i, part in enumerate(parts):
        for bad in (parts[:i] + parts[i+1:], parts + [part]):
            with pytest.raises(Denied, match='400'):
                get('?' + '&'.join(bad))
    if caller == 'semantic':
        assert get(SELECTORS).headers.keys() == {b'authorization'}
        with pytest.raises(Denied, match='403'):
            service(route, caller, PIN_READ, uri=route['uri'] + SELECTORS, source=None, token={'azp': 'other'})
    else:
        with pytest.raises(Denied, match='400'):
            get(SELECTORS)
    for count in (3, 4, 5):
        with pytest.raises(Denied, match='400'):
            get('?' + '&'.join(parts[:count]))
    for bad in ('', '?' + '&'.join(parts[1::-1]), SELECTORS + '&' + parts[0], PIN_QUERY + '&x=1',
                PIN_QUERY + '1', PIN_QUERY[:-1] + '2147483648',
                PIN_QUERY.replace('batchId=', 'batchId=A'), PIN_QUERY.replace('practiceRef=', 'practiceRef=X'),
                PIN_QUERY.replace('analysisId=', 'analysisId=%'), '?' + '&'.join(reversed(parts))):
        with pytest.raises(Denied, match='400'):
            get(bad)
    for query in (PIN_QUERY, PIN_QUERY[:-1] + '2147483647'):
        sent = get(query)
        if caller == 'mcp':
            receipt = verify_binding(sent.headers[b'x-ouf-source-api-receipt'].decode(), gw.OWNER_KEY.encode(),
                                     'ouf-source-api-owner-v1', 'invalid')
            assert receipt['path'] == route['uri'] + query
        else:
            assert sent.headers.keys() == {b'authorization'}


@pytest.mark.parametrize('drain', [False, True])
def test_reader_heads(tmp_path, drain):
    args = ('1'*40, '.github/workflows/ci.yml', '11')
    gw.generate(tmp_path, *args, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, csv_reader_proofs=not drain, csv_reader_drain=drain)
    typed_routes = gw.resolve_routes(tmp_path, args, v2=True, exchange=False)
    probes = {r['uri']: r for r in typed_routes.values() if 'HEAD' in r.get('methods', [])
              and r['id'].startswith('row-model-')}
    cases = {'pin': ('semantic', 'PIN'), 'csv-evidence': ('semantic', 'EVIDENCE'),
             'attest': ('semantic', 'ATTEST'), 'catalog': ('onboarding', 'CATALOG_UNAVAILABLE'),
             'assess': ('onboarding', 'SOURCE_UNAVAILABLE')}
    assert set(probes) == {typed_routes['row-model-' + a]['uri'] for a in cases}
    for action, (caller, cause) in cases.items():
        base = typed_routes['row-model-' + action]
        route = probes[base['uri']]
        scope = 'ouf.semantic.row-model.read' if caller == 'onboarding' else base['labels']['ouf-capability']
        assert route['methods'] == ['HEAD']
        assert route['plugins']['proxy-rewrite'] == {'uri': base['uri']}
        assert route['labels']['ouf-caller'] == base['labels']['ouf-caller']
        assert route['host'] == base['host'] and base['upstream'] == route['upstream']
        assert route['plugins']['openid-connect']['required_scopes'] == [scope]
        assert route['plugins']['client-control'] == base['plugins']['client-control']
        assert route['plugins']['limit-count']['key'] == base['plugins']['limit-count']['key']
        assert route['plugins']['response-rewrite']['headers']['set']['Cache-Control'] == 'no-store'
        ready = {'OUF-Ready-Scope': 'sha256:' + 'a'*64, 'OUF-Ready-Cause': cause}

        def head(who=caller, permission=scope, headers=ready, **kw):
            if action == 'pin':
                kw.setdefault('uri', route['uri'] + PIN_QUERY)
            return service(route, who, permission, headers=headers, source=None, **kw)

        if action == 'pin':
            with pytest.raises(Denied, match='400'):
                head(uri=route['uri'] + SELECTORS)
            for query, status in [('', '400'), (PIN_QUERY, '403')]:
                with pytest.raises(Denied, match=status):
                    head('mcp', uri=route['uri'] + query)
            with pytest.raises(Denied, match='403'):
                head('mcp', headers={**ready, 'X-OUF-Delegation': 'invalid'})
            with pytest.raises(Denied, match='403'):
                head('mcp', headers={**ready, 'X-OUF-Delegation': proof(dict(human(), tenant_id=TENANT, scope=scope))})
            delegated_headers = {**ready, 'X-OUF-Delegation': proof(dict(human(), tenant_id=TENANT, scope=PREVIEW))}
            sent = head('mcp', headers=delegated_headers)
            receipt = verify_binding(sent.headers[b'x-ouf-source-api-receipt'].decode(), gw.OWNER_KEY.encode(),
                                     'ouf-source-api-owner-v1', 'invalid')
            assert receipt['path'] == route['uri'] + PIN_QUERY
            assert receipt['scope'] == PREVIEW and receipt['capability'] == PIN_READ
            assert b'x-ouf-delegation' not in sent.headers
            assert route['plugins']['serverless-post-function']['functions'] == (
                base['plugins']['serverless-post-function']['functions'][:-1])

        sent = head(headers={**ready, 'X-OUF-Source-Api-Receipt': 'forged'})
        assert not sent.body and sent.headers.keys() == {b'authorization', b'ouf-ready-scope', b'ouf-ready-cause'}
        assert sent.headers[b'ouf-ready-cause'] == cause.encode()
        assert sent.headers[b'ouf-ready-scope'] == ready['OUF-Ready-Scope'].encode()
        if action == 'catalog':
            head(headers={**ready, 'OUF-Ready-Cause': 'SOURCE_UNAVAILABLE'})
        for kw in (dict(mtls=False), dict(certificate='ingestion'), dict(who='ingestion'),
                   dict(permission=scope + '.extra'), dict(uri=route['uri'] + '?x=1'), dict(raw=b'x'),
                   dict(headers={}), dict(headers={**ready, 'Idempotency-Key': 'x'}),
                   dict(headers={**ready, 'OUF-Ready-Scope': 'sha256:' + 'A'*64}),
                   dict(headers={**ready, 'OUF-Ready-Cause': [cause, cause]}),
                   dict(headers={**ready, 'OUF-Ready-Cause': 'OTHER'})):
            with pytest.raises(Denied):
                head(**kw)


def reader_case(index=0):
    reader, kind = [('INTEGER_V1', 'INTEGER'), ('DATE_ISO_V1', 'DATE')][index]
    column = VECTOR['transport']['columns'][index]
    transform = dict(id=reader, version=1, args=dict(proofHash=VECTOR['proofHash']))
    args = dict(ARGS, target=dict(ARGS['target'], ordinal=index, transform=transform))
    profile = dict(TARGET, ordinal=index, dataType=kind, nonNullCount=column['nonNullCount'],
                   invalidCount=column[reader]['invalidCount'])
    return args, dict(CONTEXT, targetProfile=profile, targetContextDigest=v2.H(profile)[7:])


@pytest.mark.parametrize('index', [0, 1])
def test_reader_worker(routes, index):
    peers = Peers()
    peers.start(routes)
    args, ctx = reader_case(index)
    peers.dispatch(ASSESS, args, 400, tableContext=ctx)
    assert not peers.sent
    peers.settings.csv_reader_proofs = True
    peers.restart()
    peers.expected_args, peers.expected_context = args, ctx
    peers.dispatch(ASSESS, dict(args, analysisId='0'*64), 400, tableContext=ctx)
    assert not peers.sent
    peers.dispatch(ASSESS, args, tableContext=ctx)
    assert peers.sent[-1]['RequestHash'] == v2.H(args)[7:]
    peers.expected_args, peers.expected_context = ARGS, CONTEXT
    peers.dispatch(ASSESS, ARGS, tableContext=CONTEXT)


@pytest.mark.parametrize('index', [0, 1])
def test_reader_interactive(routes, typed_routes, index):
    args, ctx = reader_case(index)
    key = 'row-model-discovery-assess'
    delegated(typed_routes[key], 'ouf.' + ASSESS, ARGS, context=CONTEXT)
    with pytest.raises(Denied):
        delegated(routes[1][key], 'ouf.' + ASSESS, args, context=ctx)
    sent = delegated(typed_routes[key], 'ouf.' + ASSESS, args, context=ctx, padding=4096)
    assert len(sent.body) == 4096 and parse(sent.body)['Arguments'] == args
    receipt = verify_binding(sent.headers[b'x-ouf-semantic-discovery-receipt'].decode(), gw.OWNER_KEY.encode(),
                             'ouf-semantic-discovery-owner-v1', 'invalid')
    assert receipt['bodyHash'] == digest(sent.body)
    with pytest.raises(Denied):
        delegated(typed_routes[key], 'ouf.' + ASSESS, args, context=ctx, request_hash=v2.H(ARGS)[7:])


def test_reader_mutations(routes, typed_routes):
    peers = Peers()
    peers.settings.csv_reader_proofs = True
    peers.start(routes)
    args, ctx = reader_case()
    t = args['target']
    transform = t['transform']
    cases = [(args, dict(ctx, targetContextDigest='0'*64))]
    for change in (dict(version=2), dict(id='YEAR_V1'), dict(id='DECIMAL_V1'), dict(args={}),
                   dict(args=dict(transform['args'], extra=True)), dict(args=dict(proofHash='a'*64)),
                   dict(args=dict(proofHash='sha256:' + 'A'*64))):
        cases.append((dict(args, target=dict(t, transform=dict(transform, **change))), ctx))
    for change in (dict(dataType='DATE'), dict(ordinal=1), dict(subjectRef='urn:other'),
                   # Fewer invalid values than values may be a partial column: only Semantic reads its proof.
                   dict(invalidCount=4), dict(invalidCount=ctx['targetProfile']['nonNullCount']),
                   dict(nonNullCount=0)):
        profile = dict(ctx['targetProfile'], **change)
        cases.append((args, dict(ctx, targetProfile=profile, targetContextDigest=v2.H(profile)[7:])))
    for bad, context in cases:
        error = peers.dispatch(ASSESS, bad, 400, tableContext=context)
        if bad == args:
            assert error['code'] in ('CSV_READER_CONTEXT_MISMATCH', 'ANALYSIS_ARGUMENTS_INVALID')
        elif 'proofHash' not in bad['target']['transform']['args']:
            assert error['code'] == 'CSV_READER_PROOF_INVALID'
        with pytest.raises(Denied, match='400'):
            delegated(typed_routes['row-model-discovery-assess'], 'ouf.' + ASSESS, bad, context=context)
    assert not peers.sent


def typed_open(args, contract=VECTOR['transport']['contract']):
    return dict(args, readerProofsContract=contract, batchId=gw.BATCH, analysisId=MODEL['analysisId'], expectedRevision=1)


def test_reader_create(routes, typed_routes):
    _, cap, old, _ = PRIVATE_CSV_CASES[0]
    new = typed_open(old)
    key = 'row-model-create'
    for field in ('analysisId', 'batchId', 'expectedRevision', 'readerProofsContract'):
        with pytest.raises(Denied):
            delegated(typed_routes[key], cap, {k: v for k, v in new.items() if k != field}, source=None)
    proposal = dict(PROPOSAL, expectedRevision=new['expectedRevision'])
    route = typed_routes['row-model-propose']
    assert parse(delegated(route, REVIEW, proposal).body)['Arguments'] == proposal
    for revision in (-1, 2147483648, '1'):
        with pytest.raises(Denied):
            delegated(route, REVIEW, dict(proposal, expectedRevision=revision))
    with pytest.raises(Denied):
        delegated(routes[1]['row-model-propose'], REVIEW, proposal)
    with pytest.raises(Denied):
        delegated(routes[1][key], cap, new, source=None)
    with pytest.raises(Denied):
        delegated(typed_routes[key], cap, new, source=None, request_hash=v2.H(old)[7:])
    for args in (new, old):
        assert parse(delegated(typed_routes[key], cap, args, source=None).body)['Arguments'] == args
    with pytest.raises(Denied):
        delegated(typed_routes[key], cap, dict(new, readerProofsContract='unknown'), source=None)


def test_reader_recovery_and_revocation(routes):
    peers = Peers()
    peers.settings.csv_reader_proofs = True
    peers.start(routes)
    args, ctx = reader_case()
    peers.expected_args, peers.expected_context = args, ctx
    request = dict(peers.read, analysisId=gw.BATCH, operation=ASSESS, arguments=args,
                   attemptId=gw.uid(), correlationId=gw.uid(), tableContext=ctx)
    assert peers.request('dispatch', dict(request, padding='x'*65536), 413)['code'] == 'ROW_SIZE'
    peers.outage = True
    peers.request('dispatch', request, 503)
    peers.now += 4 * 3600_000
    peers.restart()
    assert not peers.sent
    peers.outage = False
    peers.request('dispatch', request)
    assert peers.sent[0]['IdempotencyKey'] == request['attemptId']
    peers.view['state'] = 'REVOKED'
    peers.restart()
    peers.request('dispatch', request, 403)
    assert len(peers.sent) == 1


def test_reader_drain(tmp_path, typed_routes):
    base = ('1'*40, '.github/workflows/ci.yml', '11')
    with pytest.raises(ValueError):
        gw.generate(tmp_path, *base, csv_reader_proofs=True)
    gw.generate(tmp_path, *base, include_analysis_batch_start=True, include_row_model=True,
                include_row_model_v2=True, csv_reader_drain=True)
    assert digest(historical_ths_bundle(tmp_path)['bundle.json']) == (
        '3fba0d147559ef5ae0cd15ce183f9a3bb755e2a83d75206f17e64dc4ac47cfb3')
    drain = gw.resolve_routes(tmp_path, base, v2=True, exchange=False)
    assert {key for key in drain if drain[key] != typed_routes[key]} == {'row-model-create'}
    _, cap, args, _ = PRIVATE_CSV_CASES[0]
    with pytest.raises(Denied):
        delegated(drain['row-model-create'], cap, typed_open(args),
                  source=None)
    delegated(drain['row-model-create'], cap, args, source=None)


def test_reader_property_query():
    from tests.test_semantic_provider_boundary import admit, gold_query
    query = gold_query('text-property-portable')
    assert 'OPTIONAL { ?resource rdfs:range ?rng . FILTER(isIRI(?rng)) }' in query
    assert admit(query) == dict(query=query, artifactType='PROPERTY', rowLimit=400)


def test_reader_proof_binding_and_owner_denial(routes, typed_routes):
    args, ctx = reader_case()
    changed = copy.deepcopy(args)
    changed['target']['transform']['args']['proofHash'] = VECTOR['transport']['columns'][1]['columnHash']
    with pytest.raises(Denied, match='400'):
        delegated(typed_routes['row-model-discovery-assess'], 'ouf.' + ASSESS, changed, context=ctx,
                  request_hash=v2.H(args)[7:])
    peers = Peers()
    peers.settings.csv_reader_proofs = True
    peers.start(routes)
    # A freshly hashed substitution can only be recognized by the owner of the pin.
    def owner(path, raw, headers, limit):
        assert parse(raw)['RequestHash'] == v2.H(changed)[7:] != v2.H(args)[7:]
        return 409, wire(dict(code='CSV_TYPED_NOT_NEGOTIATED')), {}
    peers.send = owner
    assert peers.dispatch(ASSESS, changed, 409, tableContext=ctx)['code'] == 'CSV_TYPED_NOT_NEGOTIATED'


def test_reader_postgres_frozen_pin():
    """Optional integration with a synthetic V85 practice in an isolated Onboarding test database."""
    import os
    dsn = os.getenv('OUF_TEST_READER_DSN')
    if not dsn:
        pytest.skip('OUF_TEST_READER_DSN and OUF_TEST_READER_PRACTICE required')
    import psycopg
    with psycopg.connect(dsn, connect_timeout=5) as db:
        db.read_only = True
        row = db.execute("""
            select k.document, k.reader_pin_hash, r.transport, r.proof_hash
            from ouf_onboarding.csv_reader_proofs r join ouf_onboarding.csv_pin k using (practice_id)
            where k.practice_id=%s and k.version=1
        """, (os.environ['OUF_TEST_READER_PRACTICE'],)).fetchone()
    assert row is not None
    document, pin_hash, transport, proof_hash = row
    pin, proofs = json.loads(document), json.loads(transport)
    assert v2.H(pin) == pin_hash and v2.H(proofs) == proof_hash
    assert pin['typedColumns'] == dict(contract='ouf.csv-reader-proofs.v1', proofHash=proof_hash)
    assert all(pin[k] == proofs[k] for k in ('unitProfileRef', 'profileHash', 'fileHash'))
    for i in (0, 1):
        args, ctx = reader_case(i)
        transform = args['target']['transform']
        transform['args']['proofHash'] = proof_hash
        column = proofs['columns'][i]
        assert column['ordinal'] == i and column[transform['id']]['invalidCount'] == 0
        target = dict(ctx['targetProfile'], nonNullCount=column['nonNullCount'])
        unit = pin['unitProfileRef']
        profile = dict(unit, schemaHash=unit['schemaHash'][7:], profileDigest=pin['profileHash'][7:])
        ctx.update(profile=profile, targetProfile=target, targetContextDigest=v2.H(target)[7:])
        binding = dict(analysisId=gw.BATCH, unitProfileRef=unit, schemaHash=profile['schemaHash'])
        assert table_arguments(ASSESS, args, ctx, binding, csv_reader_proofs=True) == v2.H(args)[7:]


@pytest.mark.parametrize('length', [None, '1', '0001', '65535'])
def test_reader_exact_length(typed_routes, length):
    _, cap, old, _ = PRIVATE_CSV_CASES[0]
    new = typed_open(old)
    args, ctx = reader_case()
    for key, capability, payload, options in [
            ('create', cap, new, dict(source=None)),
            ('discovery-assess', 'ouf.' + ASSESS, args, dict(context=ctx))]:
        with pytest.raises(Denied, match='400'):
            delegated(typed_routes['row-model-' + key], capability, payload, length=length, **options)


@pytest.mark.parametrize('offset', [None, -1, 0, 1])
def test_reader_worker_framing(offset):
    from email.message import Message
    from io import BytesIO
    from types import SimpleNamespace
    from tools.analysis_batch_service import BASE, Handler

    args, ctx = reader_case()
    raw = wire(dict(operation=ASSESS, arguments=args, tableContext=ctx))
    handler = Handler.__new__(Handler)
    handler.path = BASE + 'dispatch'
    handler.headers = Message()
    handler.headers['Content-Type'] = 'application/json'
    if offset is not None:
        handler.headers['Content-Length'] = str(len(raw) + offset)
    handler.connection = SimpleNamespace(getpeercert=lambda binary_form=False: b'peer' if binary_form else {})
    handler.server = SimpleNamespace(data=None, pins={digest(b'peer'): 'mcp'},
                                     api=SimpleNamespace(config=SimpleNamespace(csv_reader_proofs=True)))
    handler.rfile = BytesIO(raw)
    result = []
    handler.reject = lambda _, error: result.append(error.status)
    def admit(_, body, *rest):
        try:
            parse(body)
        except BatchDenied as error:
            result.append(error.status)
        else:
            result.append(200)
    handler.run_action = admit
    handler.do_POST()
    assert result == [200 if offset == 0 else 400]


def reader_strings(value, path=()):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, (list, dict)):
        for k, v in (enumerate(value) if isinstance(value, list) else value.items()):
            yield from reader_strings(v, path + (k,))


def test_reader_create_strings(typed_routes):
    from tools.release_family_row_model import private_arguments
    route = typed_routes['row-model-create']
    _, cap, old, _ = PRIVATE_CSV_CASES[0]
    original = typed_open(old)
    validator = Draft7Validator(private_arguments('create', csv_reader_create=True)['Arguments'])
    for path, value in reader_strings(original):
        for new in (value + '\n', value + '\x00', value + '\x7f', value + '\x85',
                    '', value[:-1], value, value + 'x', 'invalid-byte-marker'):
            args = copy.deepcopy(original)
            node = args
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = new
            if new == 'invalid-byte-marker':
                raw = wire(dict(Arguments=args)).replace(b'invalid-byte-marker', b'\xff')
                with pytest.raises(BatchDenied):
                    parse(raw)
                with pytest.raises(Denied, match='400'):
                    delegated(route, cap, original, source=None, raw=raw)
                continue
            assert validator.is_valid(args) == (new == value)
            if new == value:
                delegated(route, cap, args, source=None)
            else:
                with pytest.raises(Denied, match='400'):
                    delegated(route, cap, args, source=None)


def test_reader_string_parity(typed_routes):
    binding = dict(analysisId=gw.BATCH, unitProfileRef=UNIT, schemaHash=PROFILE['schemaHash'])
    route = typed_routes['row-model-discovery-assess']
    for candidate in (ARGS['candidate'], dict(requestId=gw.uid(), candidateId=gw.uid())):
        args, ctx = reader_case()
        args['candidate'] = candidate
        original = [args, ctx]
        for path, value in reader_strings(original):
            if candidate != ARGS['candidate'] and 'candidate' not in path:
                continue
            broken = copy.deepcopy(original)
            node = broken
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = 'invalid-byte-marker'
            invalid = wire(dict(Arguments=broken[0], TableContext=broken[1])).replace(b'invalid-byte-marker', b'\xff')
            with pytest.raises(BatchDenied):
                parse(invalid)
            with pytest.raises(Denied, match='400'):
                delegated(route, 'ouf.' + ASSESS, args, context=ctx, raw=invalid)
            free = path[-1] in ('subjectRef', 'rowClassRef', 0)
            limit = 2048 if free else len(value)
            for new in (value + '\n', value + '\x00', value + '\x7f', value + '\x85',
                        '', 'x', 'a' * (limit - 1), '\U0001f600' * limit, 'a' * (limit + 1), value):
                pair = copy.deepcopy(original)
                node = pair
                for k in path[:-1]:
                    node = node[k]
                node[path[-1]] = new
                a, c = pair
                if path[-1] == 'subjectRef':
                    a['target']['subjectRef'] = c['targetProfile']['subjectRef'] = new
                if path[-1] != 'targetContextDigest':
                    c['targetContextDigest'] = v2.H(c['targetProfile'])[7:]
                expected = new == value or (free and new in ('x', 'a' * (limit - 1), '\U0001f600' * limit))
                try:
                    table_arguments(ASSESS, a, c, binding, csv_reader_proofs=True)
                    worker = True
                except BatchDenied:
                    worker = False
                try:
                    delegated(route, 'ouf.' + ASSESS, a, context=c)
                    interactive = True
                except Denied:
                    interactive = False
                assert worker == interactive == expected, (path, repr(new)[:30])


def test_reader_schema_drift(tmp_path, monkeypatch):
    original = Path.read_bytes

    def relaxed(path):
        data = original(path)
        if path.name == 'semantic-table-assess-v2.json':
            schema = json.loads(data)
            schema['properties']['TableContext']['properties']['targetProfile']['additionalProperties'] = True
            return wire(schema)
        return data

    monkeypatch.setattr(Path, 'read_bytes', relaxed)
    gw.generate(tmp_path, '1'*40, '.github/workflows/ci.yml', '11', include_analysis_batch_start=True,
                include_row_model=True, include_row_model_v2=True, csv_reader_proofs=True)
    frozen = json.loads((PROOFS.parents[1] / 'evidence/csv-reader-proofs-v1.json').read_bytes())
    assert digest((tmp_path / 'bundle.json').read_bytes()) != frozen['bundles']['enabled']['bundleSha256']


def test_reader_frozen_inputs(typed_routes):
    from tools.release_family_row_model import reader_schema_hashes
    root = PROOFS.parents[1]
    frozen = json.loads((root / 'evidence/csv-reader-proofs-v1.json').read_bytes())
    # 1052 public projections and 1195 optional previousProof in both assessment schemas.
    frozen['schemasLF']['schemas/semantic-table-assess-v1.json'] = (
        'fbecf127d2c7be6c7a3b3d48a52517412ae7d55ba74cff881650ac9279052f7c')
    frozen['schemasLF']['schemas/semantic-table-assess-v2.json'] = (
        'efb0ef0c63243a6583f18197c254c458f8a84c0784801064879a489d09a0357c')
    frozen['schemasLF']['schemas/semantic-table-row-classes-v1.json'] = (
        'e1f2045e32052113f5d3d744d372efc6b5f0d7dc8b639b2b018dbfbb345427d1')
    frozen['authorityInputsLF']['schemas/semantic-table-assess-v1.json'] = (
        'fbecf127d2c7be6c7a3b3d48a52517412ae7d55ba74cff881650ac9279052f7c')
    frozen['authorityInputsLF']['schemas/semantic-table-assess-v2.json'] = (
        'efb0ef0c63243a6583f18197c254c458f8a84c0784801064879a489d09a0357c')
    frozen['authorityInputsLF']['schemas/semantic-table-row-classes-v1.json'] = (
        'e1f2045e32052113f5d3d744d372efc6b5f0d7dc8b639b2b018dbfbb345427d1')
    # 1058 binds the reduced batch to the authenticated Onboarding profile.
    # 1109/1116 preserve service waits and validate the final owner projection.
    # 1176 adds mine, 1183 pins the mandate and fetch vectors, 1195 adds csv-target.
    # 1254 adds the opt-in table mandate verification before signing external terms.
    # 1290 pins the V2 origin, receipt and send-time checks in the same authority.
    # 1302 adds the human adoption receipt and the discovery proof contract.
    # 1311 treats every owner 5xx as a wait during batch verification.
    # 1320 bounds compact pages and external assessment paths.
    frozen['authorityInputsLF']['tools/analysis_batch_meaning.py'] = (
        '6202a0529cc0a2be7bbc4820ee63102d991f682f17258d04019c22db451393c8')
    frozen['authorityInputsLF']['tools/analysis_batch_service.py'] = (
        'b76070a50f56f8025da1682f6c0fbf966b938efccc94887859106c68b6ed7e1c')
    frozen['authorityInputsLF']['tools/delegation_functions.py'] = (
        '6421de7b8046a4e5332f12ebe8bf3dc1424bff099e0a8921564c2858c63b6cd4')
    frozen['authorityInputsLF']['tools/analysis_batch_mandate.py'] = (
        'a573fe35f15ff59939b16fb7b26420c77fd5e755bd0ec25a7aed293f59872ef1')
    frozen['authorityInputsLF']['tools/analysis_batch_protocol.py'] = (
        '68119e21f3d1345c28ad27d20a2c7fef95b81151e3b89a1e50a153fb0cfba1a4')
    frozen['authorityInputsLF']['tools/mcp_dispatch_contract.py'] = (
        'c6897bf055aa453dca4f2f20a0a40563438dcff9c26e6b406a207499f8eb6dd6')
    frozen['authorityInputsLF']['deploy/authority/Dockerfile'] = (
        '66fc82024f8dcc1a8c0ad8838066d76319d66887c726ead342de3fee1a98ea55')
    frozen['authorityInputsLF']['deploy/authority/Dockerfile.dockerignore'] = (
        '78426707b021e637178a947a26c8621e45a5de25a17f23d5eb17cc2d443f2703')
    frozen['authorityInputsLF']['tools/csv_chat.py'] = (
        '3fb91ee3b4ba67d04116165d647e4736728ab6e2c78498cd24acc86d4ed69c5a')
    frozen['authorityInputsLF']['tools/shared_contracts.py'] = (
        '489976638902bf8debb0df2a94eaea677b951bb93ee7d2f8e9385d531785847a')
    frozen['authorityInputsLF']['config/shared-contracts.json'] = (
        '5c00d00c06e1c21a8f5fa6601cc4f24668def744074c74d5a4747ba4024df5db')
    frozen['authorityInputsLF']['schemas/mcp-gateway-semantic-proposals-v1.json'] = (
        'bbb6cde18aa4d74d3e542e509266220fd459ec87b3e713e72a4d55975b0c6ccd')
    frozen['authorityInputsLF']['tools/owner_timeouts.py'] = (
        '90ec7ff39eb6c8c55b02d626ebcf9d73ffb96c3fe1dfc18c8e35591d31127b6a')
    frozen['authorityInputsLF']['schemas/mcp-gateway-semantic-discovery-candidates-dispatch-v1.json'] = (
        '06a40fd8bf82285bca4632074973d825265c895c4840a94094294ad63751f8c2')
    frozen['schemasLF']['schemas/mcp-gateway-semantic-discovery-candidates-dispatch-v1.json'] = (
        '06a40fd8bf82285bca4632074973d825265c895c4840a94094294ad63751f8c2')
    assert reader_schema_hashes() == frozen['schemasLF']
    labels = typed_routes['row-model-discovery-assess']['labels']
    assert sorted(value for name, value in labels.items() if name.startswith('ouf-schema-')) == sorted(
        frozen['schemasLF'].values())
    for path, expected in frozen['schemasLF'].items():
        name = Path(path)
        later = name.parent.name.startswith('ouf.csv-reader-proofs.') and name.parent != PROOFS.relative_to(root)
        label = name.parent.name + '.' + name.stem if later else name.stem
        assert labels['ouf-schema-' + label] == expected
    # 1250: the Onboarding binding and both reader vectors are part of the same delivery.
    frozen['vectors'].update({
        'contracts/ouf.csv-reader-proofs.v1/CONTRATTO.md':
            '92b575e294b7d6455599f9f17a514937931aa315fa5ad0287c8d25de4eac23da',
        'contracts/ouf.csv-reader-proofs.v1/binding.schema.json':
            '79961f83fd773ce57b89b5c018cd858deb4fc69c79ccaa545294a3d4b07bfab9',
        'contracts/ouf.csv-reader-proofs.v1/impronte.json':
            '9d1fe8822ff4113215b2960f746e42a941dacc8a570288c39ed0fc65454862e2',
        'contracts/ouf.csv-reader-proofs.v1/vectors/02-binding.json':
            '4656556f010d92cadb32272d7196f1ffed487756804e4b8a43afcd07799a0151',
        'contracts/ouf.csv-reader-proofs.v1/verify.mjs':
            '73d0021f4b62b3a2d7565ea2fb21a33bc5fad689235780b1161bb32435b13568',
    })
    for path, expected in frozen['vectors'].items():
        assert digest((root / path).read_bytes()) == expected, path
    for path, expected in frozen['authorityInputsLF'].items():
        source = (root / path).read_bytes().replace(b'\r\n', b'\n')
        # Reproduce the original inputs after checking the additive contracts.
        if path == 'config/shared-contracts.json':
            from tools.shared_contracts import discrepancies
            assert not list(discrepancies())
            registry = json.loads(source)
            del registry['ouf.exchange-extensions.v1']
            del registry['row-control-routes.schema.json']
            source = (json.dumps(registry, indent=2, ensure_ascii=False) + '\n').encode()
        if path.startswith('deploy/authority/Dockerfile'):
            entry = b'contracts/ouf.exchange-extensions.v1/deadlines.json'
            line = (b'!' + entry if path.endswith('.dockerignore') else
                    b'COPY ' + entry + b' contracts/ouf.exchange-extensions.v1/') + b'\n'
            assert source.count(line) == 1
            source = source.replace(line, b'')
        if path == 'tools/analysis_batch_mandate.py':
            # The 1413 addition keeps the reason of a call limit.
            added = (b'            elif columns and status == 429 and not data:\n'
                     b"                code = 'SEM_BATCH_RATE_LIMITED'\n")
            assert source.count(added) == 1
            source = source.replace(added, b'')
        if path == 'tools/analysis_batch_service.py':
            # Task 1413: an interrupted reply is temporary. Verify the exact lines, then rebuild the frozen input.
            for now, then in (
                    (b'                    # A connection cut before the end is an outage, not an invalid document.\n                    require(len(data) > limit or response.length in (0, None), 503, failure)\n                    require(len(data) <= limit and not 300 <= status < 400, 502 if invalid else 503, invalid or failure)\n',
                     b'                    require(len(data) <= limit and response.length in (0, None)\n                            and not 300 <= status < 400, 502 if invalid else 503, invalid or failure)\n'),
            ):
                assert source.count(now) == 1
                source = source.replace(now, then)
        if path == 'tools/mcp_dispatch_contract.py':
            source = before_csv_policy(source)
        if path == 'tools/csv_chat.py':
            # Reconstruct the frozen input only after verifying the exact 1147 addition.
            added = (b"    # Links without a destination. Only their number crosses the chat boundary.\n"
                     b"    summary['properties']['heldRelations'] = {'type': 'integer', 'minimum': 0, "
                     b"'maximum': 9007199254740991}\n")
            assert source.count(added) == 1
            source = source.replace(added, b'')
            # The same for the 1347 addition: private digests left out of the chatbot's proposal.
            start, end = source.index(b'def proposal_evidence'), source.index(b'def exchange_chat')
            assert digest(source[start:end]) == 'ffe68f572998f52287db0892e687bd4c72a3708f190c3f2a0a13230b8e4ba184'
            call = b'    schema = proposal_evidence(schema, contracts)\n'
            assert source.count(call) == 1
            source = (source[:start] + source[end:]).replace(call, b'')
        assert digest(source) == expected, path
