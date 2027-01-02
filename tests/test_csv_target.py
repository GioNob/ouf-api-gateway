"""Private MCP ingress with in-memory owner and work-state peers."""
import pytest

from tests import test_csv_discovery_gateway as csv
from tests.test_csv_discovery_gateway import routes, typed_routes
from tools.analysis_batch_protocol import Denied, parse, wire

uid = csv.gw.uid


@pytest.mark.parametrize('typed', [False, True])
def test_previous_proof(routes, typed_routes, typed):
    peers = csv.Peers()
    peers.settings.csv_reader_proofs = True
    peers.start(routes)
    args, context = csv.reader_case() if typed else (csv.ARGS, csv.CONTEXT)
    previous = dict(assessRef=uid(), bindingHash='a'*64)
    peers.expected_args = dict(args, previousProof=previous)
    peers.expected_context = context
    send = peers.send
    route = (typed_routes if typed else routes[1])['row-model-discovery-assess']
    sent = csv.delegated(route, 'ouf.' + csv.ASSESS, peers.expected_args, context=context, source=None)
    assert parse(sent.body)['Arguments'] == peers.expected_args
    origin = dict(publicationSetId=uid(), revisionId=uid(), catalogHash='b'*64, profileHash='c'*64,
                  transformHash='d'*64, pathHash='e'*64, vocabularyHash='f'*64)
    reuse = dict(previousProof=previous, origin=origin, reusable=True, reason='UNCHANGED',
                 destination=dict(origin, publicationSetId=uid(), catalogHash=context['catalogHash']))

    def answer(*params, **kwargs):
        status, body, headers = send(*params, **kwargs)
        return status, wire(dict(parse(body), reuse=reuse)), headers

    peers.send = answer
    assert peers.dispatch(csv.ASSESS, peers.expected_args, tableContext=context)['reuse'] == reuse
    for bad in (None, {}, dict(previous, extra=True), dict(previous, bindingHash='A'*64),
                dict(previous, assessRef='bad')):
        peers.dispatch(csv.ASSESS, dict(args, previousProof=bad), 400, tableContext=context)


class TargetPeers(csv.Peers):
    def start(self, routes):
        super().start(routes)
        self.wake = dict(self.read, analysisId=csv.gw.BATCH, practiceRef=uid(), requestId=uid(),
                         serial=4, revision=2)
        self.turn = uid()
        self.catalog = uid()
        self.current = self.catalog
        self.used = set()
        self.valid_ms = 30000
        self.subject = csv.human()['sub']

    def evidence(self, raw):
        q = parse(raw)
        if q['action'] != 'csv-target':
            return super().evidence(raw)
        if self.outage:
            raise Denied(503, 'ANALYSIS_AUTHORITY_UNAVAILABLE')
        bound = q['subject'] == self.subject and all(q.get(k) == self.wake.get(k) for k in (
            'mandateRef', 'generation', 'analysisId', 'practiceRef', 'requestId', 'serial', 'revision'))
        return dict(clockSynchronized=True, observedAtMs=self.now, validUntilMs=self.now + self.valid_ms,
                    requestHash=csv.digest(raw), bound=bound, phase=self.phase, analysisId=csv.gw.BATCH,
                    policyEpoch=csv.gw.EPOCH, turnRef=self.turn, publicationSetId=self.catalog,
                    currentPublicationSetId=self.current)

    def post(self, path, raw, headers, *args, **kwargs):
        if not path.endswith('/admit'):
            return super().post(path, raw, headers, *args, **kwargs)
        q = parse(raw)
        assert q['operation'] == 'csv-target' and q['attemptId'] == self.turn
        target = {k: v for k, v in self.wake.items() if k != 'mandateBinding'}
        target.update(turnRef=self.turn, publicationSetId=self.catalog)
        assert q['argumentsHash'] == csv.digest(wire(target))
        if self.turn in self.used:
            return 409, wire(dict(code='CSV_TARGET_ALREADY_ADMITTED')), {}
        status, body, headers = super().post(path, raw, headers, *args, **kwargs)
        if status != 200:
            return status, body, headers
        self.used.add(self.turn)
        view = parse(body)
        view['receiptContext'].update(validUntilMs=self.now + 28000)
        view['authentication'] = dict(turnRef=self.turn, authTime=970, amr=[])
        return status, wire(view), headers


@pytest.fixture
def peer(routes):
    p = TargetPeers()
    p.start(routes)
    p.restart()
    p.now += 7200000
    return p


def test_closed_session_and_replay(peer):
    ticket = peer.request('csv-target', peer.wake)
    proof = peer.api.verify(ticket.pop('delegation'), 'ouf-analysis-csv-target-v1')
    assert proof == dict(ticket, purpose='mcp-execute', targetPurpose='csv-target', v=1)
    assert ticket['purpose'] == 'csv-target' and ticket['principalId'] == peer.subject
    assert ticket['servicePrincipalId'] == csv.human()['azp']
    assert ticket['authenticationContextRef'] == ticket['claims']['acr']
    assert ticket['exp'] == peer.now // 1000 + 28
    assert all(ticket[k] == v for k, v in peer.wake.items() if k != 'mandateBinding')
    peer.restart()
    peer.request('csv-target', peer.wake, 409)
    assert all(action in ('read', 'admit') for action, _ in peer.calls[1:])


def test_card_without_request(peer):
    del peer.wake['requestId']
    peer.wake['serial'] = 0
    assert 'requestId' not in peer.request('csv-target', peer.wake)


def test_denials(peer):
    for change in (dict(serial=True), dict(revision=0), dict(requestId=''), dict(extra=True)):
        peer.request('csv-target', dict(peer.wake, **change), 400)
    peer.request('csv-target', peer.wake, 403, pinned=False)
    peer.request('csv-target', peer.wake, 403, human=True)
    for change in (dict(serial=5), dict(revision=3), dict(practiceRef=uid()), dict(requestId=uid())):
        peer.request('csv-target', dict(peer.wake, **change), 403)
    peer.subject = 'another'
    peer.request('csv-target', peer.wake, 403)
    peer.subject = csv.human()['sub']
    peer.current = uid()
    peer.request('csv-target', peer.wake, 409)
    assert not peer.used


def test_revoked_or_expired(peer):
    peer.view.update(state='REVOKED', version=2)
    peer.request('csv-target', peer.wake, 403)
    peer.view.update(state='ACTIVE', version=1)
    peer.now = peer.view['expiresAtMs']
    peer.request('csv-target', peer.wake, 403)
    assert not peer.used


def test_wait_and_recover(peer):
    peer.outage = True
    for _ in range(130):
        peer.request('csv-target', peer.wake, 503)
    assert peer.last_headers['retry-after'] == '5'
    peer.outage = False
    peer.api.authorization.post = lambda *a, **kw: (502, b'unavailable', {'Retry-After': '77'})
    peer.request('csv-target', peer.wake, 502)
    assert peer.last_headers['retry-after'] == '77'
    peer.restart()
    peer.request('csv-target', peer.wake)


def test_short_evidence_and_revocation_while_paused(peer):
    peer.valid_ms = 20000
    peer.request('csv-target', peer.wake, 503)
    assert not peer.used
    peer.valid_ms = 30000
    peer.now += 3 * 3600000
    peer.view.update(state='REVOKED', version=2)
    peer.request('csv-target', peer.wake, 403)
    assert not peer.used


def test_incompatible_state_endpoint(peer):
    from tools.analysis_batch_service import HTTPS
    state = HTTPS.__new__(HTTPS)
    state.path = '/'
    state.post = lambda *a, **kw: (400, b'', {})
    peer.api.mcp_state = state
    peer.request('csv-target', peer.wake, 403)
    assert not peer.used
