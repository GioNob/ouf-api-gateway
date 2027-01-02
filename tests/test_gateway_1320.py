import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import yaml

from tests import test_csv_discovery_gateway as csv
from tests import test_gateway_1302 as offer
from tests.ci_skips import SkipAudit
from tests.test_csv_release_routes import routes
from tools import analysis_batch_protocol as protocol

IRI = 'urn:' + 'é' * 1022
NODES = (
    'tests/test_gateway_1290.py::test_postgres_generation',
    'tests/test_gateway_1298.py::TestMeaningAuthority::test_postgres_generation',
    'tests/test_gateway_1302.py::test_postgres_offer_journal',
    'tests/test_ths_discovery.py::test_postgres_discovery_decision',
)


def test_discovery_requires_every_pass(monkeypatch):
    monkeypatch.setenv('GITHUB_JOB', 'discovery-postgres')
    for count in range(5):
        audit = SkipAudit()
        session = SimpleNamespace(config=Mock(), exitstatus=pytest.ExitCode.OK)
        for node in NODES[:count]:
            audit.pytest_runtest_logreport(SimpleNamespace(nodeid=node, when='call', passed=True, skipped=False))
        audit.pytest_sessionfinish(session, session.exitstatus)
        assert session.exitstatus == (0 if count == 4 else 1)


def test_discovery_exact_deferral_and_no_xpass(monkeypatch):
    from tests.ci_skips import DISCOVERY, allowed
    assert set(NODES) == set(DISCOVERY)
    monkeypatch.setenv('GITHUB_JOB', 'discovery-postgres')
    audit = SkipAudit()
    for node, reason in DISCOVERY.items():
        assert allowed(node, reason, 'config-contract')
        assert not allowed(node, reason + ' changed', 'config-contract')
        assert not allowed(node, reason, 'discovery-postgres')
        audit.pytest_runtest_logreport(SimpleNamespace(nodeid=node, when='call', passed=True,
                                                       skipped=False, wasxfail='unexpected pass'))
    session = SimpleNamespace(config=Mock(), exitstatus=pytest.ExitCode.OK)
    audit.pytest_sessionfinish(session, session.exitstatus)
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED


def test_discovery_ci():
    workflow = yaml.safe_load(Path('.github/workflows/ci.yml').read_bytes())
    jobs = workflow['jobs']
    assert jobs['config-contract']['needs'] == 'discovery-postgres'
    job = jobs['discovery-postgres']
    assert 'if' not in job and not job.get('continue-on-error')
    run = ' '.join(step.get('run', '') for step in job['steps'])
    assert 'RowCsvPersistenceTest$GatewayExport' in run
    step, = (s for s in job['steps'] if 'python -m pytest' in s.get('run', ''))
    assert 'if' not in step and not step.get('continue-on-error')
    assert all(node in step['run'].split() for node in NODES)


def test_compact_page_dispatch(routes):
    peers = csv.Peers()
    peers.start({True: routes})
    peers.dispatch(csv.REMOTE, csv.REQUEST)
    peers.saved = dict(discoveryArgumentsHash=peers.queries[-1]['argumentsHash'],
                       discoveryBinding=peers.last_headers[csv.DISCOVERY_BINDING_HEADER.lower()])

    def send(path, raw, headers, limit, **guard):
        assert path.endswith('/candidates')
        assert json.loads(raw)['MaxResultBytes'] == limit == 16384
        return status, data, {'Retry-After': '60'} if status == 503 else {}

    peers.api.semantic = SimpleNamespace(send=send)
    args = dict(requestId=peers.remote, projection='COMPACT', includeState=True, limit=16)
    operation = 'semantic.discovery.candidates'
    status = 200
    good = dict(candidateId='1', label=chr(0x1f310) * 90, canonicalUri=IRI)
    other = dict(candidateId='2', label='a', canonicalUri='urn:x')
    for items, bound in [([good], 16384), ([other, good], 4096)]:
        page = dict(candidates=items, requestId=peers.remote)
        data = protocol.canonical(page).ljust(bound)
        assert peers.dispatch(operation, args) == page
        data += b' '
        peers.dispatch(operation, args, 502)
    status, data = 503, b'{}'
    peers.dispatch(operation, args, 503)
    assert peers.last_headers['retry-after'] == '60'


def test_external_assess_bytes(routes):
    binding = dict(analysisId=csv.gw.BATCH, unitProfileRef=csv.UNIT, schemaHash=csv.PROFILE['schemaHash'])
    args = dict(csv.ARGS, candidate=dict(requestId=csv.gw.uid(), candidateId=csv.gw.uid()),
                target=dict(csv.ARGS['target'], path=[IRI]))
    protocol.table_arguments(csv.ASSESS, args, csv.CONTEXT, binding)
    route = routes['row-model-discovery-assess']
    csv.delegated(route, 'ouf.' + csv.ASSESS, args, context=csv.CONTEXT)
    args['target']['path'] = [IRI + 'x']
    with pytest.raises(offer.Denied, match='400'):
        csv.delegated(route, 'ouf.' + csv.ASSESS, args, context=csv.CONTEXT)
    with pytest.raises(protocol.Denied):
        protocol.table_arguments(csv.ASSESS, args, csv.CONTEXT, binding)


def test_offer_bytes(routes):
    update = offer.M['delivery']['discoveryUpdate']
    for iri, accepted in [(IRI, True), (IRI + 'x', False)]:
        args = dict(offer.M['delivery'], discoveryUpdate=dict(update, offer=dict(update['offer'], semanticId=iri)))
        if accepted:
            offer.deliver(routes, args, offer.M['recorded'])
        else:
            with pytest.raises(offer.Denied, match='400'):
                csv.delegated(routes['row-model-propose'], csv.REVIEW, args, source=None)
        assert (offer.exchange_delivery(routes, args, offer.M['recorded'])[0] == 200) == accepted


def test_proof_unicode(routes):
    doc = offer.P['verified']
    for label, iri, status in [('🌐' * 90, IRI, 200), ('🌐' * 91, IRI, 403), ('a', IRI + 'x', 403)]:
        terms = [dict(t, semanticId=iri) if t['role'] == 'COLUMN' else t for t in doc['assessment']['terms']]
        req = offer.Request(routes[offer.PROOF], offer.P['query'])
        req.answer = dict(doc, label=label, assessment=dict(doc['assessment'], terms=terms))
        req.run(status)
