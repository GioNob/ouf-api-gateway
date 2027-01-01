from pathlib import Path
import re
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import yaml

from tests import test_exchange_peers as peers


def test_missing_fragment_reports_owner_and_symbol():
    with pytest.raises(AssertionError, match=r'udp/LotGroupIntake.java.*QUARANTINE'):
        peers.fragment(lambda *_: '', 'udp', 'LotGroupIntake', 'static final String QUARANTINE', '\n')


def test_missing_dependency_reports_original_source():
    code, origins = peers.render('class Test {\n  @RECEIPT@\n}', {
        'RECEIPT': ('udp/LotGroupIntake.java', 'void receipt() {\nuse(QUARANTINE);\n}')})
    assert 'use(QUARANTINE);' in code
    error = 'ExchangeWire.java:3: error: cannot find symbol\n  symbol: variable QUARANTINE'
    assert peers.diagnostic(error, origins).startswith('udp/LotGroupIntake.java')
    assert 'symbol: variable QUARANTINE' in peers.diagnostic(error, origins)


def test_closed_skip_policy():
    from tests.ci_skips import allowed, STACK
    reason = 'requires complete summary stack'
    assert allowed(STACK, reason, 'config-contract')
    assert not allowed(STACK, reason, 'summary-stack')
    assert not allowed('tests/test_exchange_peers.py::test_related', reason, 'config-contract')
    assert not allowed(STACK, reason + ' changed', 'config-contract')
    assert not allowed('tests/test_other.py', 'requires Docker APISIX image', 'config-contract')
    assert not allowed('tests/test_other.py', 'private handoff manifest required', 'config-contract')


def test_skip_changes_successful_exit_status(monkeypatch):
    from tests.ci_skips import SkipAudit
    monkeypatch.setenv('GITHUB_JOB', 'config-contract')
    session = SimpleNamespace(config=Mock(), exitstatus=pytest.ExitCode.OK)
    audit = SkipAudit()
    audit.pytest_runtest_logreport(SimpleNamespace(
        nodeid='tests/test_exchange_peers.py::test_related', skipped=True,
        longrepr=('test_exchange_peers.py', 32, 'Skipped: missing checkout')))
    audit.pytest_sessionfinish(session, session.exitstatus)
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    terminal = session.config.pluginmanager.get_plugin.return_value
    assert 'test_exchange_peers.py::test_related' in terminal.write_line.call_args.args[0]


def test_ci_runs_owner_and_stack_checks():
    from tests.ci_skips import STACK
    workflow = yaml.safe_load(Path('.github/workflows/ci.yml').read_bytes())
    jobs = workflow['jobs']
    assert workflow['env']['OUF_CHECK_SKIPS'] == '1'
    owner = jobs['ths-owner-contract']
    assert owner['env']['OUF_REQUIRE_PEERS'] == '1'
    for module in peers.MODULES:
        key = 'OUF_' + module.upper()
        assert re.fullmatch('[a-f0-9]{40}', workflow['env'][key + '_SHA'])
        path = owner['env'][key + '_CHECKOUT']
        tree, = (step['with'] for step in owner['steps'] if step.get('with', {}).get('path') == path)
        assert 'sparse-checkout' not in tree and 'filter' not in tree
        for job in jobs.values():
            for step in job['steps']:
                checkout = step.get('with', {})
                if checkout.get('repository') == tree['repository']:
                    assert checkout['ref'] == '${{ env.' + key + '_SHA }}'
    for name in ('test_gateway_1109', 'test_exchange_peers', 'test_gateway_incident_contract'):
        assert any('python -m pytest -q tests/' + name + '.py' in step.get('run', '')
                   for step in owner['steps'])
    assert any(step.get('env', {}).get('OUF_SUMMARY_STACK_TEST') == '1'
               and 'python -m pytest -q ' + STACK in step.get('run', '')
               for step in jobs['summary-stack']['steps'])


def test_every_peer_check_runs_where_the_peers_are():
    from tests.ci_skips import PEER, allowed
    steps = yaml.safe_load(Path('.github/workflows/ci.yml').read_bytes())['jobs']['ths-owner-contract']['steps']
    lines = [line.strip() for step in steps for line in step.get('run', '').splitlines()]
    for node, reason in PEER.items():
        assert {'python -m pytest -q ' + name for name in (node, node.split('::')[0])} & set(lines)
        assert allowed(node, reason, 'config-contract')
        assert not allowed(node, reason, 'ths-owner-contract')
        assert not allowed(node, reason + ' changed', 'config-contract')
