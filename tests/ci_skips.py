"""CI only. An exemption is tied to its source and the exact skip reason."""
import os
import sys

import pytest


# Historical, sanitized installation exports and source manifests. No live credentials.
PRIVATE = {
    'test_release_family_module_api': {'richiede export sanificato privato'},
    'test_release_family_onboarding_mcp': {'requires the private sanitized task-60b export'},
    'test_release_family_onboarding_rest': {'export sanificato richiesto per la qualifica privata'},
    'test_release_family_read_operations_mcp': {
        'private handoff manifest required', 'private sanitized APISIX handoff required'},
    'test_release_family_semantic_mcp': {'private source manifest unavailable'},
    'test_release_family_source_api': {'requires the sanitized APISIX route export'},
    'test_release_family_ths_owner_api': {
        'supply the read-only sanitized export ' + name
        for name in ('live-routes-60h.json', 'live-routes-60h-b.json', 'live-routes-all-98.json')},
    'test_release_family_ths_pages': {
        'supply the sanitized 98-route export to replay the installation',
        'supply the sanitized family export for the historical 60f comparison'},
    'test_row_model_qualification': {'39 requires the two pinned SCHEMA exports'},
}

# Platform prerequisites must run on the Linux runners.
PLATFORM = {
    'test_analysis_batch_listener': {'requires POSIX FIFOs'},
    'test_gateway_operational_collector': {'POSIX custody semantics'},
    'test_live_catalog': {'production SIGALRM deadline'},
    'test_semantic_provider_quota': {
        'adapter binding is packaged with the POSIX transport server',
        'requires Linux POSIX quota reader', 'requires Linux POSIX quota storage'},
    'test_source_api_adapter': {'source adapter runtime requires POSIX locks and deadlines'},
}

# Docker, PostgreSQL, MCP and both Java owners are brought up by summary-stack.
# Only config-contract may defer this exact case. The owning job must pass it.
STACK = 'tests/test_summary_stack_live.py::test_summary_through_real_stack'

# The peer checkouts live in ths-owner-contract, which runs these cases and accepts no skip.
PEER = {
    'tests/test_gateway_incident_contract.py::test_java_sample_matches_mcp_decoder': 'requires MCP checkout',
    'tests/test_codelist_meaning_review.py::test_chat_proposal_same_example': 'OUF_MCP_CHECKOUT is not available',
    'tests/test_csv_version.py::test_every_row_model_address_of_the_owner_and_of_the_caller_is_served':
        'OUF_ONBOARDING_CHECKOUT and OUF_MCP_CHECKOUT are not available',
}

GENERATIONS = 'requires isolated Onboarding V140 and OUF_TEST_DISCOVERY_DOCUMENTS'
DISCOVERY = {
    'tests/test_gateway_1290.py::test_postgres_generation': GENERATIONS,
    'tests/test_gateway_1298.py::TestMeaningAuthority::test_postgres_generation': GENERATIONS,
    'tests/test_gateway_1302.py::test_postgres_offer_journal':
        'requires isolated Onboarding V142 and OUF_TEST_DISCOVERY_COMMAND',
    'tests/test_ths_discovery.py::test_postgres_discovery_decision':
        'requires isolated Onboarding V142 and OUF_TEST_DISCOVERY_DECISION',
}
REQUIRED = {'summary-stack': {STACK}, 'discovery-postgres': set(DISCOVERY)}


def allowed(nodeid, reason, job):
    if nodeid in DISCOVERY:
        return job == 'config-contract' and reason == DISCOVERY[nodeid]
    if nodeid in PEER:
        return job == 'config-contract' and reason == PEER[nodeid]
    if nodeid == STACK:
        return job == 'config-contract' and reason == 'requires complete summary stack'
    module = nodeid.split('::')[0].removeprefix('tests/').removesuffix('.py')
    return (reason in PRIVATE.get(module, ()) or
            not sys.platform.startswith('linux') and reason in PLATFORM.get(module, ()))


class SkipAudit:
    def __init__(self):
        self.skips = []
        self.passed = set()

    def pytest_collectreport(self, report):
        if report.skipped:
            self.skips.append((report.nodeid, 'collection skipped'))

    def pytest_runtest_logreport(self, report):
        if report.skipped:
            reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else 'unknown'
            self.skips.append((report.nodeid, reason.removeprefix('Skipped: ')))
        if not report.skipped and report.when == 'call' and report.passed and not hasattr(report, 'wasxfail'):
            self.passed.add(report.nodeid)

    def pytest_sessionfinish(self, session, exitstatus):
        terminal = session.config.pluginmanager.get_plugin('terminalreporter')
        job = os.getenv('GITHUB_JOB')
        failed = False
        if terminal and self.skips:
            terminal.write_sep('=', 'CI skip audit')
        for nodeid, reason in self.skips:
            ok = allowed(nodeid, reason, job)
            failed |= not ok
            if terminal:
                terminal.write_line(f"SKIP {nodeid} — {reason if ok else 'unapproved reason'}")
        for nodeid in sorted(REQUIRED.get(job, set()) - self.passed):
            failed = True
            if terminal:
                terminal.write_line(f'Missing PASS {nodeid}')
        if failed and exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
