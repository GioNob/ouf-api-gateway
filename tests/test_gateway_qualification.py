"""Negative controls for CI. No database or live service is used here."""
import xml.etree.ElementTree as ET

import pytest

from scripts.check_gateway_qualification import REQUIRED, check


@pytest.fixture
def report():
    suite = ET.Element('testsuite')
    for module, functions in REQUIRED.items():
        for function, count in functions.items():
            for i in range(count):
                name = function if count == 1 else f'{function}[{i}]'
                ET.SubElement(suite, 'testcase', classname=module, name=name)
    return suite


def test_qualification_ignores_unrelated_skips(report):
    other = ET.SubElement(report, 'testcase', classname='tests.test_config', name='test_other')
    ET.SubElement(other, 'skipped')
    assert sum(check(report).values()) == 150


@pytest.mark.parametrize('status', ['skipped', 'failure', 'error'])
def test_qualification_requires_real_postgres_result(report, status):
    case = report.find("testcase[@name='test_shared_rate_limit_across_replicas_and_restart']")
    ET.SubElement(case, status, message='private diagnostic')
    with pytest.raises(ValueError, match=status) as caught:
        check(report)
    assert 'private diagnostic' not in str(caught.value)


@pytest.mark.parametrize('name', [
    'test_private_owner_cold_start_and_restore',
    'test_empty_collectors_restart_and_recover',
    'test_private_projections_and_status_owner[existing-iam]',
    'test_bad_projection_stops_before_materialization[3]',
])
def test_qualification_detects_missing_case_even_with_same_total(report, name):
    report.find(f"testcase[@name='{name}']").set('classname', 'tests.test_other')
    with pytest.raises(ValueError, match='expected at least'):
        check(report)


def test_qualification_rejects_duplicate_result(report):
    report.append(report.find("testcase[@name='test_rebuild_from_checkout']"))
    with pytest.raises(ValueError, match='duplicate'):
        check(report)
