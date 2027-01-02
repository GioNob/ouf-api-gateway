"""Reproduce the APISIX probe from the portable bundle, including independent switches."""
import filecmp
import json

import pytest

from tests.release_bundle_fixture import without_source_pages
from tests.test_execute_apisix_live import source_bundle_options
from tools.gateway_release_bundle import arguments, generate
from tools.release_options import RESERVED, load


def selections():
    flags = load()
    for flag in ('--references', '--verified-meaning-terms', '--csv-external-discovery-v2'):
        if flag not in flags:
            flags.append(flag)
    parser = arguments()
    parsed = vars(parser.parse_args(['--output', '.', '--workflow-path', '-', '--run-id', '1', *flags]))
    selected = {flag: parser._option_string_actions[flag].dest for flag in flags if flag.startswith('--')}
    # Exercise each switch with just its prerequisites. An unknown dependency fails under its own name.
    for flag, key in selected.items():
        options = {key: parsed[key]}
        if key in {'references', 'verified_meaning_terms', 'column_meaning', 'csv_meaning_review',
                   'csv_reader_proofs', 'csv_reader_drain', 'csv_local_key', 'include_row_model_exchange'}:
            options.update(include_row_model_v2=True)
        if key in {'codelist_v2', 'codelist_v3', 'csv_version', 'lot_bulk'}:
            options.update(include_row_model_v2=True, include_row_model_exchange=True)
        if key == 'csv_external_discovery_v2':
            options.update(include_row_model_v2=True, verified_meaning_terms=True)
        if key == 'analysis_batch_contract':
            options.update(include_analysis_batch_start=True)
        if key == 'open_data_object_url':
            options.update(open_data=True)
        yield pytest.param(options, {flag: key}, id=flag)
    yield pytest.param({k: v for k, v in parsed.items() if k not in RESERVED}, selected, id='combined')


@pytest.mark.parametrize('options,selected', selections())
def test_source_bundle_roundtrip(tmp_path, options, selected):
    args = ('1' * 40, '.github/workflows/ci.yml', '11')
    first, second = tmp_path / 'release', tmp_path / 'probe'
    # Include the two routes always added by the live probe in both inputs.
    options = dict(options, include_source_api=True, include_handoff_outcome_read=True)
    generate(first, *args, **options)
    recovered = source_bundle_options(json.loads((first / 'bundle.json').read_bytes()),
                                      conversation=options.get('include_source_api_conversation', False),
                                      schema_change=options.get('include_schema_change', False))
    for flag, key in selected.items():
        assert key in recovered and recovered[key] == options[key], flag
    generate(second, *args, **recovered)
    for name in ('bundle.json', 'manifest.json', 'SHA256SUMS'):
        assert filecmp.cmp(first / name, second / name, shallow=False), (selected, name)


def test_live_probe_keeps_reference_pages(tmp_path):
    """The live job also enables conversation pages on the same THS selector."""
    args = ('1' * 40, '.github/workflows/ci.yml', '11')
    generate(tmp_path, *args, include_row_model_v2=True, references=True, verified_meaning_terms=True)
    original = json.loads((tmp_path / 'bundle.json').read_bytes())
    options = source_bundle_options(original, conversation=True, schema_change=False)
    generate(tmp_path, *args, **options)
    probe = {row['id']: row['body'] for row in json.loads((tmp_path / 'bundle.json').read_bytes())['resources']}
    for row in original['resources']:
        body = probe[row['id']]
        if row['id'] == 'trusted-human-onboarding-review':
            body = without_source_pages(body)
        assert body == row['body'], row['id']
