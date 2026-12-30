import json
from pathlib import Path

import pytest

from tools import release_options

ROOT = Path(__file__).resolve().parents[1]


def write(path, options, contract=release_options.CONTRACT):
    path.write_text(json.dumps(dict(contract=contract, options=options)))
    return path


def test_the_workflow_reads_the_versioned_options_only():
    workflow = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
    assert 'python3 -m tools.release_options' in workflow
    assert 'vars.OUF_GATEWAY' not in workflow
    assert release_options.load()


@pytest.mark.parametrize('options', [
    [], ['--open-data', '--open-data'], ['--unknown'], ['--output', 'x'], ['--run-id', '7'], ['--open'],
    ['--help'], ['--open-data --lot-bulk'], ['--open-data', 1], '--open-data',
])
def test_a_wrong_file_never_builds(tmp_path, options):
    with pytest.raises((ValueError, SystemExit)):
        release_options.load(write(tmp_path / 'options.json', options))


def test_another_contract_is_refused(tmp_path):
    with pytest.raises(ValueError):
        release_options.load(write(tmp_path / 'options.json', ['--open-data'], 'v2'))
