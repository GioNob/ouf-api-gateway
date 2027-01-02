"""The options of the published bundle, one per line. They live with the code they select, not in the CI settings."""
import json
from pathlib import Path

from tools.gateway_release_bundle import arguments

CONTRACT = 'ouf.gateway.release-options.v1'
FILE = Path(__file__).resolve().parents[1] / 'release-options.json'
# The run itself supplies these.
RESERVED = {'output', 'workflow_path', 'run_id', 'check_site_profile'}


def load(path=FILE):
    document = json.loads(Path(path).read_bytes())
    if not isinstance(document, dict) or document.keys() != {'contract', 'options'} or document['contract'] != CONTRACT:
        raise ValueError('release options contract')
    options = document['options']
    if type(options) is not list or not options or any(type(v) is not str or not v or v.split() != [v] for v in options):
        raise ValueError('release options')
    flags = [v for v in options if v.startswith('--')]
    parser = arguments()
    known = {name: action.dest for action in parser._actions for name in action.option_strings}
    if len(set(flags)) != len(flags) or any(known.get(v) in RESERVED | {None, 'help'} for v in flags):
        raise ValueError('release options')
    parser.parse_args(['--output', '.', '--workflow-path', '-', '--run-id', '0', *options])
    return options


if __name__ == '__main__':
    print('\n'.join(load()))
