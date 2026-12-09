"""Load bind-mounted signing keys for the existing D-104 listener command."""

import argparse
import os
from pathlib import Path

from tools import analysis_batch_service
from tools.analysis_batch_protocol import Denied, parse, signing_key, token


def load_keys(profile):
    settings = parse(profile.read_bytes())
    fields = ('startKeyEnv', 'bindingKeyEnv', 'semanticReadKeyEnv', 'semanticDiscoveryKeyEnv')
    keys = {}
    for field in fields:
        name = settings[field]
        if not token(name, r'[A-Z][A-Z0-9_]{0,127}') or name in keys:
            raise ValueError('invalid signing key reference')
        path = Path(os.environ[name + '_FILE'])
        if not path.is_absolute():
            raise ValueError('signing key path must be absolute')
        with path.open('rb') as stream:
            value = stream.read(67).removesuffix(b'\n').removesuffix(b'\r').decode('ascii')
        signing_key(value)
        keys[name] = value
    if len(set(keys.values())) != len(keys):
        raise ValueError('signing keys must be independent')
    return keys


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    args = parser.parse_args()
    if not args.profile.is_absolute():
        parser.error('profile path must be absolute')
    try:
        keys = load_keys(args.profile)
    except (Denied, OSError, TypeError, ValueError, KeyError):
        raise SystemExit('ANALYSIS_BATCH_SIGNING_FILES_INVALID') from None
    os.environ.update(keys)
    analysis_batch_service.main()
