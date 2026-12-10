"""Entrypoint for the packaged Gateway authority command."""
import os
import sys
from pathlib import Path


def main():
    if sys.argv[1:] != ['analysis-batch']:
        print('expected one command: analysis-batch', file=sys.stderr)
        return 2
    profile = os.environ.get('OUF_ANALYSIS_BATCH_PROFILE', '')
    if not Path(profile).is_absolute():
        print('OUF_ANALYSIS_BATCH_PROFILE must be an absolute path', file=sys.stderr)
        return 2
    from tools.analysis_batch_service import main as serve

    serve(['--profile', profile])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
