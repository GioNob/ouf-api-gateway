"""Read-only replay of synthetic sprint-05 handoff using the giro-25 interpreter."""
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

CONTRACTS = Path(__file__).resolve().parents[1] / 'contracts'

CHECK = """
import runpy, sys, tempfile
from pathlib import Path
script = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(script.parent))
sys.argv = [str(script), '--check']
original = tempfile.TemporaryDirectory

def scratch(*args, **kwargs):
    kwargs.pop('dir', None)
    return original(*args, **kwargs)

# The reference generators would otherwise put scratch directories in the handoff.
tempfile.TemporaryDirectory = scratch
runpy.run_path(str(script), run_name='__main__')
"""


def check_history(handoff, snapshot):
    v1 = runpy.run_path(str(handoff / 'contratto/valida.py'))
    # CSV 130 has its own pinned inventory in test_csv_local_key.test_shared_bytes.
    local_v2 = CONTRACTS / 'ouf.row-model.v2'
    manifest = local_v2 / 'csv-130/impronte.json'
    additions = {(local_v2 if name.endswith('.schema.json') else manifest.parent) / name
                 for name in json.loads(manifest.read_bytes())}
    additions.add(manifest)
    folder = snapshot / 'contratto-v2'
    hashes = v1['read'](folder / 'impronte.json')
    assert len(hashes) == 51 and hashes == {
        p.relative_to(folder).as_posix(): v1['H'](v1['read'](p))
        for p in folder.rglob('*.json') if p != folder / 'impronte.json'}
    for version, name in [(2, 'contratto-v2'), (1, 'contratto')]:
        root = snapshot / name
        local = CONTRACTS / f'ouf.row-model.v{version}'
        original = {p.relative_to(root): p.read_bytes() for p in root.rglob('*.json')}
        assert original == {p.relative_to(local): p.read_bytes() for p in local.rglob('*.json')
                            if p not in additions}
        print(name, len(original), 'byte-identical', flush=True)
        subprocess.run([sys.executable, '-B', root / 'valida.py'], check=True)
        # v2 checks the tag and tracked Python sources before executing the scenarios.
        subprocess.run([sys.executable, '-B', '-c', CHECK, handoff / name / 'genera.py'], check=True)


def main(handoff):
    if not __debug__:
        raise RuntimeError('Assertions required')
    # The frozen v2 validator inventories every JSON below its own directory.
    with TemporaryDirectory() as tmp:
        snapshot = Path(tmp)
        shutil.copytree(handoff / 'contratto', snapshot / 'contratto')
        shutil.copytree(handoff / 'contratto-v2', snapshot / 'contratto-v2',
                        ignore=shutil.ignore_patterns('csv-130'))
        check_history(handoff, snapshot)


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
