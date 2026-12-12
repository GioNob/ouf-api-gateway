"""Read-only replay of synthetic sprint-05 handoff using the giro-25 interpreter."""
from pathlib import Path
import runpy
import subprocess
import sys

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


def main(handoff):
    if not __debug__:
        raise RuntimeError('Assertions required')
    v1 = runpy.run_path(str(handoff / 'contratto/valida.py'))
    folder = handoff / 'contratto-v2'
    hashes = v1['read'](folder / 'impronte.json')
    assert len(hashes) == 51 and hashes == {
        p.relative_to(folder).as_posix(): v1['H'](v1['read'](p))
        for p in folder.rglob('*.json') if p.name != 'impronte.json'}
    for version, name in [(2, 'contratto-v2'), (1, 'contratto')]:
        root = handoff / name
        local = Path(__file__).resolve().parents[1] / 'contracts' / f'ouf.row-model.v{version}'
        original = {p.relative_to(root): p.read_bytes() for p in root.rglob('*.json')}
        assert original == {p.relative_to(local): p.read_bytes() for p in local.rglob('*.json')}
        print(name, len(original), 'byte-identical', flush=True)
        subprocess.run([sys.executable, '-B', root / 'valida.py'], check=True)
        # v2 checks the tag and tracked Python sources before executing the scenarios.
        subprocess.run([sys.executable, '-B', '-c', CHECK, root / 'genera.py'], check=True)


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
