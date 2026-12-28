"""D-080 source rehearsal only, entirely local. No checkout or image operations."""
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from tests import test_row_model_gateway as gw, test_row_model_v2_gateway as v2
from tests.row_model_load import Bundles
from tests.test_row_model_qualification import test_signed_api_issue_expire_and_listener_audit

PREVIOUS = 'ba3708297639168f0fe1397a10213286f5116419'
ROOT = Path(__file__).resolve().parents[1]
# This runs inside the unpacked predecessor, with its own tools package and schemas.
BUILD = """
from tools.gateway_release_bundle import generate
from pathlib import Path
import sys
generate(Path(sys.argv[1]), sys.argv[2], '.github/workflows/ci.yml', '11', include_analysis_batch_start=True)
"""
APPEND = """
from tools.analysis_batch_store import BatchMandateAudit
from tools.analysis_batch_protocol import parse
from pathlib import Path
import sqlite3, sys
p = Path(sys.argv[1])
with sqlite3.connect(p) as db:
    events = [parse(data) for data, in db.execute('select event from analysis_batch_audit_v1 order by sequence')]
assert [e['action'] for e in events].count('issue') == 2
BatchMandateAudit(p, 'fixture').write(dict(installation='fixture', action='read', outcome='VERIFIED'))
"""


def main():
    if not __debug__:
        raise RuntimeError('Assertions required')
    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        old = base / 'previous'
        archive = subprocess.check_output(['git', '--no-lazy-fetch', 'archive', '--format=zip', PREVIOUS, '--',
                                           'config', 'contracts', 'ops', 'ouf-config', 'schemas',
                                           'tools', 'vendor', 'tests', 'deploy/authority'], cwd=ROOT)
        with ZipFile(io.BytesIO(archive)) as files:
            files.extractall(old)

        def run(*args):
            subprocess.run([sys.executable, '-B', *args], cwd=old, check=True)

        def package(name):
            path = base / name
            run('-c', BUILD, path, PREVIOUS)
            with ZipFile(base / (name + '.zip'), 'w') as z:
                for file in path.iterdir():
                    z.write(file, file.name)
            with ZipFile(base / (name + '.zip')) as z:
                assert set(z.namelist()) == {'bundle.json', 'manifest.json', 'SHA256SUMS'}
                for line in z.read('SHA256SUMS').decode().splitlines():
                    digest, member = line.split()
                    assert sha256(z.read(member)).hexdigest() == digest
                resources = json.loads(z.read('bundle.json'))['resources']
                assert not any(r['id'].startswith('row-model-') for r in resources)
                assert any('ouf-analysis-start-key-env' in r['body'].get('labels', {}) for r in resources)
                return {k: z.read(k) for k in z.namelist()}

        baseline = package('baseline')
        factory = Bundles(base)
        v1 = gw.release_routes(factory, True, False)
        dual = gw.release_routes(factory, True, False, v2=True, exchange=True)
        for profile in (v1, dual):
            assert gw.service((None, profile), 'catalog', None) is None
        v2.test_same_contract_across_assess_attest_and_private_read((v1, dual))
        test_signed_api_issue_expire_and_listener_audit((v1, dual), base)
        assert package('rebuilt') == baseline
        # Restore the saved ZIP, not the rebuild. Never overwrite installation files.
        with ZipFile(base / 'baseline.zip') as archive:
            archive.extractall(base / 'restored')
        assert {p.name: p.read_bytes() for p in (base / 'restored').iterdir()} == baseline
        path = base / 'audit.sqlite'
        run('-c', APPEND, path)
        with sqlite3.connect(path) as db:
            assert db.execute('pragma integrity_check').fetchone() == ('ok',)
            assert json.loads(db.execute('select event from analysis_batch_audit_v1 order by sequence desc limit 1')
                              .fetchone()[0])['action'] == 'read'
        db.close()
        run('-m', 'pytest', '-p', 'no:cacheprovider', '-q', 'tests/test_analysis_batch_listener.py',
            'tests/test_analysis_batch_mandate.py', '-k', 'listener_starts or d129_compact or issue_attests or remote_outage')
        print('D-080 local source/profile and audit only', PREVIOUS, sha256(baseline['bundle.json']).hexdigest())


if __name__ == '__main__':
    main()
