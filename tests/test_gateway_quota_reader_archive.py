import hashlib
from pathlib import Path
import subprocess
import sys
import tarfile
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]


def test_quota_reader_archives_are_reproducible_and_exact(tmp_path):
    outputs = [tmp_path / 'first', tmp_path / 'second']
    for output in outputs:
        subprocess.run([sys.executable, '-m', 'tools.gateway_quota_reader_archive', '--output', str(output)],
                       cwd=ROOT, check=True)

    tar_name = 'gateway-quota-reader.tar'
    zip_name = 'gateway-quota-reader.zip'
    archive_names = (tar_name, zip_name)
    digests = []
    for output in outputs:
        assert {path.name for path in output.iterdir()} == {tar_name, zip_name, 'SHA256SUMS'}
        digest = {name: hashlib.sha256((output / name).read_bytes()).hexdigest() for name in archive_names}
        assert (output / 'SHA256SUMS').read_bytes() == (
            f'{digest[tar_name]}  {tar_name}\n{digest[zip_name]}  {zip_name}\n'.encode('ascii')
        )
        digests.append(digest)
    assert digests[0] == digests[1]

    reader_name = 'tools/lua/limit_semantic_provider.lua'
    reader = (ROOT / reader_name).read_text(encoding='ascii').encode('ascii')
    sums = f'{hashlib.sha256(reader).hexdigest()}  {reader_name}\n'.encode('ascii')
    members = ['SHA256SUMS', reader_name]
    with tarfile.open(outputs[0] / tar_name, 'r:') as archive:
        assert archive.getnames() == members
        for member in archive.getmembers():
            assert member.isfile()
            assert (member.mtime, member.uid, member.gid, member.mode) == (0, 0, 0, 0o644)
            assert (member.uname, member.gname) == ('', '')
        assert archive.extractfile(reader_name).read() == reader
        assert archive.extractfile('SHA256SUMS').read() == sums
    with ZipFile(outputs[0] / zip_name) as archive:
        assert archive.namelist() == members
        assert all(entry.date_time == (1980, 1, 1, 0, 0, 0) for entry in archive.infolist())
        assert archive.read(reader_name) == reader
        assert archive.read('SHA256SUMS') == sums
