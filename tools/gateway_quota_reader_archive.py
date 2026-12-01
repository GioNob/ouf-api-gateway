"""Build the reproducible Gateway quota reader delivery for D-107."""

import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import stat
import subprocess
import tarfile
from zipfile import ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
READER = 'tools/lua/limit_semantic_provider.lua'
MODE = 0o644


def checksums(files: dict[str, bytes]) -> bytes:
    return ''.join(f'{hashlib.sha256(raw).hexdigest()}  {name}\n'
                   for name, raw in sorted(files.items())).encode('ascii')


def build(output: Path) -> None:
    # Read the tested commit's bytes even on checkouts with CRLF conversion.
    reader = subprocess.check_output(['git', 'cat-file', 'blob', f'HEAD:{READER}'], cwd=ROOT)
    if not 0 < len(reader) <= 32768 or not reader.isascii() or b'\r' in reader:
        raise ValueError('D-107 requires an ASCII quota reader in LF format within 32768 bytes')

    files = {READER: reader, 'SHA256SUMS': checksums({READER: reader})}
    output.mkdir(parents=True, exist_ok=True)
    tar_path = output / 'gateway-quota-reader.tar'
    zip_path = output / 'gateway-quota-reader.zip'

    # ouf-deploy #217 pins a ZIP digest and reads READER directly from that ZIP.
    with tarfile.open(tar_path, 'w', format=tarfile.USTAR_FORMAT) as tar, ZipFile(zip_path, 'w') as zip_file:
        for name, raw in sorted(files.items()):
            member = tarfile.TarInfo(name)
            member.size = len(raw)
            member.mode = MODE
            member.mtime = member.uid = member.gid = 0
            tar.addfile(member, BytesIO(raw))

            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3  # Unix metadata on all build hosts.
            entry.external_attr = (stat.S_IFREG | MODE) << 16
            zip_file.writestr(entry, raw)

    archives = {path.name: path.read_bytes() for path in (tar_path, zip_path)}
    (output / 'SHA256SUMS').write_bytes(checksums(archives))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    build(parser.parse_args().output)
