import hashlib

from tools.shared_contracts import discrepancies


def test_shared_contracts():
    assert list(discrepancies()) == []


def test_drift(tmp_path):
    registry = {'sample': {'authority': 'Owner', 'sha256': {'sample': hashlib.sha256(b'a\n').hexdigest()}}}
    path = tmp_path / 'sample'
    assert list(discrepancies(tmp_path, registry)) == ['Owner sample: missing']
    path.write_bytes(b'a\r\n')
    assert not list(discrepancies(tmp_path, registry))
    path.write_bytes(b'b\n')
    assert next(discrepancies(tmp_path, registry)).startswith('Owner sample: expected ')
    assert list(discrepancies(tmp_path, {})) == ['sample: unregistered']
