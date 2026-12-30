"""Common ouf.tls-identity.v1 vectors, with the same decoded SANs as SSLSocket."""
import json
import ssl
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from tools import analysis_batch_service as service

ROOT = Path(__file__).with_name('vettori')
VECTORS = json.loads((ROOT / 'vettori.json').read_bytes())['vectors']


def peer(name):
    path = ROOT / (name + '.pem')
    der = ssl.PEM_cert_to_DER_cert(path.read_text())
    decoded = ssl._ssl._test_decode_cert(str(path))
    return Mock(getpeercert=lambda binary_form=False: der if binary_form else decoded)


@pytest.mark.parametrize('name,expected', VECTORS.items())
def test_identity(name, expected):
    assert service.tls_identity(peer(name)) == expected


def test_verified_leaf_only(tmp_path):
    from tests.test_codelist_exchange_live import Authority

    foreign = Authority(tmp_path, 'foreign').path

    def verify(name, at, ca=ROOT / 'ca.pem'):
        return subprocess.run(['openssl', 'verify', '-purpose', 'sslclient', '-attime', str(at),
                               '-trusted', ca, ROOT / (name + '.pem')],
                              capture_output=True, text=True)

    for name in ('primo', 'rinnovato'):
        assert verify(name, 1830297600).returncode == 0
        unknown = verify(name, 1830297600, foreign)
        assert unknown.returncode != 0 and 'error 20 at 0' in unknown.stderr
        expired = verify(name, 2524608000)
        assert expired.returncode != 0 and 'error 10 at 0' in expired.stderr


def test_saved_pin():
    saved = {service.tls_identity(peer('primo')): 'ingestion'}
    assert peer('primo').getpeercert(True) != peer('rinnovato').getpeercert(True)
    for name in VECTORS:
        assert (service.tls_identity(peer(name)) in saved) == (name in ('primo', 'rinnovato'))


@pytest.mark.parametrize('name,expected', VECTORS.items())
def test_lua_identity(name, expected):
    from tests.test_execute_delegation import Engine
    from tools.csv_lua import lua_source

    engine = Engine({})
    cert = peer(name)
    names = engine.lua.table_from([engine.lua.table_from([kind.encode(), value.encode()])
                                   for kind, value in cert.getpeercert()['subjectAltName']])
    engine.modules[b'resty.openssl.x509'] = engine.lua.eval(b"""
        function(names)
            return {new=function() return {get_subject_alt_name=function()
                return {each=function()
                    local i = 0
                    return function()
                        i = i + 1
                        if names[i] then return names[i][1], names[i][2] end
                    end
                end}
            end} end}
        end""")(names)
    engine.modules[b'ngx.ssl'] = engine.lua.table_from({b'cert_pem_to_der': lambda _: cert.getpeercert(True)})
    identity = engine.lua.execute(lua_source('tls_identity.lua').encode() + b'\nreturn tls_identity')
    assert identity((ROOT / (name + '.pem')).read_bytes()) == (expected and expected.encode())


def test_tls_wait_before_sending():
    transport = Mock(timeout=5)
    transport.connection.return_value.connect.side_effect = ssl.SSLError()
    before = Mock()
    with pytest.raises(service.Denied) as error:
        service.HTTPS.post(transport, '/', b'', {}, 10, service.AUTHORIZATION_UNAVAILABLE,
                           tls_failure=service.AUTHORIZATION_TLS, before_send=before)
    assert (error.value.status, error.value.code) == (503, service.AUTHORIZATION_TLS)
    before.assert_not_called()
    transport.connection.return_value.request.assert_not_called()
