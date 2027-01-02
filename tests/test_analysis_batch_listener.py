import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from test_analysis_batch_mandate import TLSFixture

from tools.analysis_batch_service import BASE, application
from tools.authority_credentials import CREDENTIAL_MAX_BYTES, credential


ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT = Path(os.environ.get('OUF_TEST_AUTHORITY_ENTRYPOINT', ROOT / 'deploy/authority/entrypoint.py'))
KEYS = ('startKey', 'bindingKey', 'semanticReadKey', 'semanticDiscoveryKey')


class AnalysisBatchListenerSmoke(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name).resolve()
        self.tls = TLSFixture(self.directory)
        self.host = self.tls.address[0]
        # Keep a port reserved without listening so all owner calls fail locally.
        offline = socket.socket()
        self.addCleanup(offline.close)
        offline.bind(self.tls.address)
        self.offline_url = f'https://{self.host}:{offline.getsockname()[1]}'

    def profile(self, source, port=8443):
        gateway = dict(url=self.offline_url, **self.tls.profiles['gateway'])
        pins = {role: pin for pin, role in self.tls.pins.items()}
        profile = dict(
            contract='ouf.analysis.batch.installation.v2', installationId='fixture', issuer='test-issuer',
            audience='gateway', workload='mcp', authorization=gateway, rights=gateway,
            mcpState=gateway, semantic=gateway, clockSkewMs=500, timeoutSeconds=2, readinessSeconds=1,
            maxResultBytes=1024, dispatchCapacity=2,
            listen=dict(host=self.host, port=port, **self.tls.profiles['server'],
                        mcpCertSha256=pins['mcp'], humanRelayCertSha256=pins['human']),
        )
        env = os.environ.copy()
        if 'OUF_TEST_AUTHORITY_ENTRYPOINT' not in env:
            env['PYTHONPATH'] = os.pathsep.join(filter(None, (str(ROOT), env.get('PYTHONPATH'))))
        for index, field in enumerate(KEYS):
            value = secrets.token_hex(32)
            if source == 'File':
                path = self.directory / f'{field}.fixture'
                path.write_bytes(value.encode('ascii') + (b'\r\n' if index == 0 else b'\n'))
                profile[field + 'File'] = str(path)
            else:
                name = f'OUF_TEST_BATCH_KEY_{index}'
                env[name] = value
                profile[field + 'Env'] = name
        return profile, env

    def request(self, port, path, *, method='GET'):
        context = ssl.create_default_context(cafile=self.tls.ca)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        connection = http.client.HTTPSConnection(self.host, port, timeout=1, context=context)
        try:
            connection.request(method, path)
            with connection.getresponse() as response:
                return response.status, response.read()
        finally:
            connection.close()

    def test_listener_starts_with_mounted_files_and_environment_references(self):
        for source in ('File', 'Env'):
            with self.subTest(source=source):
                with socket.socket() as available:
                    available.bind(self.tls.address)
                    port = available.getsockname()[1]
                profile, env = self.profile(source, port)
                path = self.directory / 'profile.json'
                path.write_text(json.dumps(profile), encoding='utf-8')
                env['OUF_ANALYSIS_BATCH_PROFILE'] = str(path)
                process = subprocess.Popen([sys.executable, str(ENTRYPOINT), 'analysis-batch'], env=env)
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        self.assertIsNone(process.poll(), 'listener exited during startup')
                        try:
                            self.assertEqual(self.request(port, '/health/live'), (204, b''))
                            break
                        except (ConnectionRefusedError, TimeoutError):
                            if time.monotonic() >= deadline:
                                self.fail('listener did not become live')
                            time.sleep(0.1)
                    self.assertEqual(self.request(port, '/health/ready'), (503, b''))
                    status, raw = self.request(port, BASE + 'issue', method='POST')
                    self.assertEqual((status, json.loads(raw)), (403, {'code': 'ANALYSIS_WORKLOAD_PROOF_REQUIRED'}))
                finally:
                    process.kill()
                    process.wait(timeout=5)

    def test_profile_requires_one_source_for_each_independent_key(self):
        profile, _ = self.profile('File')
        with self.assertRaisesRegex(ValueError, 'exactly one of startKeyFile and startKeyEnv required'):
            application(dict(profile, startKeyEnv='OUF_TEST_BATCH_KEY_0'))
        with self.assertRaisesRegex(ValueError, 'invalid startKeyFile'):
            application(dict(profile, startKeyFile='relative.fixture'))
        with self.assertRaisesRegex(ValueError, 'signing keys must be independent'):
            application(dict(profile, startKeyFile=profile['bindingKeyFile']))
        del profile['startKeyFile']
        with self.assertRaisesRegex(ValueError, 'exactly one of startKeyFile and startKeyEnv required'):
            application(profile)

    def test_file_credentials_reject_malformed_or_oversized_input(self):
        path = self.directory / 'key.fixture'
        for value in (b'', b'\xff', b'x\ny', b'x\x00y', b'x' * (CREDENTIAL_MAX_BYTES + 1)):
            path.write_bytes(value)
            with self.assertRaisesRegex(ValueError, '^invalid startKeyFile$'):
                credential({'startKeyFile': str(path)}, 'startKeyFile', 'startKeyEnv')
        with self.assertRaisesRegex(ValueError, '^invalid startKeyFile$'):
            credential({'startKeyFile': str(self.directory)}, 'startKeyFile', 'startKeyEnv')

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires POSIX FIFOs')
    def test_file_credentials_reject_fifo_without_waiting_for_a_writer(self):
        path = self.directory / 'key.fifo'
        os.mkfifo(path)
        with self.assertRaisesRegex(ValueError, '^invalid startKeyFile$'):
            credential({'startKeyFile': str(path)}, 'startKeyFile', 'startKeyEnv')
