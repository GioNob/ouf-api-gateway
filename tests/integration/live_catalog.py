"""Linux-only APISIX integration. Never fetch images, publish ports or use host networking."""
import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

import jwt
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.materialize_semantic_provider_tls import materialize_tls  # noqa: E402

CONF = '/usr/local/apisix/conf/'
APP = ['python', '-B', '/lab.py']
PEM = serialization.Encoding.PEM


def write(path, data):
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data if isinstance(data, str) else json.dumps(data))
    path.chmod(0o644)  # Synthetic fixtures only, under a private tmpfs directory.


class Authority:
    def __init__(self, name):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.ca = self.issue(self.key, [], ca=True)

    def issue(self, key, names, ca=False, client=False, expired=False):
        now = datetime.now(timezone.utc)
        subject = self.name if ca else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(self.name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=2))
                   .not_valid_after(now + timedelta(days=-1 if expired else 1))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), False)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, None, None), True))
        if names:
            usage = ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH
            builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
                       .add_extension(x509.ExtendedKeyUsage([usage]), False))
        return builder.sign(self.key, hashes.SHA256()).public_bytes(PEM)

    def pair(self, dest, names, *, client=False, expired=False):
        key = ec.generate_private_key(ec.SECP256R1())
        write(dest.with_suffix('.key'), key.private_bytes(PEM, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
        write(dest.with_suffix('.pem'), self.issue(key, names, client=client, expired=expired))


def catalogs(folder, ids):
    entries = [dict(id=name, name=name, order=i, authority='LOW', baseUrl=f'https://{name}.example',
                    queryPath='/query', profile='sparql-v1', graph='https://vocab.example/graph',
                    namespaces=['https://vocab.example/'], metadataPrefixes=[], ca='/ca/test.pem',
                    credentialFile=None, timeoutSeconds=4, maxRequestBytes=65536,
                    maxResponseBytes=1048576, concurrency=3, quotaPerMinute=30)
               for i, name in enumerate(ids, 1)]
    write(folder / 'config/catalogs.json', dict(tlsName='egress.example', catalogs=entries))


def prepare(folder):
    for name in ('one', 'two', 'issuer', 'tls', 'catalog', 'config', 'client', 'quota', 'state'):
        (folder / name).mkdir()
        (folder / name).chmod(0o777 if name in ('quota', 'state') else 0o755)
    shutil.copyfile(Path(__file__).with_name('catalog_lab.py'), folder / 'lab.py')
    (folder / 'lab.py').chmod(0o644)
    ca, clients = Authority('server-lab'), Authority('client-lab')
    for filename in ['client/trust.pem', 'catalog/trust.pem', 'test.pem']:
        write(folder / filename, ca.ca)
    write(folder / 'tls/gateway-ca.pem', clients.ca)
    ca.pair(folder / 'tls/server', ['egress.example'])
    clients.pair(folder / 'catalog/client', ['semantic-gateway.example'], client=True)
    ca.pair(folder / 'listener', ['gateway.example'])
    ca.pair(folder / 'one/server', ['one.example'])
    ca.pair(folder / 'two/server', ['two.example', 'three.example'])
    ca.pair(folder / 'issuer/server', ['issuer.example'])
    catalogs(folder, ('one', 'two'))
    write(folder / 'catalog/quota.json', dict(count=300, timeWindowSeconds=60))
    write(folder / 'quota/window', '0 0\n')
    binding = json.loads((ROOT / 'deploy/live-catalog/gateway.example.json').read_text())
    plan = materialize_tls(binding, dict(listenAddress='0.0.0.0', listenPort=9443,
                                        serverHostname='gateway.example', sslResourceId='lab'),
                           certificate_pem=(folder / 'listener.pem').read_text(),
                           private_key_pem=(folder / 'listener.key').read_text())
    plan['runtimeConfiguration']['apisix']['dns_resolver'] = ['127.0.0.11']
    write(folder / 'config.yaml', yaml.safe_dump(plan['runtimeConfiguration']))
    write(folder / 'apisix.yaml', yaml.safe_dump(plan['resources']) + '\n#END\n')

    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(signer.public_key()))
    write(folder / 'issuer/keys', dict(keys=[dict(jwk, kid='lab', use='sig', alg='RS256')]))
    issuer = binding['liveCatalog']['issuer']
    write(folder / 'issuer/discovery', dict(issuer=issuer, jwks_uri=issuer + '/jwks',
          authorization_endpoint=issuer + '/auth', token_endpoint=issuer + '/token',
          id_token_signing_alg_values_supported=['RS256']))
    now = int(time.time())
    for name, workload in [('token', 'semantic'), ('other', 'unrelated')]:
        claims = dict(iss=issuer, aud='southbound', sub='lab', azp=workload, scope='catalog.read',
                      ouf_actor_type='SERVICE', tenant_id='lab', iat=now, exp=now + 120)
        write(folder / 'client' / name, jwt.encode(claims, signer, 'RS256', {'kid': 'lab'}))
    source = ROOT / 'tests/fixtures/semantic-hlazy-queries/standalone-address-native.rq'
    query = re.sub(r'FROM <[^>]+>', 'FROM <https://vocab.example/graph>', source.read_text())
    query = re.sub(r'"https://[^"]+/"', '"https://vocab.example/"', query)
    write(folder / 'client/query', query)
    return ca, clients


class Lab:
    def __init__(self, folder, deadline):
        self.folder, self.deadline = folder, deadline
        self.network, self.containers = None, {}
        self.tag = 'catalog-' + uuid.uuid4().hex
        self.stage = 'preflight'

    def docker(self, *args, timeout=None, check=True):
        remaining = self.deadline - time.monotonic() if timeout is None else timeout
        if remaining <= 0:
            raise TimeoutError()
        result = subprocess.run(['docker', '--host=unix:///var/run/docker.sock', *args],
                                capture_output=True, timeout=remaining)
        if check and result.returncode:
            raise RuntimeError('docker ' + args[0])
        return result

    def resource(self, *args):
        ident = self.docker(*args).stdout.decode().strip()
        if not re.fullmatch('[a-f0-9]{64}', ident):
            raise RuntimeError('missing resource ID')
        return ident

    def create(self, role, number, image, mounts, command, *options):
        args = ['create', '--pull=never', '--network', self.network, '--ip', '192.0.2.' + str(number),
                '--network-alias', role + '.example', '--dns', '192.0.2.254',
                '--label', 'ouf.lab=' + self.tag, '--security-opt=no-new-privileges', '--restart=no']
        if role != 'gateway':
            args.extend(['--read-only', '--cap-drop=ALL', '--user=10001:10001', '--tmpfs=/tmp:rw,noexec,size=16m',
                         '--sysctl=net.ipv4.ip_unprivileged_port_start=0'])
            mounts['lab.py'] = '/lab.py'
        for name, dest in mounts.items():
            access = '' if name in ('quota', 'state') else ',readonly'
            args += ['--mount', f'type=bind,src={self.folder/name},dst={dest}{access}']
        cid = self.resource(*args, *options, image, *command)
        self.containers[role] = cid
        self.docker('start', cid)

    def close(self):
        try:
            if self.containers:
                self.docker('rm', '-fv', *self.containers.values(), timeout=6)
        finally:
            if self.network:
                self.docker('network', 'rm', self.network, timeout=3)

    def check(self, case):
        self.stage = case
        res = self.docker('exec', self.containers['client'], *APP, case)
        print(case, 'OK', res.stdout.decode().strip(), flush=True)

    def ready(self, role, port):
        self.stage = 'ready ' + role
        code = ("import socket,time\nfor _ in range(80):\n"
                f" try: socket.create_connection(('{role}.example',{port}),.2).close();break\n"
                " except OSError: time.sleep(.1)\nelse: raise SystemExit(1)")
        self.docker('exec', self.containers['client'], 'python', '-c', code)

    def restart(self):
        cid = self.containers['egress']
        self.docker('kill', '--signal=KILL', cid)
        self.docker('start', cid)
        self.ready('egress', 8443)

    def run(self, args):
        # Resolve tags once. Start only the verified local IDs, even if tags move.
        images = []
        for image in (args.gateway, args.relay, args.python):
            if not image or image.startswith('-'):
                raise ValueError('image')
            ident = self.docker('image', 'inspect', '--format', '{{.Id}}', image).stdout.decode().strip()
            if not re.fullmatch('sha256:[a-f0-9]{64}', ident):
                raise ValueError('image ID')
            images.append(ident)
        gateway, relay, python = images
        ca, clients = prepare(self.folder)
        self.stage = 'network'
        self.network = self.resource('network', 'create', '--internal', '--subnet=192.0.2.0/24',
                                     '--label', 'ouf.lab=' + self.tag, self.tag)
        for i, role in enumerate(('one', 'two', 'issuer'), 12):
            self.stage = role
            self.create(role, i, python, {role: '/fixture'}, [*APP, 'fake'])
        self.stage = 'client'
        self.create('client', 15, python, {'client': '/fixture'}, ['python', '-c', 'import time;time.sleep(65)'])
        self.stage = 'egress'
        self.create('egress', 11, relay, {'tls': '/tls', 'state': '/state', 'config': '/config',
                    'test.pem': '/ca/test.pem'}, [*APP, 'relay'], '--env=PYTHONPATH=/app', '--pids-limit=64',
                    '--memory=1g', '--add-host=one.example:192.0.2.12', '--add-host=two.example:192.0.2.13',
                    '--add-host=three.example:192.0.2.13')
        self.ready('egress', 8443)
        self.stage = 'gateway'
        self.create('gateway', 10, gateway, {'catalog': '/catalog', 'quota': '/quota',
                    'config.yaml': CONF + 'config.yaml', 'apisix.yaml': CONF + 'apisix.yaml'}, [],
                    '--env=CATALOG_OIDC=synthetic-only')
        self.ready('gateway', 9443)
        self.check('initial')
        self.docker('kill', '--signal=USR1', self.containers['two'])
        self.docker('exec', self.containers['two'], 'python', '-c',
                    "import pathlib,time\nfor _ in range(50):\n"
                    " if pathlib.Path('/tmp/stopped').exists():break\n"
                    " time.sleep(.02)\nelse:raise SystemExit(1)")
        self.check('offline')
        self.restart()
        self.check('restarted')
        self.docker('kill', self.containers['two'])
        self.docker('start', self.containers['two'])
        self.ready('two', 443)
        ca.pair(self.folder / 'tls/server', ['egress.example'], expired=True)
        self.restart()
        self.check('expired')
        ca.pair(self.folder / 'tls/server', ['egress.example'])
        self.restart()
        clients.pair(self.folder / 'catalog/client', ['semantic-gateway.example'], client=True, expired=True)
        self.check('client-expired')
        clients.pair(self.folder / 'catalog/client', ['semantic-gateway.example'], client=True)
        catalogs(self.folder, ('one', 'two', 'three'))
        self.restart()
        self.check('third')
        write(self.folder / 'catalog/quota.json', dict(count=1, timeWindowSeconds=60))
        self.check('aggregate')
        self.stage = 'privacy'
        for role in ('gateway', 'egress'):
            logs = self.docker('logs', self.containers[role])
            if any(s in (logs.stdout + logs.stderr).lower() for s in (b'privatemarkerz', b'labfetchmarker', b'uri=')):
                raise RuntimeError('request logged')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for image in ('gateway', 'relay', 'python'):
        parser.add_argument('--' + image, required=True)
    args = parser.parse_args()
    if not __debug__ or not sys.platform.startswith('linux'):
        sys.exit('Linux and Python assertions required')
    os.environ.pop('DOCKER_CONTEXT', None)
    os.environ.pop('DOCKER_TLS_VERIFY', None)
    os.environ.pop('DOCKER_CERT_PATH', None)
    with tempfile.TemporaryDirectory(dir='/dev/shm') as tmp:
        os.environ['DOCKER_CONFIG'] = str(Path(tmp) / 'docker')
        lab = Lab(Path(tmp), time.monotonic() + 48)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit('terminated'))
        try:
            lab.run(args)
        except Exception as exc:
            sys.exit(f'FAILED {lab.stage} ({type(exc).__name__})')
        finally:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            lab.close()
    print('PASS')


if __name__ == '__main__':
    main()
