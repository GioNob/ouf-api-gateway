"""Synthetic inputs for the Linux container smoke test; run from the repository root."""
import hashlib
import json
from pathlib import Path
import secrets
import ssl
import sys

from tests.test_iam_keycloak_decisions import profile
from tools.operational_incidents import SQLiteOperationalIncidentStore


def generate(root):
    def save(name, data):
        (root / 'config' / name).write_text(json.dumps(data), encoding='utf-8')

    def endpoint(url):
        return dict(url=url, caFile='/pki/ca.pem', clientCertFile='/pki/gateway.pem', clientKeyFile='/pki/gateway.key')

    SQLiteOperationalIncidentStore(root / 'authority-store' / 'gateway.db').close()
    (root / 'iam-store' / 'iam.db').touch()
    p = profile()
    save('profile.json', p)
    # C5 (task-58f): the resource-server comes from the approved profile; an explicit
    # override must be identical, so the smoke uses the profile's own client.
    save('iam.json', dict(profileFile='/config/profile.json', resourceServer=p['grant']['resourceServer']['clientId'],
                          secretFile='/credential/resource-server', caFile='/pki/ca.pem', store='/state/iam.db',
                          gatewayTlsPrincipal='urn:fixture:gateway'))
    cfg = dict(contract='ouf.analysis.installation.v1', store='/state/gateway.db',
               manifestFile='/app/contracts/mcp-capabilities.json', issuer=p['trust']['issuer'],
               audience='gateway', workload='worker', delegationKeyFile='/credential/delegation',
               introspection=endpoint(p['trust']['introspection']), decisions=endpoint(p['trust']['decisions']),
               reservations=endpoint('https://owner.invalid/reservations'), execute=endpoint('https://owner.invalid'),
               timeoutSeconds=2, mandateTtlSeconds=60, proofTtlSeconds=10, maxResultBytes=1024,
               dispatchEnabled=False, capacity=dict(processes=1, threadsPerProcess=8, instanceConnections=8))
    save('authority.json', cfg)
    cfg['capacity']['threadsPerProcess'] = 9
    save('mismatch.json', cfg)


def generate_analysis_batch(root):
    """D-104 listener profile; needs the batch-* leaves and batch-secret directory from smoke.sh."""
    p = profile()

    def save(name, data):
        (root / 'config' / name).write_text(json.dumps(data), encoding='utf-8')

    def batch_endpoint(service, path=''):
        return dict(url=f'https://{service}.invalid{path}', caFile='/pki/ca.pem',
                    certFile='/pki/gateway.pem', keyFile='/pki/gateway.key')

    def leaf_pin(role):
        pem = (root / 'pki' / f'batch-{role}.pem').read_text(encoding='ascii')
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()

    batch = dict(contract='ouf.analysis.batch.installation.v2', installationId='fixture',
                 issuer=p['trust']['issuer'], audience='gateway', workload='mcp',
                 authorization=batch_endpoint('authorization'), rights=batch_endpoint('rights', '/evidence'),
                 mcpState=batch_endpoint('mcp-state', '/evidence'), semantic=batch_endpoint('semantic'),
                 clockSkewMs=500, timeoutSeconds=2, readinessSeconds=1, maxResultBytes=1024, dispatchCapacity=2,
                 listen=dict(host='0.0.0.0', port=8443, caFile='/pki/ca.pem', certFile='/pki/server.pem',
                             keyFile='/pki/server.key', mcpCertSha256=leaf_pin('mcp'),
                             humanRelayCertSha256=leaf_pin('relay')))
    for role in ('start', 'binding', 'semanticRead', 'semanticDiscovery'):
        name = f'{role}.key'
        (root / 'batch-secret' / name).write_text(secrets.token_hex(32) + '\n', encoding='ascii')
        batch[f'{role}KeyFile'] = f'/credential/{name}'
    save('analysis-batch.json', batch)


if __name__ == '__main__':
    generate(Path(sys.argv[1]))
    generate_analysis_batch(Path(sys.argv[1]))
