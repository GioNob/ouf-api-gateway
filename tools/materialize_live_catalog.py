"""Optional, dedicated APISIX data plane for the catalog port."""
import ipaddress
import json
import re
from urllib.parse import urlsplit

from tools.materialize_semantic_provider import LUA, bearer_plugin, file_reference
from tools.materialize_semantic_provider_runtime import exact, hostname
from tools.semantic_provider_admission import AdmissionBinding


def catalog_plan(existing, config):
    exact(config, ('liveCatalog',))
    if existing != {'routes': []}:
        raise ValueError('dedicated catalog data plane required')
    spec = config['liveCatalog']
    identity = ('installation', 'issuer', 'audience', 'workload', 'scope', 'tenants')
    files = ('trustedCertificateFile', 'clientCertificateFile', 'clientKeyFile',
             'rateLimitFile', 'rateLimitStateDirectory')
    exact(spec, (*identity, *files, 'oidcSecretRef', 'tlsName', 'peerAddress'))
    binding = AdmissionBinding(*(spec[k] for k in identity))
    binding.validate()
    issuer = urlsplit(binding.issuer)
    if (not issuer.hostname or issuer.username is not None or issuer.query or issuer.fragment
            or not re.fullmatch(r'https://[a-z0-9.-]+(?::[0-9]+)?(?:/[a-zA-Z0-9._~-]+)*/?', binding.issuer)
            or issuer.port == 0 or issuer.hostname == spec['tlsName']
            or not re.fullmatch(r'\$ENV://[A-Z][A-Z0-9_]{1,127}', spec['oidcSecretRef'])
            or len(binding.tenants) > 32 or len(set(binding.tenants)) != len(binding.tenants)):
        raise ValueError('invalid workload binding')
    hostname(spec['tlsName'])
    address = ipaddress.IPv4Address(spec['peerAddress'])
    if (str(address) != spec['peerAddress'] or not address.is_private or address.is_loopback
            or address.is_reserved or address.is_unspecified or address.is_link_local):
        raise ValueError('private host-mediated peer required')
    paths = [spec[k] for k in files]
    for path in paths:
        file_reference(path)
    if len(set(paths)) != len(paths) or any(p.startswith(paths[-1] + '/') for p in paths[:-1]):
        raise ValueError('distinct read-only files outside quota state required')

    def lua(name):
        return (LUA / name).read_text(encoding='utf-8')

    constants = dict(ISSUER=binding.issuer, WORKLOAD=binding.workload, AUDIENCE=binding.audience,
                     SCOPE=binding.scope, TLS_NAME=spec['tlsName'], PEER=str(address),
                     CERT=spec['clientCertificateFile'], KEY=spec['clientKeyFile'],
                     RATE_FILE=spec['rateLimitFile'], STATE_PATH=spec['rateLimitStateDirectory'])
    prefix = ''.join(f'local {k}={json.dumps(v)}\n' for k, v in constants.items())
    prefix += 'local TENANTS={' + ','.join('[' + json.dumps(v) + ']=true' for v in binding.tenants) + '}\n'
    # Reuse the persistent D-107 reader once, across all catalog IDs and verbs.
    function = (prefix + 'local reserve=(function()\n' + lua('limit_semantic_provider.lua')
                + '\nend)()\nreturn function(conf,ctx)\n' + lua('admit_semantic_workload.lua')
                + lua('live_catalog.lua') + '\nend')
    oidc = bearer_plugin(binding, spec['oidcSecretRef'])
    oidc['claim_validator']['issuer'] = {'valid_issuers': [binding.issuer]}
    route = {
        'id': 'semantic-live-catalog', 'uris': ['/catalogs', '/catalogs/*'], 'methods': ['GET', 'POST'],
        'labels': {'ouf-managed': 'true', 'ouf-installation': binding.installation,
                   'ouf-mediation': 'semantic-live-catalog-v1'},
        'plugins': {'client-control': {'max_body_size': 65536}, 'openid-connect': oidc,
                    'serverless-post-function': {'phase': 'access', 'functions': [function]}},
        # APISIX requires an upstream. Only the access function has the client
        # certificate, and it always terminates the request itself.
        'upstream': {'type': 'roundrobin', 'scheme': 'https', 'retries': 0,
                     'nodes': {f'{address}:8443': 1}, 'pass_host': 'rewrite',
                     'upstream_host': spec['tlsName'], 'timeout': {'connect': 2, 'send': 3, 'read': 40}}}
    return {'routes': [route], 'providerTLSRequirement': {
        'role': 'DEDICATED_SOUTHBOUND', 'mode': 'RESTY_HTTP_MTLS',
        'apisixSSLTrustedCertificate': spec['trustedCertificateFile'],
        'nginxHTTPConfigurationSnippet': (
            f"proxy_ssl_trusted_certificate {spec['trustedCertificateFile']};\n"
            'proxy_ssl_verify on;\nproxy_ssl_session_reuse off;'),
        'installed': False}}
