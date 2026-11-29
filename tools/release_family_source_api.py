"""Materialize the internal source API fetch route for the governed bundle."""
from pathlib import Path
import re


FETCH_ID = 'source-api-fetch'
FETCH_PATH = '/internal/sources/v1/fetch'
ADAPTER = 'ouf-source-api-adapter'
MAX_REQUEST_BYTES = 16384
LUA = Path(__file__).with_name('lua') / 'admit_source_api_fetch.lua'


def upstream_tls_configuration(ca_file):
    """NGINX configuration for the dedicated APISIX data plane serving fetch."""
    if (not isinstance(ca_file, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]{1,255}', ca_file)
            or '..' in ca_file.split('/')):
        raise ValueError('absolute adapter CA file required')
    return {'http_server_location_configuration_snippet': (
        f'proxy_ssl_trusted_certificate {ca_file};\n'
        'proxy_ssl_verify on;\n'
        'proxy_ssl_verify_depth 2;\n'
        'proxy_ssl_name $upstream_host;\n'
        'proxy_ssl_server_name on;\n'
        'set $ouf_source_api_tls_verified 1;'
    )}


def resources(installation):
    profile = 'gateway.sourceApi.'
    rate = 'gateway.rateLimits.sourceApiFetch.'
    host = installation('services.bindings.' + ADAPTER)
    scope = installation(profile + 'fetchScope')
    yield {'kind': 'routes', 'id': FETCH_ID, 'body': {
        'name': FETCH_ID,
        'uri': FETCH_PATH,
        'host': installation(profile + 'internalHost'),
        'methods': ['POST'],
        'status': 1,
        'labels': {
            'ouf-installation': installation('installationId'),
            'ouf-ingestion-workload': installation('iam.workloadClients.ingestion'),
            'ouf-onboarding-workload': installation('iam.workloadClients.onboarding'),
            'ouf-source-fetch-key-env': installation(profile + 'receiptKeyEnv'),
        },
        'plugins': {
            'client-control': {'max_body_size': MAX_REQUEST_BYTES},
            'openid-connect': {
                'bearer_only': True, 'unauth_action': 'deny', 'use_jwks': True, 'ssl_verify': True,
                'set_access_token_header': False, 'set_id_token_header': False, 'set_userinfo_header': False,
                'client_id': installation('gateway.requiredAudience'),
                'client_secret': installation('gateway.oidcClientSecretRef'),
                'discovery': installation('caddy.oidcDiscoveryUrl'),
                'required_scopes': [scope],
                'claim_validator': {
                    'issuer': {'valid_issuers': [installation('gateway.issuerUrl')]},
                    'audience': {'required': True, 'match_with_client_id': True},
                },
            },
            'serverless-post-function': {'phase': 'access', 'functions': [LUA.read_text(encoding='utf-8')]},
            'limit-count': {
                '_meta': {'priority': -2001},  # After workload admission in serverless-post-function.
                'count': installation(rate + 'count'),
                'time_window': installation(rate + 'timeWindowSeconds'),
                'key_type': 'constant', 'key': FETCH_ID,
                'rejected_code': 429, 'rejected_msg': 'SOURCE_RATE_LIMITED', 'allow_degradation': False,
            },
        },
        'upstream': {
            'type': 'roundrobin', 'scheme': 'https', 'retries': 0,
            'pass_host': 'rewrite', 'upstream_host': host,
            'nodes': [{'host': host, 'port': installation('services.ports.' + ADAPTER), 'weight': 1}],
            'timeout': {'connect': 3, 'send': 3, 'read': installation(profile + 'readTimeoutSeconds')},
        },
    }}
