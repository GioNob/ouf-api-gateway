"""Anonymous downloads are a terminal APISIX access handler. No owner proxy fall-through."""
import ipaddress
import re
from pathlib import Path

DEFAULT_PREFIX = '/opendata'
DEFAULT_STEM = 'dati'
PUBLIC_ID = 'public-open-data'
SERVICE = 'ouf-udp-object-resolution'
QUOTA = 'gateway.rateLimits.openData.'
SEGMENT = r'[a-z0-9]+(?:-[a-z0-9]+)*'


def nginx_configuration(trusted_proxies=()):
    """Merge into nginx_config on the public data plane, preserving other location directives."""
    networks = [ipaddress.ip_network(item) for item in trusted_proxies]
    if any(not network.prefixlen for network in networks):
        raise ValueError('explicit proxy networks required')
    return {
        'http_configuration_snippet': 'lua_shared_dict ouf_open_data 2m;',
        'http_server_location_configuration_snippet': 'lua_check_client_abort on;',
        'http': {'enable_access_log': False, 'real_ip_header': 'X-Forwarded-For', 'real_ip_recursive': 'on',
                 'real_ip_from': [str(network) for network in networks]},
    }


def public_route(installation, prefix=DEFAULT_PREFIX, file_stem=DEFAULT_STEM):
    if (not isinstance(prefix, str) or not re.fullmatch(r'(?:/' + SEGMENT + ')+', prefix)
            or prefix.split('/')[1] in {'api', 'internal', 'trusted-human', 'mcp', 'oauth2', 'login'}):
        raise ValueError('invalid open data prefix')
    if not isinstance(file_stem, str) or not re.fullmatch(SEGMENT, file_stem):
        raise ValueError('invalid open data file stem')
    name = r'(?!(?:catalogo|ente|ufficio)(?:/|$))(?=[a-z0-9-]{1,80}(?:/|$))' + SEGMENT
    path = (rf'^{prefix}/(?:catalogo\.(?:ttl|rdf|jsonld)|{name}(?:/{file_stem}\.(?:csv|jsonld|ttl))?)?$')
    stream = (Path(__file__).with_name('lua') / 'open_data.lua').read_text(encoding='utf-8')
    # limit-count can terminate access before the streaming function runs.
    headers = """return function(conf, ctx)
    ngx.header['X-Content-Type-Options'] = 'nosniff'
    if ngx.status == 429 and not ngx.header['Retry-After'] then
        ngx.header['Retry-After'] = tostring(ctx.matched_route.value.plugins['limit-count'].time_window)
        ngx.header['Cache-Control'] = 'no-store'
    end
end"""
    body = {
        'name': PUBLIC_ID, 'status': 1, 'priority': 0, 'methods': ['GET', 'HEAD'],
        'host': installation('gateway.publicApiHost'), 'uri': prefix + '/*', 'vars': [['uri', '~~', path]],
        'labels': {'ouf-exposure': 'public', 'ouf-installation': installation('installationId'),
                   'ouf-file-stem': file_stem,
                   'ouf-address-limit': installation(QUOTA + 'downloadsPerAddress'),
                   'ouf-total-limit': installation(QUOTA + 'downloadsTotal'),
                   'ouf-duration': installation(QUOTA + 'maxDurationSeconds')},
        'plugins': {
            'client-control': {'max_body_size': 1},
            'limit-count': {'count': installation(QUOTA + 'count'),
                            'time_window': installation(QUOTA + 'timeWindowSeconds'),
                            'key_type': 'var', 'key': 'remote_addr', 'policy': 'local',
                            'show_limit_quota_header': False, 'allow_degradation': False,
                            'rejected_code': 429, 'rejected_msg': 'Too many requests'},
            'serverless-pre-function': {'phase': 'header_filter', 'functions': [headers]},
            'serverless-post-function': {'phase': 'access', 'functions': [stream]},
        },
        'upstream': {'type': 'roundrobin', 'scheme': 'http', 'retries': 0,
                     'nodes': [{'host': installation('services.bindings.' + SERVICE),
                                'port': installation('services.ports.' + SERVICE), 'weight': 1}]},
    }
    return {'kind': 'routes', 'id': PUBLIC_ID, 'body': body}
