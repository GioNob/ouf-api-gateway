"""Anonymous downloads are a terminal APISIX access handler. No owner proxy fall-through."""
import ipaddress
import json
import re

from tools.csv_lua import lua_source

DEFAULT_PREFIX = '/opendata'
DEFAULT_STEM = 'dati'
PUBLIC_ID = 'public-open-data'
SERVICE = 'ouf-udp-object-resolution'
QUOTA = 'gateway.rateLimits.openData.'
CLIENT = 'ouf_open_data_client'
OBJECT_ID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
SEGMENT = r'[a-z0-9]+(?:-[a-z0-9]+)*'
# The only words of the door. They are for citizens and never say what failed inside.
TEXTS = {
    400: "Richiesta non valida. Controlla l'indirizzo.",
    404: 'Pagina o file non trovato.',
    410: 'Questo file è stato tolto o ritirato e non si può più scaricare.',
    416: 'La parte di file richiesta non esiste. Scarica il file intero.',
    429: 'Troppe richieste dal tuo indirizzo. Riprova tra poco.',
    503: 'Servizio non disponibile in questo momento. Riprova tra poco.',
}


def nginx_configuration(trusted_proxies=()):
    """Merge into nginx_config on the public data plane, preserving other location directives."""
    networks = [ipaddress.ip_network(item) for item in trusted_proxies]
    if any(not network.prefixlen for network in networks):
        raise ValueError('explicit proxy networks required')
    return {
        'http_configuration_snippet': 'lua_shared_dict ouf_open_data 2m;',
        'http_server_location_configuration_snippet': 'lua_check_client_abort on;',
        'http': {'real_ip_header': 'X-Forwarded-For', 'real_ip_recursive': 'on',
                 'real_ip_from': [str(network) for network in networks]},
    }


SLUG = r'(?!(?:catalogo|ente|ufficio)(?:/|$))(?=[a-z0-9-]{1,80}(?:/|$))' + SEGMENT
OBJECT = SLUG + '/oggetti/' + OBJECT_ID
REFUSAL_ID = PUBLIC_ID + '-object-refusal'


def object_refusals(installation, prefix):
    # APISIX skips the GET/HEAD route for malformed paths and other methods.
    # This lower-priority terminal handler has no upstream.
    script = lua_source('open_data_refusal.lua').replace('__PATH__', '^' + prefix + '/' + OBJECT + '$')
    body = {
        'name': REFUSAL_ID, 'status': 1, 'priority': -1,
        'host': installation('gateway.publicApiHost'), 'uri': prefix + '/*',
        'vars': [['uri', '~~', '^' + prefix + '/.*/oggetti(?:/|$)']],
        'labels': {'ouf-exposure': 'public', 'ouf-installation': installation('installationId')},
        'plugins': {'serverless-pre-function': {'phase': 'rewrite',
                    'functions': [script.replace('__MISSING__', json.dumps(TEXTS[404]))]}},
    }
    return {'kind': 'routes', 'id': REFUSAL_ID, 'body': body}


def object_schema():
    from tools.release_family_row_model import closed
    text = {'type': 'string'}
    url = dict(text, maxLength=2048)
    field = closed(header=dict(text, minLength=1, **{'not': {'enum': ['id', 'object_url']}}), value=text)
    relation = dict(text, maxLength=256, pattern=r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s\x00-\x1f\x7f-\x9f]+$')
    return closed(id=dict(text, pattern='^' + OBJECT_ID + '$'), url=url, dataset=text,
                  fields={'type': 'array', 'items': field},
                  links={'type': 'array', 'items': closed(relation=relation, url=url)})


def object_handler():
    from tools.release_family_codelist import literal
    helpers = '\n'.join(lua_source(name, csv=True, turns=True)
                        for name in ('source_api_json.lua', 'codelist_schema.lua', 'open_data_object.lua'))
    return (helpers.replace('__DEFS__', literal({'object': object_schema()}))
            .replace('__SLUG__', SLUG).replace('__OBJECT__', OBJECT))


def public_route(installation, prefix=DEFAULT_PREFIX, file_stem=DEFAULT_STEM, *, object_url=False):
    if (not isinstance(prefix, str) or not re.fullmatch(r'(?:/' + SEGMENT + ')+', prefix)
            or prefix.split('/')[1] in {'api', 'internal', 'trusted-human', 'mcp', 'oauth2', 'login'}):
        raise ValueError('invalid open data prefix')
    if not isinstance(file_stem, str) or not re.fullmatch(SEGMENT, file_stem):
        raise ValueError('invalid open data file stem')
    if type(object_url) is not bool:
        raise ValueError('object_url must be boolean')
    objects = '|' + OBJECT if object_url else ''
    path = rf'^{prefix}/(?:catalogo\.(?:ttl|rdf|jsonld)|{SLUG}(?:/{file_stem}\.(?:csv|jsonld|ttl))?{objects})?$'
    client, stream = (lua_source(name, object_url=object_url) for name in ('open_data_client.lua', 'open_data.lua'))
    if object_url:
        client = client.replace('__BAD_REQUEST__', json.dumps(TEXTS[400]))
        stream = stream.replace('__OBJECT_HANDLER__', object_handler())
    texts = ', '.join(f'[{status}]={json.dumps(text, ensure_ascii=False)}' for status, text in TEXTS.items())
    stream = stream.replace('__TEXTS__', '{' + texts + '}')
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
                            'key_type': 'var', 'key': CLIENT, 'policy': 'local',
                            'show_limit_quota_header': False, 'allow_degradation': False,
                            'rejected_code': 429, '_meta': {'error_response': TEXTS[429]}},
            # Before client-control (22000) and limit-count: they can end the request.
            'serverless-pre-function': {'phase': 'rewrite', 'functions': [client], '_meta': {'priority': 23000}},
            'serverless-post-function': {'phase': 'access', 'functions': [stream]},
        },
        'upstream': {'type': 'roundrobin', 'scheme': 'http', 'retries': 0,
                     'nodes': [{'host': installation('services.bindings.' + SERVICE),
                                'port': installation('services.ports.' + SERVICE), 'weight': 1}]},
    }
    return {'kind': 'routes', 'id': PUBLIC_ID, 'body': body}
