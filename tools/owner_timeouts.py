"""Owner read deadlines in seconds, applied after route cloning.

Use fixed values so neither the source adapter profile nor the timeout of
a template changes the reservation made by the caller. Keep the existing
transport budgets outside the table, including the implicit 60s reads.
"""

import hashlib
import json

from tools.shared_contracts import CONTRACTS, expected


def _owner_reads():
    path = CONTRACTS / 'ouf.exchange-extensions.v1/deadlines.json'
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(raw).hexdigest() != expected(path):
        raise ValueError('owner deadline contract drift')
    reads = {}
    for profile in json.loads(raw)['profiles']:
        owner, gateway, caller = (profile[key + 'Seconds'] for key in ('owner', 'gateway', 'caller'))
        if (type(gateway) is not int or gateway <= 0
                or owner is not None and not 0 < owner < gateway
                or caller is not None and not gateway < caller):
            raise ValueError('invalid owner deadline order')
        for route in profile['routes']:
            if route in reads:
                raise ValueError(f'duplicate owner deadline: {route}')
            reads[route] = gateway
    return reads


OWNER_READ_SECONDS = _owner_reads()
SEMANTIC_READ_SECONDS = OWNER_READ_SECONDS['mcp-semantic-search']


# The standalone dispatcher uses the original binding IDs.
BINDINGS = {
    'mcp-semantic-create': 'semantic-proposal-create',
    'mcp-semantic-read': 'semantic-proposal-read',
    'r4a-mcp-object-search': 'execute-urban-object-search',
}


def read_seconds(route_id, current):
    return OWNER_READ_SECONDS.get(BINDINGS.get(route_id, route_id), current)


def align_owner_reads(resources):
    for item in resources:
        if item['kind'] != 'routes' or item['id'] not in OWNER_READ_SECONDS:
            continue
        upstream = item['body']['upstream']
        timeout = upstream.get('timeout', {'connect': 60, 'send': 60})
        upstream['timeout'] = dict(timeout, read=OWNER_READ_SECONDS[item['id']])
