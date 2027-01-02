"""Optional routes for the bulk delivery of a lot (ouf.lot-bulk.v1: D-193, D-196, D-197).

The Gateway decides who calls, for which source and with how many bytes, from the headers alone. It never opens the
body, which reaches UDP while it arrives. UDP compares the headers with the content and verifies every hash.

A fourth route lets Onboarding ask UDP whether the original of a run is safe (ouf.original-custody.v1).
"""
import copy
import json
import re
from pathlib import Path

from tools.apisix_request_schema import dispatch_validation
from tools.csv_lua import _literal
from tools.release_family_row_model import (
    REF, UDP, UUID, closed, lot_scope_guard, source_guard, workload_bindings,
)
from tools.release_family_source_api import resources as fetch_resources

CONTRACT = Path(__file__).resolve().parents[1] / 'contracts/ouf.lot-bulk.v1/routes.json'
IDS = {'ORIGINAL': 'lot-bulk-original', 'MANIFEST': 'lot-bulk-manifest', 'GROUP': 'lot-bulk-group'}
CUSTODY = 'lot-bulk-original-custody'
CUSTODY_PATH = '/api/internal/v1/lake/original-custody'
CUSTODY_SCOPE = 'ouf.udp.original-custody.read'
RATE = 'gateway.rateLimits.lotBulk.'
# Closed forms of the path variables. The limit of the part is the one of the message schemas.
SEGMENTS = {'{runId}': '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', '{n}': '([1-9][0-9]{0,4}|100000)'}
TRANSPORT = ('Host', 'Content-Length', 'Authorization', 'Accept', 'X-Correlation-ID')


def names(headers):
    return {name.lower(): True for name in headers}


def bulk_guard(name, contract, spec):
    target = re.escape(spec['path']).replace(r'\{', '{').replace(r'\}', '}')
    for variable, pattern in SEGMENTS.items():
        target = target.replace(variable, pattern)
    required = contract['requiredHeaders'] + spec['headers']
    constants = {
        'TARGET': '^' + target + '$', 'CONTENT_TYPE': spec['contentType'], 'REQUIRED': names(required),
        'FORBIDDEN': names(contract['forbiddenHeaders']), 'FORWARDED': names([*required, *TRANSPORT]),
        'MEDIA_TYPES': dict.fromkeys(spec.get('mediaTypes', ()), True),
    }
    lines = [f'local {key} = {json.dumps(value) if isinstance(value, str) else _literal(value)}'
             for key, value in constants.items()]
    head, code = source_guard(name).split('\n', 1)
    return '\n'.join([head, *lines, code])


def lot_bulk_routes(installation):
    contract = json.loads(CONTRACT.read_bytes())
    if contract['contract'] != 'ouf.lot-bulk.v1' or contract['routes'].keys() != IDS.keys():
        raise ValueError('unexpected bulk delivery contract')
    for name, spec in contract['routes'].items():
        route_id, path = IDS[name], spec['path']
        prefix, variable, _ = path.partition('{')
        fetch, = fetch_resources(installation)  # The same private host and OIDC checks as the single delivery.
        route = fetch['body']
        route.update(name=route_id, uri=prefix + '*' if variable else path, methods=[spec['method']])
        route['labels'] = {
            'ouf-installation': installation('installationId'), 'ouf-exposure': 'internal',
            'ouf-mediation': 'row-model-v2', 'ouf-exchange': 'lot-bulk', 'ouf-action': route_id,
            'ouf-caller': 'ingestion', 'ouf-capability': spec['scope'], 'ouf-source-profile': 'dual',
            **workload_bindings(installation, v2=True, exchange=True),
        }
        plugins = route['plugins']
        plugins['serverless-pre-function'] = {'phase': 'rewrite', 'functions': [
            bulk_guard('screen_bulk_lot.lua', contract, spec), source_guard('screen_row_model.lua')]}
        # After the coded refusal above. It still sets the limit for NGINX.
        plugins['client-control'] = {'_meta': {'priority': 9999}, 'max_body_size': spec['maxBytes']}
        # Without this NGINX writes every body above 16 KiB to a temporary file before calling UDP.
        plugins['proxy-control'] = {'request_buffering': False}
        plugins['openid-connect']['required_scopes'] = [spec['scope']]
        plugins['serverless-post-function']['functions'] = [bulk_guard('admit_bulk_lot.lua', contract, spec)]
        if not variable:
            plugins['proxy-rewrite'] = {'uri': path}
        plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
        del plugins['limit-count']['rejected_msg']
        plugins['limit-count'].update(key=route_id, count=installation(RATE + 'count'),
                                      time_window=installation(RATE + 'timeWindowSeconds'))
        host = installation('services.bindings.' + UDP)
        route['upstream'].update(upstream_host=host,
                                 nodes=[{'host': host, 'port': installation('services.ports.' + UDP), 'weight': 1}],
                                 # UDP answers after the commit. A repeated group is safe but costs as much as the first.
                                 timeout={'connect': 10, 'send': 10, 'read': 30})
        yield {'kind': 'routes', 'id': route_id, 'body': route}


def custody_route(resources):
    """The same small private read as the head of a lot: same caller, host, certificate, quota and admission."""
    template, = (r['body'] for r in resources if r['id'] == 'row-model-udp-lot-head-onboarding')
    route = copy.deepcopy(template)
    route.update(name=CUSTODY, uri=CUSTODY_PATH)
    # Only a file has a copy to delete. Its token names no source, and UDP checks the permission for it.
    route['labels'].update({'ouf-action': CUSTODY, 'ouf-capability': CUSTODY_SCOPE, 'ouf-source-profile': 'csv'})
    plugins = route['plugins']
    plugins['proxy-rewrite'] = {'uri': CUSTODY_PATH}
    plugins['openid-connect']['required_scopes'] = [CUSTODY_SCOPE]
    plugins['limit-count']['key'] = CUSTODY
    plugins['request-validation'] = dispatch_validation(closed(
        contract={'const': 'ouf.original-custody.v1'}, sourceId=REF, ingestionRunId=UUID), 4096)
    functions = plugins['serverless-post-function']['functions']
    if functions[0] != lot_scope_guard():
        raise ValueError('unexpected admission of the lot head')
    functions[0] = lot_scope_guard(more=[CUSTODY_SCOPE])
    return {'kind': 'routes', 'id': CUSTODY, 'body': route}
