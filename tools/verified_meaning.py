"""D-245 section 3. Only a fresh private read can authorize external terms."""
from copy import deepcopy

from tools.csv_lua import lua_source
from tools.analysis_batch_meaning import (LOCAL, METADATA, READ, METADATA_V2, READ_V2, WAIT_OR_LOCAL_V2,
                                          OPERATION, TENANT, closed, discovery_arguments)
from tools.d245_contract import guard, unicode_guard
from tools.release_family_row_model import CSV_READ, ONBOARDING


AUTHORITY = {'const': 'MeaningAuthorityV1'}
AUTHORITY_QUERY = closed(contract=AUTHORITY, tenantId=TENANT, **OPERATION)
AUTHORITY_REPLY = closed(contract=AUTHORITY, state={'enum': ['CURRENT', 'REVOKED', 'STALE']}, **OPERATION)


def owner_request(action, selector, workload, idempotency):
    return (lua_source('meaning_request.lua').rstrip()
            .replace('__VERIFY_PATH__', ONBOARDING + 'meaning-metadata/' + action)
            .replace('__ACTION__', action).replace('__SELECTOR__', selector)
            .replace('__WORKLOAD__', workload).replace('__IDEMPOTENCY__', idempotency))


def meaning_guard(file, v2, **schemas):
    metadata = unicode_guard(lua_source('meaning_metadata.lua', csv_external_discovery_v2=v2))
    return (guard(file, csv_external_discovery_v2=v2, metadata=METADATA_V2 if v2 else METADATA, **schemas)
            .replace('__METADATA__', metadata)
            .replace('__CALL__', lua_source('d245_owner.lua', csv_external_discovery_v2=v2)))


def enable(resources, installation, *, v2=False):
    routes = {r['id']: r['body'] for r in resources if r['kind'] == 'routes'}
    selector = READ_V2 if v2 else READ
    read = routes['row-model-read']
    plugins = read['plugins']
    branches = plugins['request-validation']['body_schema']['oneOf']
    view = deepcopy(branches[1])
    view['properties']['Arguments'] = selector
    branches.append(view)
    hooks = plugins['serverless-post-function']['functions']
    hooks.insert(-1, meaning_guard('meaning_read.lua', v2, localOnly=WAIT_OR_LOCAL_V2 if v2 else LOCAL,
                                   selector=selector))

    route = routes['mcp-semantic-discovery-request']
    if v2:
        route['labels']['ouf-discovery-v2'] = 'CSV_EXTERNAL_DISCOVERY_V2'
    route['desc'] = installation('gateway.rowModel.meaningTokenFile')
    route['labels'].update({
        'ouf-verify-port': installation('gateway.rowModel.meaningVerifyPort'),
        'ouf-verify-host': installation('services.bindings.ouf-onboarding'),
        'ouf-verify-key-env': read['labels']['ouf-owner-key-env'],
    })
    if v2:
        enable_current(routes['row-model-meaning-current'], route)
        from tools.csv_discovery import QUERY, COMPLETE, VERIFIED
        proof = guard('discovery_proof.lua', delivery=True,
                      query=QUERY, complete=COMPLETE, verified=VERIFIED)
        service_read(routes['row-model-discovery-proof'], proof, 65536, discovery_proof=True)
    plugins = route['plugins']
    plugins['client-control'].setdefault('_meta', {})['pre_function'] = lua_source(
        'd245_refusals.lua', csv_external_discovery_v2=v2)
    validation = plugins['request-validation']
    fields = validation['body_schema']['properties']
    fields['Arguments'] = discovery_arguments(fields['Arguments'], v2=v2)
    validation['_meta'] = {'disable': True}
    plugins['serverless-pre-function']['functions'].insert(0, guard(
        'screen_meaning.lua', csv_external_discovery_v2=v2, wire=validation['body_schema']))
    plugins['limit-count'].setdefault('_meta', {})['priority'] = -1999


def verify_source(*, v2=False):
    verify = meaning_guard('verify_meaning.lua', v2).removeprefix('return function(conf, ctx)\n').removesuffix('\nend')
    request = owner_request('verify', 'a.meaningEvidence', 'MCP_WORKLOAD', 'e.IdempotencyKey')
    return (verify.replace('__MEANING_REQUEST__', request)
              .replace('__CONFIG_FAILURE__', 'reject(403,denied_reason)' if v2 else 'pause()')
              .replace('__READ_SCOPE__', CSV_READ))


def enable_current(route, discovery):
    route['desc'] = discovery['desc']
    labels = route['labels']
    for name in ('ouf-verify-port', 'ouf-verify-key-env', 'ouf-delegation-key-env', 'ouf-owner-key-env'):
        labels[name] = discovery['labels'][name]
    current = guard('meaning_current.lua', csv_external_discovery_v2=True, query=AUTHORITY_QUERY, reply=AUTHORITY_REPLY)
    request = owner_request('current', 'query', "labels['ouf-semantic-workload']", 'query.operationId')
    current = current.replace('__MEANING_REQUEST__', request).replace('__CONFIG_FAILURE__', 'reject(403,denied_reason)')
    service_read(route, current, 1024)


def service_read(route, script, limit, *, discovery_proof=False):
    route['labels']['ouf-owner-response-limit'] = str(limit)
    plugins = route['plugins']
    plugins['client-control']['_meta'] = {'pre_function': lua_source('d245_refusals.lua', csv_external_discovery_v2=True)}
    plugins['limit-count']['_meta']['priority'] = -1999
    # The rewrite screen retains the original bytes. Never let the stock plugin re-encode them.
    plugins['request-validation']['_meta'] = {'disable': True}
    hooks = plugins['serverless-post-function']['functions']
    service, = hooks
    owner = lua_source('d245_owner.lua', csv_external_discovery_v2=True, authority=True,
                       discovery_proof=discovery_proof)
    # Continue inside the authenticated service guard, using its verified claims and helpers.
    hooks[0] = (service.removesuffix('\nend') + '\n' + script.removeprefix('return function(conf, ctx)\n')
                .replace('__CALL__', owner))
