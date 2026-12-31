"""D-245 section 3. Only a fresh private read can authorize external terms."""
from copy import deepcopy

from tools.csv_lua import lua_source
from tools.analysis_batch_meaning import (LOCAL, METADATA, READ, METADATA_V2, READ_V2, WAIT_OR_LOCAL_V2,
                                          discovery_arguments)
from tools.d245_contract import guard, unicode_guard
from tools.release_family_row_model import CSV_READ, ONBOARDING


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
    return (verify.replace('__CONFIG_FAILURE__', 'reject(403,denied_reason)' if v2 else 'pause()')
              .replace('__VERIFY_PATH__', ONBOARDING + 'meaning-metadata/verify')
              .replace('__READ_SCOPE__', CSV_READ))
