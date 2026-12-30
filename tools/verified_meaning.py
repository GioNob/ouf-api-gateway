"""D-245 section 3. Only a fresh private read can authorize external terms."""
from copy import deepcopy

from tools.csv_lua import lua_source
from tools.analysis_batch_meaning import LOCAL, METADATA, READ, discovery_arguments
from tools.d245_contract import guard, unicode_guard
from tools.release_family_row_model import CSV_READ, ONBOARDING


def enable(resources, installation):
    routes = {r['id']: r['body'] for r in resources if r['kind'] == 'routes'}
    metadata = unicode_guard(lua_source('meaning_metadata.lua'))
    read = routes['row-model-read']
    plugins = read['plugins']
    branches = plugins['request-validation']['body_schema']['oneOf']
    view = deepcopy(branches[1])
    view['properties']['Arguments'] = READ
    branches.append(view)
    hooks = plugins['serverless-post-function']['functions']
    hooks.insert(-1, guard('meaning_read.lua', metadata=METADATA, localOnly=LOCAL, selector=READ)
                 .replace('__METADATA__', metadata)
                 .replace('__CALL__', lua_source('d245_owner.lua')))

    route = routes['mcp-semantic-discovery-request']
    route['desc'] = installation('gateway.rowModel.meaningTokenFile')
    route['labels'].update({
        'ouf-verify-port': installation('gateway.rowModel.meaningVerifyPort'),
        'ouf-verify-host': installation('services.bindings.ouf-onboarding'),
        'ouf-verify-key-env': read['labels']['ouf-owner-key-env'],
    })
    plugins = route['plugins']
    plugins['client-control'].setdefault('_meta', {})['pre_function'] = lua_source('d245_refusals.lua')
    validation = plugins['request-validation']
    fields = validation['body_schema']['properties']
    fields['Arguments'] = discovery_arguments(fields['Arguments'])
    validation['_meta'] = {'disable': True}
    plugins['serverless-pre-function']['functions'].insert(0, guard(
        'screen_meaning.lua', wire=validation['body_schema']))
    plugins['limit-count'].setdefault('_meta', {})['priority'] = -1999


def verify_source():
    metadata = unicode_guard(lua_source('meaning_metadata.lua'))
    verify = guard('verify_meaning.lua', metadata=METADATA).removeprefix('return function(conf, ctx)\n').removesuffix('\nend')
    return (verify.replace('__METADATA__', metadata)
              .replace('__CALL__', lua_source('d245_owner.lua'))
              .replace('__VERIFY_PATH__', ONBOARDING + 'meaning-metadata/verify')
              .replace('__READ_SCOPE__', CSV_READ))
