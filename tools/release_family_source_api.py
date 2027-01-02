"""Materialize the governed routes for source API transport and D-109."""
import copy
import json
from pathlib import Path
import re

from tools.oidc_availability import oidc_options
from tools.apisix_request_schema import dispatch_validation, inline_dispatch_schema
from tools.csv_lua import lua_source
from tools.delegation_functions import INSTALLATION_LABELS
from tools.materialize_r4a_identity_preflight import strip_headers
from tools.mcp_dispatch_contract import EXECUTE_PATH, envelope_refs
from tools.materialize_trusted_human_onboarding_runtime import human_guard


FETCH_ID = 'source-api-fetch'
FETCH_PATH = '/internal/sources/v1/fetch'
SOURCE_API_PREFIX = '/internal/sources/v1'
CONTROL_PATHS = {
    SOURCE_API_PREFIX + '/registration/resolve': 'resolve',
    SOURCE_API_PREFIX + '/registration/confirm': 'confirm',
    SOURCE_API_PREFIX + '/quota': 'quota',
}
BINDINGS_PATH = '/source.api/bindings'
ADAPTER = 'ouf-source-api-adapter'
MAX_REQUEST_BYTES = 16384
LUA = Path(__file__).with_name('lua') / 'admit_source_api_fetch.lua'
CONTRACTS = Path(__file__).resolve().parents[1] / 'contracts/mcp-source-api-capabilities.json'
SUFFIXES = {
    'bindings.read': 'bindings', 'collections.read': 'collections', 'prepare': 'prepare', 'read': 'read',
    'registration.prepare': 'registration/prepare', 'collections.select': 'collections/select',
    'cadence.set': 'cadence/set',
}
NOTICE_ID = 'source-api-schema-notice'
NOTICE_READ_ID = 'mcp-source-api-notices-read'
NOTICE_HUMAN_READ_ID = 'source-api-schema-notices-read'
NOTICE_READ_CAPABILITY = 'ouf.onboarding.schema-notices.read'
NOTICE_READ_PATH = '/api/onboarding/v1/schema-notices'
NOTICE_READ_DISPATCH = '/' + NOTICE_READ_CAPABILITY
NOTICE_READ_OWNER_PATH = '/api/internal/v1/onboarding/source-api/notices/read'
DELTA_ID = 'mcp-source-api-delta-read'
DELTA_CAPABILITY = 'ouf.ingestion.delta.read'
REVISION_ID = 'mcp-source-revision-prepare'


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
            'ouf-exposure': 'internal',
            'ouf-installation': installation('installationId'),
            'ouf-ingestion-workload': installation('iam.workloadClients.ingestion'),
            'ouf-onboarding-workload': installation('iam.workloadClients.onboarding'),
            'ouf-source-fetch-key-env': installation(profile + 'receiptKeyEnv'),
        },
        'plugins': {
            'client-control': {'max_body_size': MAX_REQUEST_BYTES},
            'openid-connect': {
                **oidc_options(),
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


def lua_dispatch(installation_labels, capability, owner, operation, owner_path, *, csv_branch=False, destinations=False):
    purpose = {'gateway': 'source-api-bindings', 'onboarding': 'source-api-owner',
               'ingestion': 'ingestion-read-owner'}[owner]
    values = {'CAPABILITY': capability, 'OWNER': owner, 'OPERATION': operation,
              'OWNER_PATH': owner_path, 'PURPOSE': purpose}
    settings = '\n'.join(f'local {k} = {json.dumps(v)}' for k, v in values.items())
    if csv_branch:
        settings += "\nif ctx.ouf_csv then CAPABILITY = route.labels['ouf-csv-scope'] end"
    labels = '\n'.join(f'local {key} = route.labels[{json.dumps(installation_labels[key])}]'
                       for key in installation_labels)
    source = '\n'.join(lua_source(name, csv=csv_branch, csv_version=destinations) for name in
                       ('delegation.lua', 'source_api_errors.lua', 'execute_source_api.lua'))
    return ('return function(conf, ctx)\nlocal route = ctx.matched_route.value\n'
            "local issuers = route.plugins['openid-connect'].claim_validator.issuer.valid_issuers\n"
            'local ISSUER = #issuers == 1 and issuers[1]\n' + labels + '\n' + settings
            + '\n' + source + '\nend')


def lua_screen(capability, *, csv_proposal=False, delivery=False):
    source = '\n'.join(lua_source(name, csv=csv_proposal, delivery=delivery) for name in
                       ('source_api_json.lua', 'source_api_errors.lua', 'screen_source_api.lua'))
    return ('return function(conf, ctx)\nlocal route = ctx.matched_route.value\n'
            f'local CAPABILITY = {json.dumps(capability)}\n'
            "local cjson = require('cjson.safe')\n" + source + '\nend')


def dispatch_declarations(*, schema_change=False):
    rows = json.loads(CONTRACTS.read_bytes())
    by_capability = {entry['capabilityId']: entry for entry in rows}
    prefix = 'ouf.source.api.'
    expected = {prefix + name for name in SUFFIXES} | {DELTA_CAPABILITY}
    if len(by_capability) != len(rows) or by_capability.keys() != expected:
        raise ValueError('invalid pinned source API capability declarations')
    declarations = {**{'mcp-source-api-' + name.replace('.', '-'): by_capability[prefix + name]
                       for name in SUFFIXES}, DELTA_ID: by_capability[DELTA_CAPABILITY]}
    if schema_change:
        declarations[NOTICE_READ_ID] = json.loads(CONTRACTS.with_name('schema-notices-read.json').read_bytes())
    return declarations


def conversation_resources(installation, predecessor, *, schema_change=False):
    """D-109 routes are an additive, separately gated bundle extension."""
    fetch, = resources(installation)
    fetch_body = fetch['body']
    adapter_upstream = fetch_body['upstream']
    for path, operation in CONTROL_PATHS.items():
        route_id = 'source-api-control-' + operation
        body = copy.deepcopy(fetch_body)
        body.update(name=route_id, uri=path)
        body['plugins']['limit-count']['key'] = route_id
        yield {'kind': 'routes', 'id': route_id, 'body': body}

    declarations = dispatch_declarations(schema_change=schema_change)
    template, = (item['body'] for item in predecessor if item['id'] == 'mcp-source-revision-read')
    selectors = {'mcp-source-api-' + name.replace('.', '-'): '/source.api/' + suffix
                 for name, suffix in SUFFIXES.items()}
    selectors[DELTA_ID] = '/' + DELTA_CAPABILITY
    if schema_change:
        selectors[NOTICE_READ_ID] = NOTICE_READ_DISPATCH
    ingestion_template, = (item['body'] for item in predecessor if item['id'] == 'mcp-ingestion-status')
    for route_id, suffix in selectors.items():
        declaration = declarations[route_id]
        capability = declaration['capabilityId']
        owner = {'/source.api/bindings': 'gateway', '/' + DELTA_CAPABILITY: 'ingestion'}.get(suffix, 'onboarding')
        operation = ('COMMAND' if suffix in {'/source.api/prepare', '/source.api/registration/prepare',
                                             '/source.api/collections/select', '/source.api/cadence/set'} else 'READ')
        if declaration['owner'] != owner or declaration['operationClass'] != operation or (
                declaration['gatewayBindingRef'] != 'capability://' + capability):
            raise ValueError('source API declaration does not match governed binding')
        owner_path = {'gateway': BINDINGS_PATH, 'ingestion': '/api/internal/v1/ingestion/operations/delta',
                      'onboarding': '/api/internal/v1/onboarding/source-api/' + suffix.removeprefix('/source.api/')}[owner]
        if route_id == NOTICE_READ_ID:
            owner_path = NOTICE_READ_OWNER_PATH
        body = copy.deepcopy(ingestion_template if owner == 'ingestion' else template)
        body.update(name=route_id, uri=EXECUTE_PATH + suffix, host=fetch_body['host'])
        body['plugins']['proxy-rewrite'] = {'uri': owner_path}
        body['plugins']['client-control'] = {'max_body_size': MAX_REQUEST_BYTES if owner == 'gateway' else 65536}
        if owner == 'gateway':
            body['upstream'] = adapter_upstream
        else:
            body['upstream']['timeout'] = {'connect': 2, 'send': 2, 'read': 8}
        body['upstream']['retries'] = 0
        body['labels']['ouf-mediation'] = 'source-api-v1'
        owner_key = {'gateway': 'gateway.sourceApi.bindingsReceiptKeyEnv',
                     'onboarding': 'gateway.sourceApi.onboardingReceiptKeyEnv',
                     'ingestion': 'gateway.ingestionReadOwnerKeyEnv'}[owner]
        body['labels']['ouf-owner-key-env'] = installation(owner_key)
        schema = body['plugins']['request-validation']['body_schema']
        fields = schema['properties']
        fields.update({'CapabilityID': {'const': capability}, 'Owner': {'const': owner},
                       'OperationClass': {'const': operation},
                       'GatewayBindingRef': {'const': declaration['gatewayBindingRef']},
                       'Arguments': envelope_refs(declaration['inputSchema'])})
        plugins = body['plugins']
        plugins['request-validation'] = dispatch_validation(schema, body['plugins']['client-control']['max_body_size'])
        if route_id == NOTICE_READ_ID:
            plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
        # APISIX request-validation runs in rewrite, before owner admission in access.
        plugins['serverless-pre-function'] = {
            'phase': 'rewrite', 'functions': [lua_screen(capability)],
        }
        plugins['limit-count']['_meta'] = {'priority': -2002}
        plugins['serverless-post-function'] = {
            'phase': 'access',
            'functions': [lua_dispatch(INSTALLATION_LABELS, capability, owner, operation, owner_path)],
        }
        yield {'kind': 'routes', 'id': route_id, 'body': body}

    body = copy.deepcopy(fetch_body)
    plugins = body['plugins']
    body.update(name=NOTICE_ID, uri='/api/onboarding/v1/sources/*', priority=1,
                vars=[['uri', '~~', r'^/api/onboarding/v1/sources/[a-z0-9][a-z0-9-]{0,159}/schema-surveillance$']])
    body['upstream'] = copy.deepcopy(template['upstream'])
    body['upstream']['retries'] = 0
    body['upstream']['timeout']['read'] = 8
    body['labels'].pop('ouf-source-fetch-key-env')
    body['labels'].pop('ouf-onboarding-workload')
    plugins['openid-connect']['required_scopes'] = [installation('gateway.sourceApi.schemaNoticeScope')]
    plugins['client-control']['max_body_size'] = 65536
    plugins['limit-count'].update(key=NOTICE_ID, count=installation('gateway.rateLimits.sourceApiNotices.count'),
                                  time_window=installation('gateway.rateLimits.sourceApiNotices.timeWindowSeconds'))
    if schema_change:
        plugins['serverless-post-function']['functions'] = [
            schema_lua('ouf.schema-notice.v1.json', 'NOTICE_SCHEMA',
                       'source_api_json.lua', 'admit_schema_change_notice.lua')]
        plugins['serverless-pre-function'] = {'phase': 'body_filter', 'functions': [
            schema_lua('ouf.schema-notice-receipt.v1.json', 'RECEIPT_SCHEMA',
                       'source_api_json.lua', 'schema_notice_legacy_receipt.lua')]}
        plugins['response-rewrite'] = {'headers': {'remove': ['Content-Length', 'ETag'],
                                                    'set': {'Cache-Control': 'no-store'}}}
        yield {'kind': 'routes', 'id': NOTICE_ID, 'body': body}
        yield notice_human_read(fetch_body, template, installation)
        return
    plugins['serverless-post-function']['functions'] = ['\n'.join(
        lua_source(name) for name in ('source_api_json.lua', 'admit_source_api_notice.lua'))]
    plugins['serverless-pre-function'] = {'phase': 'header_filter', 'functions': [
        'return function(conf, ctx)\n'
        '    if ctx.ouf_source_api_notice_admitted and ngx.status == 201 then ngx.status = 200 end\n'
        'end']}
    yield {'kind': 'routes', 'id': NOTICE_ID, 'body': body}


def notice_human_read(fetch, onboarding, installation):
    route_id = NOTICE_HUMAN_READ_ID
    body = copy.deepcopy(fetch)
    body.update(name=route_id, uri=NOTICE_READ_PATH, methods=['GET'])
    body['labels'] = {'ouf-installation': installation('installationId'), 'ouf-exposure': 'internal'}
    body['upstream'] = copy.deepcopy(onboarding['upstream'])
    body['upstream']['retries'] = 0
    plugins = body['plugins']
    plugins.pop('client-control')
    plugins['openid-connect']['required_scopes'] = [NOTICE_READ_CAPABILITY]
    plugins['serverless-pre-function'] = {'phase': 'rewrite', 'functions': [strip_headers()]}
    plugins['serverless-post-function']['functions'] = [human_guard()]
    plugins['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
    plugins['limit-count'].update(key=route_id, count=installation('gateway.rateLimits.onboardingMcp.count'),
                                  time_window=installation('gateway.rateLimits.onboardingMcp.timeWindowSeconds'))
    return {'kind': 'routes', 'id': route_id, 'body': body}


def schema_lua(contract, local_name, *sources):
    schema = json.loads(CONTRACTS.with_name(contract).read_bytes())
    schema.pop('$schema')
    encoded = json.dumps(inline_dispatch_schema(schema))
    return '\n'.join([f'local {local_name} = require("cjson.safe").decode([==[{encoded}]==])',
                      *(lua_source(name) for name in sources)])


def schema_change_revision_arguments(previous):
    extra = json.loads(CONTRACTS.with_name('schema-change-revision-arguments.json').read_bytes())
    required = previous['required']
    revision = {'type': 'object', 'additionalProperties': False, 'required': [*required, *extra],
                'properties': {**{key: previous['properties'][key] for key in required}, **extra}}
    # Preserve the original reference root for existing changes and file revisions.
    legacy = {name: value for name, value in previous.items() if name != '$defs'}
    return {'$defs': previous['$defs'], 'oneOf': [legacy, revision]}


def extend_revision_prepare(resources):
    revision, = (row['body'] for row in resources if row['id'] == REVISION_ID)
    validation = revision['plugins']['request-validation']
    fields = validation['body_schema']['properties']
    fields['Arguments'] = schema_change_revision_arguments(fields['Arguments'])
