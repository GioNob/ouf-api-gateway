"""Materialize the generic MCP outcome query for the CSV exchange release."""
import copy
import json

from tools.apisix_request_schema import apisix_dialect
from tools.apply_installation_projection import INSTALLATION_MCP_REF
from tools.compile_config import ROOT
from tools.csv_lua import lua_source
from tools.release_family_row_model import lua_guard


def recovery_resource(installation, bindings, resources):
    binding = bindings['mcp-generic-recovery']
    mediation = binding['x-ouf-mediation']
    policy = binding['x-ouf-policy']
    if (binding['uri'] != '/internal/capabilities/v1/recovery' or binding['methods'] != ['POST']
            or mediation['mode'] != 'RECOVERY' or mediation['serviceIdentityRef'] != INSTALLATION_MCP_REF
            or policy != dict(identity='M2M', requiredScope='mcp.attempt.recover',
                              maxRequestBytes=65536, timeoutSeconds=5)):
        raise ValueError('unexpected MCP recovery binding')

    # MCPRecoveryMediator accepts only tool-eligible bindings with an owner
    # outcome path. A new owner requires a reviewed upstream and GET selector.
    owner, = (r for r in bindings.values() if r.get('x-ouf-recovery-binding')
              and r['x-ouf-capability']['toolEligible'])
    if (owner['id'] != 'mcp-related-search'
            or owner['x-ouf-capability']['capabilityId'] != 'urban.object.related_search'
            or owner['x-ouf-recovery-binding'] != dict(owner='udp', service='ouf-udp-object-resolution',
                                                      pathTemplate='/internal/v1/attempt-outcomes/{backendRequestId}')):
        raise ValueError('unexpected MCP recovery owner')
    template, = (r['body'] for r in resources if r['id'] == owner['id'])
    upstream = copy.deepcopy(template['upstream'])
    upstream.update(retries=0, timeout=dict.fromkeys(('connect', 'send', 'read'), policy['timeoutSeconds']))
    oidc = copy.deepcopy(template['plugins']['openid-connect'])
    oidc.update(required_scopes=[policy['requiredScope']], set_access_token_header=False,
                set_id_token_header=False, set_userinfo_header=False)
    schema = json.loads((ROOT / 'schemas/mcp-gateway-recovery-v1.json').read_bytes())
    plugins = copy.deepcopy(binding['plugins'])
    plugins.update({
        'openid-connect': oidc,
        'client-control': {'max_body_size': policy['maxRequestBytes']},
        # Check the original bytes in access before any re-encoding loses duplicate members.
        'request-validation': {'_meta': {'disable': True}, 'body_schema': apisix_dialect(schema)},
        'serverless-post-function': {'phase': 'access', 'functions': [
            lua_guard('delegation.lua', 'source_api_json.lua', 'mcp_recovery.lua')]},
        'serverless-pre-function': {'phase': 'body_filter', 'functions': [
            lua_source('source_api_json.lua', csv=True) + '\n' + lua_source('filter_mcp_recovery.lua')]},
        'response-rewrite': {'headers': {'remove': ['Content-Length', 'ETag', 'Set-Cookie', 'Location'],
                                         'set': {'Cache-Control': 'no-store'}}},
    })
    labels = {'ouf-installation': installation('installationId'), 'ouf-exposure': 'internal',
              'ouf-mediation': 'mcp-recovery', 'ouf-mcp-workload': installation('iam.workloadClients.mcpServer')}
    route = dict(name=binding['id'], host=installation('gateway.publicApiHost'), uri=binding['uri'],
                 methods=binding['methods'], plugins=plugins, labels=labels, upstream=upstream)
    return {'kind': 'routes', 'id': binding['id'], 'body': route}
