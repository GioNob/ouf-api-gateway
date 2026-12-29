"""Private THS bearer to verified MCP identity, without the public tools protocol."""
from copy import deepcopy
from pathlib import Path

from tools.apply_installation_projection import THS_CLIENT_FIELD
from tools.delegation_functions import function
from tools.materialize_apisix_runtime import trusted_post_function
from tools.materialize_semantic_human_runtime import CLIENT_GUARD
from tools.materialize_trusted_human_onboarding_runtime import human_guard
from tools.release_family_ths_owner_api import recovery_filter
from tools.ths_queries import CURSOR

BASE = '/api/internal/v1/mcp/table-review/'
UUID = '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}'
REQUEST = CURSOR + Path(__file__).with_name('lua').joinpath('table_review.lua').read_text(encoding='utf-8')
SCOPE_GUARD = """
    local wanted = labels['ouf-capability']
    if type(claims.scope) == 'string' then
        for scope in claims.scope:gmatch('%S+') do
            if scope == wanted then return end
        end
    end
    return ngx.exit(403)
"""


def resources(installation, settings, key_env, endpoint):
    # Reuse only the MCP transport and OIDC settings. No /mcp rewrite, tool
    # scopes, public challenge, start proof or JSON-RPC request validation.
    issuer = function('issue_delegation', settings, key_env, use_route_labels=True)
    for action in ('read', 'patch', 'submit', 'confirm'):
        read = action == 'read'
        scope = 'ouf.source.analysis.table-review.' + action
        labels = {key: endpoint['labels'][key] for key in (
            'ouf-managed', 'ouf-installation', 'ouf-installation-revision',
            'ouf-audience', 'ouf-mcp-workload', 'ouf-delegation-key-env')}
        labels.update({'ouf-exposure': 'internal', 'ouf-surface': 'TRUSTED_HUMAN_TABLE_REVIEW',
                       'ouf-ths-client-id': installation(THS_CLIENT_FIELD), 'ouf-capability': scope})
        oidc = deepcopy(endpoint['plugins']['openid-connect'])
        oidc.pop('scope')
        oidc['required_scopes'] = [scope]
        quota = 'gateway.rateLimits.thsApprovals.'
        plugins = {
            'openid-connect': oidc,
            'request-id': deepcopy(endpoint['plugins']['request-id']),
            'limit-count': {'count': installation(quota + 'count'), 'rejected_code': 429,
                            'time_window': installation(quota + 'timeWindowSeconds')},
            'client-control': {'max_body_size': 8192 if read else 32768},
            'serverless-pre-function': recovery_filter(),
            'serverless-post-function': {'phase': 'access', 'functions': [
                REQUEST, human_guard(client_guard=CLIENT_GUARD + SCOPE_GUARD),
                issuer, trusted_post_function(['HUMAN'])]},
        }
        upstream = deepcopy(endpoint['upstream'])
        upstream.update(retries=0, timeout={'connect': 2, 'send': 2, 'read': 10})
        yield {'kind': 'routes', 'id': 'ths-table-review-' + action, 'body': {
            'uri': BASE + '*', 'methods': ['GET' if read else 'POST'],
            'vars': [['uri', '~~', '^' + BASE + UUID + ('' if read else '/' + action) + '$']],
            'priority': 0, 'status': 1, 'labels': labels, 'plugins': plugins, 'upstream': upstream,
        }}
