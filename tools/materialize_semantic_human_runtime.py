#!/usr/bin/env python3
"""Materialize the governed HUMAN Semantic routes."""
import argparse
import copy
import json
from pathlib import Path

from tools.csv_lua import lua_source
from tools.materialize_trusted_human_onboarding_runtime import human_guard, materialize_route

COMMANDS = {
    'semantic-human-proposal-' + action: ('POST', '/api/semantic/v1/proposal-commands/' + action,
                                         'ouf.semantic.' + scope)
    for action, scope in [('create', 'propose'), ('validate', 'review.prepare'),
                          ('review', 'approval.request'), ('read', 'proposal.read')]
}
COMMAND_GUARD = lua_source('semantic_human_command.lua')
CLIENT_GUARD = '''
    local labels = ctx.matched_route.value.labels
    local client = labels['ouf-ths-client-id']
    if type(client) ~= 'string' or not client:match('^[A-Za-z0-9._%-]+$') or client == labels['ouf-mcp-workload']
        or claims.azp ~= client or claims.client_id and claims.client_id ~= client then return ngx.exit(403) end
'''


ROUTES = {
    **COMMANDS,
    'semantic-artifact-propose': ('POST', '/api/semantic/v1/artifacts', 'ouf.semantic.propose'),
    'semantic-rdf-import': ('POST', '/api/semantic/v1/imports', 'ouf.semantic.propose'),
    'semantic-revision-validate': ('POST', '/api/semantic/v1/revisions/*', 'ouf.semantic.review.prepare'),
    'semantic-approval-request': ('POST', '/api/semantic/v1/approval-challenges', 'ouf.semantic.approval.request'),
    'semantic-human-card': ('GET', '/api/trusted-human/v1/semantic-approval-challenges/*', 'ouf.semantic.review'),
    'semantic-human-decision': ('POST', '/api/trusted-human/v1/semantic-approval-challenges/*', 'ouf.semantic.approve'),
    'semantic-human-publish': ('POST', '/api/trusted-human/v1/semantic-approval-challenges/*', 'ouf.semantic.publish'),
    'semantic-artifact-search': ('GET', '/api/semantic/v1/search', 'ouf.semantic.search'),
    'semantic-human-terms': ('GET', '/api/trusted-human/v1/semantic-published-terms', 'ouf.semantic.review'),
}
UUID = '[0-9a-fA-F-]{36}'
REGEX = {
    'semantic-human-terms': '^/api/trusted-human/v1/semantic-published-terms$',
    'semantic-revision-validate': '^/api/semantic/v1/revisions/' + UUID + ':validate$',
    'semantic-human-card': '^/api/trusted-human/v1/semantic-approval-challenges/' + UUID + '$',
    'semantic-human-decision': '^/api/trusted-human/v1/semantic-approval-challenges/' + UUID + '/decision$',
    'semantic-human-publish': '^/api/trusted-human/v1/semantic-approval-challenges/' + UUID + '/publish$',
}


def reference_create_guard():
    from tools.d245_contract import guard
    from tools.release_family_references import CREATE

    script = guard('semantic_human_command.lua', references=True, create=CREATE)
    return script.replace('__PROFILES__', lua_source('reference_profiles.lua'))


def adoption_route(review, installation):
    from tools.d245_contract import closed, guard
    from tools.release_family_row_model import private_arguments

    route = copy.deepcopy(review)
    path = '/api/semantic/v1/proposal-commands/adopt'
    route.update(id='semantic-human-proposal-adopt', uri=path)
    route['labels'].update({'ouf-capability': 'ouf.semantic.discovery.adopt',
                            'ouf-owner-key-env': installation('gateway.semanticProposalOwnerKeyEnv')})
    plugins = route['plugins']
    plugins['proxy-rewrite']['uri'] = path
    plugins['client-control']['max_body_size'] = 65536
    oidc = plugins['openid-connect']
    oidc['required_scopes'] = ['ouf.semantic.discovery']
    oidc['claim_validator']['issuer'] = {'valid_issuers': [installation('gateway.issuerUrl')]}
    plugins['serverless-pre-function']['functions'] = [
        lua_source('semantic_human_command.lua', csv_external_discovery_v2=True)]
    command = guard('semantic_human_adopt.lua', adopt=closed(**private_arguments('adopt')))
    receipt = lua_source('semantic_proposal_receipt.lua').replace('RECEIPT_CAPABILITY', 'CAPABILITY')
    access = CLIENT_GUARD + lua_source('delegation.lua') + command.removeprefix(
        'return function(conf, ctx)\n').removesuffix('\nend').replace('__PROPOSAL_RECEIPT__', receipt)
    plugins['serverless-post-function']['functions'] = [human_guard(client_guard=access)]
    return route


def materialize(runtime, secret_ref):
    installation = runtime['x-ouf-installation']
    indexed = {r.get('id'): r for r in runtime['routes'] if isinstance(r, dict)}
    result = []
    for route_id, (method, uri, scope) in ROUTES.items():
        binding = indexed.get(route_id)
        if not binding or binding.get('uri') != uri or binding.get('methods') != [method]:
            raise ValueError('SEMANTIC_BINDING_MISSING_OR_CHANGED:' + route_id)
        policy = binding['x-ouf-policy']
        backend = binding['x-ouf-backend-binding']
        if (policy.get('requiredScope') != scope or policy.get('identity') != 'OIDC'
                or policy.get('allowedActorTypes') != ['HUMAN']
                or binding['x-ouf-capability'].get('capabilityId') != scope
                or backend.get('service') not in {'ouf-semantic', 'ouf-semantic-registry'}
                or backend.get('port') != 8080 or backend.get('path') != uri
                or binding.get('vars') != ([['uri', '~~', REGEX[route_id]]] if route_id in REGEX else None)):
            raise ValueError('SEMANTIC_BINDING_CONTRACT_CHANGED:' + route_id)
        route = materialize_route(binding, installation, secret_ref)
        route['labels']['ouf-surface'] = 'TRUSTED_HUMAN_SEMANTIC'
        if route_id in COMMANDS:
            route['labels']['ouf-mcp-workload'] = installation['mcpServiceIdentity']
            if installation.get('thsClientId'):
                route['labels']['ouf-ths-client-id'] = installation['thsClientId']
            plugins = route['plugins']
            plugins['serverless-pre-function']['functions'] = [COMMAND_GUARD]
            plugins['serverless-post-function']['functions'] = [human_guard(client_guard=CLIENT_GUARD)]
        if route_id in REGEX:
            route['vars'] = binding['vars']
        result.append(route)
    return {'formatVersion': '1.0', 'installationId': installation['installationId'],
            'installationRevision': installation['revision'], 'routes': result}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime', type=Path, required=True)
    p.add_argument('--oidc-client-secret-ref', required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    a.output.write_text(json.dumps(materialize(json.loads(a.runtime.read_text()),
                                               a.oidc_client_secret_ref), indent=2) + '\n')
