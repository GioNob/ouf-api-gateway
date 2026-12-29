"""Project HUMAN tool scopes once for discovery, the IAM profile and access."""
import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'contracts/mcp-capabilities.json'
TOKEN = re.compile(r'[a-z][a-z0-9._-]*')


def published_tools(*, row_model_v2=False, codelist_doubts=False):
    # Import lazily: the release families themselves use the ingress materializer.
    from tools.release_family_read_operations_mcp import ACQUISITIONS
    from tools.release_family_codelist_doubts import declaration

    if type(row_model_v2) is not bool or type(codelist_doubts) is not bool:
        raise ValueError('invalid MCP publication switches')
    tools = {}
    rows = json.loads(MANIFEST.read_bytes())['capabilities']
    for row in rows:
        if (row['publicationState'] != 'ACTIVE' or row['toolEligible'] is not True
                or row['mcpClass'] not in ('MCP_TOOL', 'MCP_PROPOSAL_ONLY')
                or 'HUMAN' not in row.get('allowedActors', ['HUMAN'])):
            continue
        name, cap = row['toolName'], row['capabilityId']
        if name in tools or not TOKEN.fullmatch(name) or not TOKEN.fullmatch(cap):
            raise ValueError('invalid MCP tool binding')
        # RequiredAuthorization names a decision, not necessarily an OAuth scope.
        # The manifest overrides it for adoption. Wait rechecks the bound read.
        scope = row.get('requiredScope') or row['requiredAuthorizationCapability']
        if name == 'ouf.wait' and scope == 'BOUND_READ':
            tools[name] = ()
            continue
        scopes = {scope}
        if name.startswith('source.analysis.'):
            if scope != 'ouf.managed-source.preview':
                raise ValueError('unexpected analysis permission')
        else:
            binding = yaml.safe_load((ROOT / 'ouf-config/capabilities' / (cap + '.yaml')).read_bytes())
            spec = binding['spec']
            if (binding['metadata']['id'] != cap or binding['metadata']['status'] != 'ACTIVE'
                    or (spec['mcp']['toolEligible'] is not True and cap != 'ouf.semantic.search')
                    or scope not in (cap, spec['scope'])):
                raise ValueError('unexpected MCP capability: ' + cap)
            scopes.add(spec['scope'])
            if cap in ACQUISITIONS:
                scopes.update(ACQUISITIONS[cap][2].split())
        tools[name] = tuple(sorted(scopes))

    # Kernel registrations newer than the extraction-unit snapshot. The picker
    # reads under upload. Row model v2 switches assess from search to discovery.
    tools['source.file.upload.status'] = tools['source.file.upload']
    if 'semantic.discovery.assess' in tools or 'source.values.doubts.read' in tools:
        raise ValueError('review MCP publication overlay against updated manifest')
    tools['semantic.discovery.assess'] = tools['semantic.discovery.request' if row_model_v2 else 'semantic.search']
    # The source API transport and notice routes do not activate INACTIVE tools.
    if codelist_doubts:
        tools['source.values.doubts.read'] = (declaration()['capabilityId'],)
    return tools


def supported_scopes(required, tools):
    if required != 'mcp.connect':
        raise ValueError('unexpected MCP connection scope')
    scopes = {s for values in tools.values() for s in values}
    # Defence in depth against a changed binding or a HUMAN-only descriptor
    # accidentally marked toolEligible. These decisions never cross the chat boundary.
    reserved = {'codelist.doubt.read', 'codelist.doubt.decide', 'ouf.certificate-settings.manage',
                'authorization.policy.admin', 'authorization.bootstrap', 'ouf.analysis.mandate.revoke',
                'ouf.managed-source.file.expiry.manage', 'ouf.onboarding.configuration.write',
                'ouf.semantic.review', 'ouf.semantic.approve', 'ouf.semantic.publish',
                'ingestion.run.abort', 'ingestion.run.resume'}
    if scopes & reserved or any(s.startswith('ouf.source.analysis.table-review.') for s in scopes):
        raise ValueError('reserved MCP OAuth scope')
    if any(not TOKEN.fullmatch(s) for s in scopes):
        raise ValueError('invalid MCP OAuth scope')
    return [required, *sorted(scopes - {required})]


def scope_guard(required, tools, actors):
    def lua_set(values):
        return '{' + ','.join(f'[{json.dumps(v)}]=true' for v in values) + '}'

    bindings = ',\n'.join(f'[{json.dumps(k)}]={json.dumps(" ".join(v))}' for k, v in sorted(tools.items()))
    return '\n'.join(('return function(conf, ctx)', f'local connect = {json.dumps(required)}',
                      'local allowed = ' + lua_set(actors), 'local tools = {', bindings, '}',
                      (ROOT / 'tools/lua/public_mcp_scopes.lua').read_text(encoding='utf-8'), 'end'))
