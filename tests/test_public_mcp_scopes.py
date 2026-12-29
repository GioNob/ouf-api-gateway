"""Published MCP tools, RFC 9728 metadata and the verified access chain."""
import hashlib
import json
from itertools import product
from pathlib import Path

import pytest

from tests.test_execute_delegation import Denied, Engine, INSTALL, human
from tests.test_row_model_gateway import execute
from tools.gateway_release_bundle import generate
from tools.release_family_public_mcp import CHALLENGE, METADATA, ENDPOINT_ID, oauth_profile_values


ROOT = Path(__file__).resolve().parents[1]
SETTINGS = dict(INSTALL, publicApiBaseUrl='https://edge.invalid')
POLICY = {'requiredScope': 'mcp.connect'}
RESOURCE = 'resource_metadata="https://edge.invalid/.well-known/oauth-protected-resource"'
COUNT = 'codelist.doubt.count'
THS = {
    'codelist.doubt.read', 'codelist.doubt.decide', 'ouf.certificate-settings.manage',
    'ouf.semantic.review', 'ouf.semantic.approve', 'ouf.semantic.publish', 'authorization.policy.admin',
    'ouf.onboarding.configuration.write', 'ouf.managed-source.file.expiry.manage', 'ouf.analysis.mandate.revoke',
    *('ouf.source.analysis.table-review.' + op for op in ('read', 'patch', 'submit', 'confirm')),
}


def published(doubts, v2=False):
    rows = json.loads((ROOT / 'contracts/mcp-capabilities.json').read_bytes())['capabilities']
    tools = {c['toolName']: {c.get('requiredScope') or c['requiredAuthorizationCapability']} for c in rows
             if c['toolEligible'] and c['publicationState'] == 'ACTIVE'
             and c['mcpClass'] in ('MCP_TOOL', 'MCP_PROPOSAL_ONLY')}
    # Independent projection of internal/manifest/capabilities.json at MCP
    # d81563b: sorted JSON {active toolName: requiredScope or requiredAuthorizationCapability}.
    primary = {k: next(iter(v)) for k, v in tools.items()}
    primary['semantic.discovery.assess'] = 'ouf.semantic.search'
    assert hashlib.sha256(json.dumps(primary, sort_keys=True).encode()).hexdigest() == (
        '180ddc1b665546913d0ef89bbb58d5c93f7e7526a51b9ebaa0235cd501fae581')
    tools['ouf.wait'] = set()  # BOUND_READ is the authorization of the bound operation.
    tools['source.file.upload.status'] = tools['source.file.upload']
    tools['semantic.get'].add('ouf.semantic.read')
    for name in ('semantic.discovery.status', 'semantic.discovery.candidates'):
        tools[name].add('ouf.semantic.discovery')
    tools['ouf.ingestion.acquisition.read'].update(('ingestion.contract.read', 'ingestion.run.read'))
    tools['urban.acquisition.read'].update(('lineage.property.read', 'urban.object.read'))
    tools['semantic.discovery.assess'] = {'ouf.semantic.discovery' if v2 else 'ouf.semantic.search'}
    if doubts:
        tools['source.values.doubts.read'] = {COUNT}
    return tools


def rpc(name):
    return dict(jsonrpc='2.0', id=1, method='tools/call', params=dict(name=name, arguments={}))


@pytest.fixture(scope='module', params=[False, True], ids=['baseline', 'csv-doubts'])
def release(request, tmp_path_factory):
    enabled = request.param
    directory = tmp_path_factory.mktemp('oauth')
    switches = dict(include_row_model=enabled, include_row_model_v2=enabled, codelist_doubts=enabled)
    generate(directory, '1' * 40, '.github/workflows/ci.yml', '1', **switches,
             include_schema_change=enabled, include_row_model_exchange=enabled,
             table_review=enabled, certificate_settings=enabled)
    resources = json.loads((directory / 'bundle.json').read_bytes())['resources']
    route, = (r['body'] for r in resources if r['id'] == ENDPOINT_ID)
    route['labels'].update({'ouf-audience': INSTALL['gatewayAudience'], 'ouf-mcp-workload': INSTALL['mcpServiceIdentity'],
                            'ouf-delegation-key-env': 'TEST_KEY'})
    if enabled:
        route['labels']['ouf-analysis-start-key-env'] = 'START'
    plugins = route['plugins']
    plugins['openid-connect']['claim_validator']['issuer']['valid_issuers'] = [INSTALL['issuerUrl']]
    values = oauth_profile_values(SETTINGS, POLICY, **switches)
    assert plugins['response-rewrite']['headers']['set']['WWW-Authenticate'] == {'$installation': CHALLENGE}
    metadata, = (r['body'] for r in resources if r['id'] == 'public-mcp-oauth-protected-resource')
    assert metadata['plugins']['mocking']['response_example'] == {'$installation': METADATA}
    plugins['response-rewrite']['headers']['set']['WWW-Authenticate'] = values[CHALLENGE]
    return route, values, published(enabled, enabled)


@pytest.mark.parametrize('rows,v2,doubts', product((False, True), repeat=3))
def test_publication_switches(rows, v2, doubts):
    from tools.public_mcp_scopes import published_tools
    values = oauth_profile_values(SETTINGS, POLICY, include_row_model=rows, include_row_model_v2=v2,
                                  codelist_doubts=doubts)
    expected = published(doubts, rows and v2)
    tools = published_tools(row_model_v2=rows and v2, codelist_doubts=doubts)
    assert {k: set(v) for k, v in tools.items()} == expected
    scopes = json.loads(values[METADATA])['scopes_supported']
    assert set(scopes) == {'mcp.connect'}.union(*expected.values())
    assert not THS.intersection(scopes)
    assert values[CHALLENGE] == 'Bearer ' + RESOURCE + ', scope="' + ' '.join(scopes) + '"'


def test_reserved_scope_in_a_tool_blocks_materialization():
    from tools.public_mcp_scopes import supported_scopes
    for reserved in THS:
        with pytest.raises(ValueError, match='reserved'):
            supported_scopes('mcp.connect', {'semantic.search': (reserved,)})


def test_declared_token_and_incremental_consent(release):
    endpoint, values, tools = release
    scopes = json.loads(values[METADATA])['scopes_supported']
    assert set(scopes) == {'mcp.connect'}.union(*tools.values())
    assert not THS.intersection(scopes)
    assert scopes == ['mcp.connect', *sorted(set(scopes) - {'mcp.connect'})]
    # Client scopes are optional. Model only requested, assigned scopes, with
    # no pre-granted application scopes or implied rights from a HUMAN role.
    optional = {'mcp.connect'}.union(*tools.values())
    requested = values[CHALLENGE].split('scope="')[1].removesuffix('"').split()
    issued = ' '.join(s for s in requested if s in optional)
    assert issued.split() == scopes
    assert endpoint['plugins']['openid-connect']['scope'] == issued
    for name, needed in tools.items():
        engine = Engine(dict(human(), scope=issued), body=rpc(name))
        execute(engine, endpoint, ['serverless-post-function'])
        assert engine.headers[b'x-ouf-granted-scopes'].decode() == issued
        assert b'x-ouf-delegation' in engine.headers
        limited = Engine(dict(human(), scope=' '.join(['mcp.connect', *sorted(needed)])), body=rpc(name))
        execute(limited, endpoint, ['serverless-post-function'])
        assert set(limited.headers[b'x-ouf-granted-scopes'].decode().split()) == {'mcp.connect', *needed}
        for missing in needed:
            partial = ' '.join(s for s in scopes if s != missing)
            denied(endpoint, rpc(name), partial, missing)


def denied(endpoint, body, granted, missing):
    engine = Engine(dict(human(), scope=granted), body=body)
    with pytest.raises(Denied, match='403'):
        execute(engine, endpoint, ['serverless-post-function'])
    header = engine.lua.globals()[b'ngx'][b'header'][b'WWW-Authenticate']
    assert header.decode() == f'Bearer error="insufficient_scope", {RESOURCE}, scope="{missing}"'
    assert b'x-ouf-delegation' not in engine.headers


def test_step_up_only_for_proven_scope_denials(release):
    endpoint, _, tools = release
    denied(endpoint, rpc('semantic.discovery.adopt'), 'mcp.connect ouf.semantic.discovery.adopt',
           'ouf.semantic.discovery')
    denied(endpoint, {'method': 'tools/list'}, 'operations.status.read', 'mcp.connect')
    denied(endpoint, [rpc('semantic.search'), rpc('ouf.system.status'), rpc('semantic.search')],
           'mcp.connect', 'operations.status.read ouf.semantic.search')
    if 'source.values.doubts.read' in tools:
        denied(endpoint, rpc('source.values.doubts.read'), 'mcp.connect', COUNT)
    for body in ({'method': 'initialize'}, {'method': 'tools/list'}, rpc('codelist.doubt.read'),
                 rpc('source.api.read'), rpc('ouf.wait')):
        engine = Engine(dict(human(), scope='mcp.connect'), body=body)
        execute(engine, endpoint, ['serverless-post-function'])
        assert engine.headers[b'x-ouf-granted-scopes'] == b'mcp.connect'
    engine = Engine(dict(human(), ouf_actor_type='unknown'), body=rpc('semantic.search'))
    with pytest.raises(Denied, match='403'):
        execute(engine, endpoint, ['serverless-post-function'])
    assert not engine.lua.globals()[b'ngx'][b'header'][b'WWW-Authenticate']
