"""Shared 60b/60d control route for the reviewed extraction-unit extension."""
import copy
import json
from pathlib import Path

from tests.release_bundle_fixture import before_oidc_availability
from tools.apisix_request_schema import inline_dispatch_schema
from tools.mcp_dispatch_contract import MANIFEST, envelope_refs
from tools.plan_semantic_search import changed_paths

PREVIEW = 'mcp-managed-file-preview'
BEFORE = Path(__file__).with_name('fixtures') / 'managed-file-preview-ead98dd.json'


def public_preview_pair(artifact):
    """Load the ead98dd and generated routes with installation placeholders intact."""
    before = json.loads(BEFORE.read_bytes())
    after, = (r for r in json.loads((artifact / 'bundle.json').read_bytes())['resources'] if r['id'] == PREVIEW)
    return before, dict(after['body'], id=after['id'])


def preview_arguments(manifest):
    rows = json.loads(manifest.read_bytes())['capabilities']
    schema, = (r['inputSchema'] for r in rows if r.get('toolName') == 'source.file.preview')
    return inline_dispatch_schema(envelope_refs(schema))


def assert_preview_adoption(before, after):
    expected = copy.deepcopy(before)
    args = expected['plugins']['request-validation']['body_schema']['properties']['Arguments']
    historical = preview_arguments(MANIFEST.with_name('mcp-capabilities-predecessor.json'))
    # Report paths only, even when the comparison uses a private export.
    historical_diff = list(changed_paths(historical, args))
    assert not historical_diff, f'historical preview Arguments differ at {historical_diff}'

    extension = preview_arguments(MANIFEST)
    args['$defs'] = {name: extension['$defs'][name] for name in ('uuid', 'unitRef')}
    args['properties']['unitRef'] = extension['properties']['unitRef']
    args['properties']['view']['enum'].extend(['UNITS', 'UNIT', 'GEOMETRY'])
    inventory, page, cursor, geometry = extension['oneOf'][len(historical['oneOf']):]
    default_limit = geometry['properties']['limit'].pop('default')
    assert default_limit == 1
    args['oneOf'].extend([inventory, page, cursor, geometry])
    assert expected['upstream']['timeout']['read'] == 10
    expected['upstream']['timeout']['read'] = 15
    route_diff = list(changed_paths(expected, before_oidc_availability(after)))
    assert not route_diff, f'preview route differs at {route_diff}'
