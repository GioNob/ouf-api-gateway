"""Offline: python -m tests.mcp_request_alignment PATH/TO/capabilities.json."""
import argparse
import json
from collections import Counter
from pathlib import Path

from tools.apisix_request_schema import apisix_dialect
from tools.gateway_release_bundle import release_resources
from tools.mcp_dispatch_contract import (
    DISCOVERY_SCOPE, PICKER_CAPABILITY, PICKER_ROUTES, bound_capability, capability_contracts, envelope_refs,
    search_batch_contract,
)
from tools.release_family_row_model import managed_arguments, private_arguments
from tools.release_family_source_api import dispatch_declarations, schema_change_revision_arguments

ROOT = Path(__file__).resolve().parents[1]
# No JSON tool dispatch: local orchestration, wait and the non-tool merge.
LOCAL = {'ouf.wait', 'urban.merge.confirm'} | {
    'ouf.source.analysis.' + name for name in (
        'plan', 'read', 'decide', 'step', 'table-review.read', 'table-review.patch',
        'table-review.submit', 'table-review.confirm',
    )
}
PRODUCERS = {f'ouf.{owner}.operations.{action}' for owner in ('gateway', 'ingestion')
             for action in ('summary', 'incidents')}


def variant(branch):
    """Match selectors even when MCP inserts a local alternative before a shared one."""
    if not isinstance(branch, dict):
        return ''
    selectors = [f'{key}={json.dumps(prop["const"], sort_keys=True)}'
                 for key, prop in sorted(branch.get('properties', {}).items())
                 if isinstance(prop, dict) and 'const' in prop]
    if selectors:
        return ','.join(selectors)
    if branch.get('required'):
        return 'required=' + ','.join(sorted(branch['required']))
    return ''


def fields(schema, root=None, *, projected=False):
    """Follow local pointers and collect constraints at their argument path."""
    root = schema if root is None else root
    result = {}
    occurrences = Counter()

    def visit(node, name, document):
        if not isinstance(node, dict):
            return
        if '$id' in node:
            document = {'properties': {'Arguments': node}} if projected else node
        if '$ref' in node:
            pointer = node['$ref']
            if not pointer.startswith('#/'):
                raise ValueError(f'{name}: non-local reference {pointer}')
            target = document
            for part in pointer[2:].split('/'):
                key = part.replace('~1', '/').replace('~0', '~')
                target = target[int(key)] if isinstance(target, list) else target[key]
            visit(target, name, document)
        facts = result.setdefault(name, {})
        # A required list in a conditional branch does not mean every request
        # must include its members. Preserve the clauses as sets at the parent.
        if node.get('required'):
            facts.setdefault('required', set()).add(json.dumps(sorted(node['required'])))
        for key, dependencies in node.get('dependentRequired', {}).items():
            facts.setdefault('dependentRequired.' + key, set()).add(json.dumps(sorted(dependencies)))
        for key in ('type', 'enum', 'const', 'minLength', 'maxLength', 'pattern', 'format',
                    'minimum', 'maximum', 'minItems', 'maxItems', 'uniqueItems', 'additionalProperties',
                    'minProperties', 'maxProperties', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf'):
            if key in node:
                facts.setdefault(key, set()).add(json.dumps(node[key], sort_keys=True, separators=(',', ':')))
        for key, child in node.get('properties', {}).items():
            visit(child, name + '.' + key, document)
        for key in ('allOf', 'anyOf'):
            for child in node.get(key, []):
                visit(child, name, document)
        for child in node.get('oneOf', []):
            # A selector may repeat (e.g. COLUMNS with offset or cursor).
            label = variant(child)
            occurrences[name, label] += 1
            index = occurrences[name, label]
            suffix = f'#{index}' if not label or index > 1 else ''
            visit(child, f'{name}.oneOf[{label}{suffix}]', document)
        for key in ('if', 'then', 'else', 'not'):
            if key in node:
                visit(node[key], name, document)
        if isinstance(node.get('additionalProperties'), dict):
            visit(node['additionalProperties'], name + '.*', document)
        for child in node.get('patternProperties', {}).values():
            visit(child, name + '.*', document)
        if 'items' in node:
            visit(node['items'], name + '[]', document)

    visit(schema, 'Arguments', root)
    return result


def routes():
    for item in release_resources():
        schema = item['body'].get('plugins', {}).get('request-validation', {}).get('body_schema', {})
        if 'CapabilityID' in schema.get('properties', {}):
            cap = bound_capability(schema)
            if cap not in PRODUCERS:
                yield item['id'], cap, schema['properties']['Arguments'], schema
    for route, declaration in dispatch_declarations(schema_change=True).items():
        yield route, declaration['capabilityId'], declaration['inputSchema'], None
    yield 'upload', PICKER_CAPABILITY, capability_contracts()[PICKER_CAPABILITY]['inputSchema'], None
    for file in sorted((ROOT / 'schemas').glob('semantic-table-*-v1.json')):
        action = file.stem.removeprefix('semantic-table-').removesuffix('-v1')
        cap = DISCOVERY_SCOPE + ('' if action == 'request' else '.' + action)
        schema = json.loads(file.read_bytes())
        yield 'table-' + action, cap, schema['properties']['Arguments'], schema


def differences(route, left, right):
    for name in sorted(left.keys() | right.keys()):
        if name not in left or name not in right:
            yield f"{route} {name} {'Gateway only' if name in right else 'MCP only'}"
            continue
        a, b = left[name], right[name]
        for key in sorted(a.keys() | b.keys()):
            old, new = a.get(key, set()), b.get(key, set())
            if old != new:
                before = ','.join(sorted(old - new)) or '-'
                after = ','.join(sorted(new - old)) or '-'
                yield f'{route} {name} {key} {before} -> {after}'


def optional_forms():
    # Build just the additional argument shapes. Never enable an installation flag.
    contracts = capability_contracts()
    review = 'ouf.managed-source.onboarding.review.prepare'
    revision = 'ouf.onboarding.revision.prepare'
    yield 'row-model-managed-review-prepare', review, managed_arguments(contracts[review]['inputSchema'])
    yield 'row-model-create', 'ouf.managed-source.onboarding.create', private_arguments('create')['Arguments']
    yield 'row-model-get', 'ouf.semantic.consultation.read', private_arguments('get')['Arguments']
    # This optional wrapper adds a sibling to the entire public input. Compare
    # each shape to that input, retaining the shared reference root.
    wrapped = schema_change_revision_arguments(contracts[revision]['inputSchema'])
    legacy, changed = wrapped['oneOf']
    yield 'schema-change-legacy', revision, {**legacy, '$defs': wrapped['$defs']}
    yield 'schema-change', revision, {**changed, '$defs': wrapped['$defs']}
    yield 'csv-search-batch', 'ouf.semantic.search.batch', search_batch_contract(csv=True)['inputSchema']
    search = json.loads((ROOT / 'schemas/mcp-gateway-object-search-dispatch-v1.json').read_bytes())
    yield 'csv-search', 'urban.object.search', search['properties']['Arguments']['oneOf'][1]


def inventory(manifest):
    rows = json.loads(manifest.read_bytes())['capabilities']
    by_id = {row['capabilityId']: row for row in rows}
    if len(by_id) != len(rows):
        raise ValueError('duplicate capabilityId')
    seen = set()
    released = {}
    for route, cap, schema, root in routes():
        seen.add(cap)
        if cap not in by_id:
            yield f'{route} {cap} missing declaration'
            continue
        key = PICKER_ROUTES[route][1] if route in PICKER_ROUTES else 'inputSchema'
        source = by_id[cap][key]
        actual = fields(schema, root)
        if root and not route.startswith('table-'):
            released[cap] = actual
            # Apply only the dialect conversion, never the Gateway field selection.
            envelope = {'properties': {'Arguments': envelope_refs(source)}}
            projected = apisix_dialect(envelope)
            expected = fields(projected['properties']['Arguments'], projected, projected=True)
        else:
            expected = fields(source)
        yield from differences(f'{route}/{cap}', expected, actual)
    for cap in sorted((set(by_id) - seen) ^ LOCAL):
        yield f'{cap} unmatched capability'

    # For private forms, report whole missing subtrees at their first missing member.
    for route, cap, schema in optional_forms():
        if cap not in by_id:
            continue
        expected, actual = fields(by_id[cap]['inputSchema']), fields(schema)
        for name in sorted(actual.keys() ^ expected.keys()):
            parent = name.removesuffix('[]') if name.endswith('[]') else name.rpartition('.')[0]
            if parent in expected and parent in actual:
                side = 'MCP' if name in expected else 'Gateway'
                yield f'{route}/{cap} {name} {side} only'

    # Statically shipped templates are also read by the older materializers.
    for file in sorted((ROOT / 'schemas').glob('mcp-gateway-*.json')):
        if file.name in ('mcp-gateway-dispatch-v1.json', 'mcp-gateway-recovery-v1.json'):
            continue  # generic envelope and recovery do not declare tool inputs
        document = json.loads(file.read_bytes())
        for branch in document.get('oneOf', [document]):
            cap = bound_capability(branch)
            args = branch['properties']['Arguments']
            if cap == 'urban.object.search':
                args = args['oneOf'][0]  # second form belongs to the opt-in CSV protocol
            actual = fields(apisix_dialect(args), branch)
            if cap not in released:
                yield f'{file.name}/{cap} missing released route'
                continue
            for change in differences(f'{file.name}/{cap}', released[cap], actual):
                yield change.replace('MCP only', 'release only').replace('Gateway only', 'template only')


BASELINE = ROOT / 'tests/fixtures/mcp-request-differences.txt'


def check(manifest):
    expected = set(BASELINE.read_text(encoding='utf-8').splitlines())
    actual = set(inventory(manifest))
    return (['new: ' + item for item in sorted(actual - expected)] +
            ['removed: ' + item for item in sorted(expected - actual)])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifest', type=Path)
    changes = check(parser.parse_args().manifest)
    if changes:
        raise SystemExit('\n'.join(changes))
    print('MCP request schemas match the reviewed differences.')
