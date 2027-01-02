"""Project self-contained dispatch schemas into APISIX request-validation."""

import json

from tools.mcp_dispatch_contract import (
    EXECUTE_PATH, INVALID_TOOL_ARGUMENTS, PICKER_ROUTES, bound_capability, capability_contracts,
    dispatch_input_schema, envelope_refs, picker_contract, ONBOARDING_DISPATCH, SEARCH_BATCH, UPLOAD_ID,
    search_batch_contract,
)


def verify_dispatch_arguments(resources, *, column_meaning=False, csv_reader_proofs=False, csv_reader_create=False, version=None,
                              verified_meaning_terms=False, references=False, csv_external_discovery_v2=False):
    """Check every released execute route against its declaration, including nested constraints."""
    from tools.release_family_read_operations_mcp import RELATED, ROUTES, arguments as read_arguments
    from tools.release_family_row_model import MANAGED_REVIEW, PRIVATE_EXECUTE, managed_arguments, private_arguments
    reject_untranslated_patterns(resources)
    from tools.release_family_source_api import NOTICE_READ_ID, REVISION_ID, dispatch_declarations, schema_change_revision_arguments
    csv = any(r['id'] == 'row-model-reconcile' for r in resources)
    schema_change = any(item['id'] == NOTICE_READ_ID for item in resources)
    source_api = dispatch_declarations(schema_change=schema_change) if any(
        item['id'].startswith('mcp-source-api-') for item in resources) else {}
    for item in resources:
        route = item['body']
        uri = route.get('uri', '')
        if item['kind'] != 'routes':
            continue
        route_id = item['id']
        if route_id == UPLOAD_ID:
            if (uri != EXECUTE_PATH + '/managed.file/upload' or route['methods'] != ['POST']
                    or 'request-validation' in route['plugins']
                    or route['plugins'].get('proxy-control') != {'request_buffering': False}
                    or route.get('desc') != {'$installation': 'gateway.managedUploadMediaTypes'}
                    or route['plugins'].get('client-control') != {'max_body_size': 10485760}):
                raise ValueError(f'{route_id}: expected bounded streaming dispatch')
            continue
        if uri != EXECUTE_PATH and not uri.startswith(EXECUTE_PATH + '/'):
            if route_id in ONBOARDING_DISPATCH:
                raise ValueError(f'{route_id}: expected Onboarding dispatch URI')
            continue
        schema = route['plugins']['request-validation']['body_schema']
        capability = bound_capability(schema)
        if route_id in source_api:
            declaration = source_api[route_id]
            if capability != declaration['capabilityId']:
                raise ValueError(f'{route_id}: unexpected source API dispatch capability')
            expected = dispatch_validation({'properties': {'Arguments': envelope_refs(declaration['inputSchema'])}},
                                           65536)['body_schema']['properties']['Arguments']
            if schema['properties']['Arguments'] != expected:
                raise ValueError(f'{route_id}: Arguments differ from its source API contract')
            continue
        if route_id == 'mcp-codelist-doubts-count':
            from tools import release_family_codelist_doubts as doubts
            if capability != doubts.COUNT or schema['properties']['Arguments'] != doubts.count_arguments():
                raise ValueError(f'{route_id}: Arguments differ from the codelist doubts contract')
            continue
        if route_id in ONBOARDING_DISPATCH and capability != ONBOARDING_DISPATCH[route_id]:
            raise ValueError(f'{route_id}: unexpected Onboarding dispatch capability')
        if route_id in ROUTES:
            if ROUTES[route_id] == RELATED:
                # Compare the release snapshot to the independent dispatcher declaration.
                related = capability_contracts()[RELATED]['inputSchema']
                if references:
                    from tools.release_family_references import constrain_related
                    related = constrain_related(related)
                expected = apisix_dialect(envelope_refs(related if csv else related['oneOf'][0]))
            else:
                expected = apisix_dialect(read_arguments(ROUTES[route_id], csv=csv))
            if capability != ROUTES[route_id] or json.dumps(schema['properties']['Arguments'], sort_keys=True) != json.dumps(expected, sort_keys=True):
                raise ValueError(f'{route_id}: read operation differs from its dispatch contract')
            continue
        action = route_id.removeprefix('row-model-')
        if route_id.startswith('row-model-') and action in PRIVATE_EXECUTE:
            template_id = PRIVATE_EXECUTE[action][0]
            template, = (r['body'] for r in resources if r['id'] == template_id)
            original = template['plugins']['request-validation']['body_schema']
            declaration = private_arguments(action, csv_reader_proofs=csv_reader_proofs,
                                            csv_reader_create=csv_reader_create)
            if version and action == 'create':
                declaration = {'Arguments': version.create()}
            fields = apisix_dialect({'properties': declaration})['properties']
            expected_cap = fields.get('CapabilityID', original['properties']['CapabilityID'])['const']
            if (capability != expected_cap
                    or schema['properties'] != {**original['properties'], **fields}
                    or schema['required'] != original['required'] + (['TableContext'] if 'TableContext' in fields else [])):
                raise ValueError(f'{route_id}: unexpected private table envelope')
            continue
        if route_id in PICKER_ROUTES:
            target, field, _ = PICKER_ROUTES[route_id]
            if capability != target:
                raise ValueError(f'{route_id}: unexpected picker capability')
            arguments = picker_contract(route_id)[field]
        elif capability == SEARCH_BATCH and csv:
            arguments = search_batch_contract(csv=True, column_meaning=column_meaning)['inputSchema']
            if column_meaning:
                arguments = apisix_dialect(arguments, csv_local_key=True)
        else:
            arguments = dispatch_input_schema(capability, capability_contracts()[capability]['inputSchema'],
                                              verified_meaning_terms=verified_meaning_terms,
                                              csv_external_discovery_v2=csv_external_discovery_v2)
        expected = inline_dispatch_schema({'properties': {'Arguments': envelope_refs(arguments)}})
        actual = schema['properties']['Arguments']
        expected_args = expected['properties']['Arguments']
        if route_id == MANAGED_REVIEW:
            if capability != 'ouf.managed-source.onboarding.review.prepare':
                raise ValueError(f'{route_id}: unexpected managed review capability')
            expected_args = managed_arguments(expected_args)
        if schema_change and route_id == REVISION_ID:
            expected_args = schema_change_revision_arguments(expected_args)
        if json.dumps(actual, sort_keys=True) != json.dumps(expected_args, sort_keys=True):
            raise ValueError(f'{route_id}: Arguments differ from {capability} contract')


def reject_untranslated_patterns(resources):
    """One gate over the final routes, whatever path embedded each schema."""
    pending = [(item['id'], item['body']) for item in resources]
    while pending:
        owner, node = pending.pop()
        if isinstance(node, list):
            pending.extend((owner, child) for child in node)
        elif isinstance(node, dict):
            patterns = [node['pattern']] if isinstance(node.get('pattern'), str) else []
            if isinstance(node.get('patternProperties'), dict):
                patterns += node['patternProperties']
            if any('\\u' in pattern for pattern in patterns):
                raise ValueError(f'{owner}: pattern without an exact APISIX Lua form')
            pending.extend((owner, child) for child in node.values())


def dispatch_validation(schema, request_limit):
    return {
        'max_req_body_size': request_limit,
        'body_schema': inline_dispatch_schema(schema),
        'rejected_msg': INVALID_TOOL_ARGUMENTS,
    }


def inline_dispatch_schema(schema):
    # The catalog gives each embedded branch its own reference root. Once a
    # branch becomes an independent body_schema, local JSON Pointers still
    # resolve from that root without an absolute $id, which APISIX 3.18 rejects.
    projected = {key: value for key, value in schema.items() if key != '$id'}
    pending = [projected]
    nested_ids = []
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, dict):
            if {'$dynamicRef', '$recursiveRef'} & node.keys():
                raise ValueError('dispatch body schema must use a single reference root')
            if '$id' in node:
                nested_ids.append(node)
            if '$ref' in node:
                if not node['$ref'].startswith('#/'):
                    raise ValueError('dispatch body schema requires local JSON Pointer references')
            pending.extend(node.values())
    if nested_ids:
        # A local reference inside a nested resource would change its base on
        # removal. References elsewhere still resolve from the envelope root.
        if any(contains_ref(node) for node in nested_ids):
            raise ValueError('dispatch body schema must use a single reference root')
        # All remaining local references resolve from the envelope root.
        return apisix_dialect(without_schema_ids(projected))
    return apisix_dialect(projected)


def contains_ref(node):
    if isinstance(node, list):
        return any(contains_ref(item) for item in node)
    return isinstance(node, dict) and ('$ref' in node or any(contains_ref(v) for v in node.values()))


# Keywords whose values are schemas, maps of schemas or lists of schemas.
SCHEMA_MAPS = ('properties', 'patternProperties', '$defs', 'definitions', 'dependentSchemas')
SCHEMA_VALUES = ('items', 'additionalProperties', 'additionalItems', 'not', 'if', 'then', 'else',
                 'contains', 'propertyNames', 'unevaluatedProperties', 'unevaluatedItems')
SCHEMA_LISTS = ('allOf', 'anyOf', 'oneOf', 'prefixItems')
# The Lua validator receives YAML/JSON arrays as Lua tables: an empty array is
# indistinguishable from an empty object and is evaluated as such.
ARRAY_KEYWORDS = ('required', 'enum', 'type') + SCHEMA_LISTS


# APISIX 3.18 matches patterns with PCRE over bytes, where \\uXXXX is not an
# escape. Each entry is the exact UTF-8 byte form of an ECMA pattern.
LUA_PATTERNS = {
    r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`\u0000-\u001f]+$': r'^[A-Za-z][A-Za-z0-9+.-]*:[^\s<>"{}|\\^`\x00-\x1f]+$',
    r'[\u0000-\u001f\u007f-\u009f]': r'[\x00-\x1f\x7f]|\xc2[\x80-\x9f]',
    r'^[^\u0000-\u001f\u007f-\u009f]+$': r'^(?:[^\x00-\x1f\x7f\xc2]|\xc2[^\x80-\x9f])+$(?!\n)',
}


def lua_pattern(pattern):
    if pattern.endswith(r'$(?!\n)'):
        base = pattern.removesuffix(r'(?!\n)')
        pattern = LUA_PATTERNS.get(base, base) + r'(?!\n)'
    else:
        pattern = LUA_PATTERNS.get(pattern, pattern)
    if '\\u' in pattern:
        raise ValueError('pattern without an exact APISIX Lua form')
    return pattern


def apisix_dialect(schema, *, csv_local_key=False):
    """Exact rewrite into the forms APISIX 3.18's Lua validator evaluates like JSON Schema.

    An empty `required` constrains nothing and is dropped. Any other empty
    array keyword has no exact equivalent for that validator and is rejected.
    """
    def walk(node, hidden=False, resolving=()):
        if not isinstance(node, dict):
            return node
        # APISIX 3.18's store.lua skips every key named "enum", even
        # in a properties map. Such references never acquire a base URI.
        if hidden and '$ref' in node:
            ref = node['$ref']
            if not ref.startswith('#/') or ref in resolving:
                raise ValueError('unresolvable reference below enum')
            target = schema
            for part in ref[2:].split('/'):
                key = part.replace('~1', '/').replace('~0', '~')
                target = target[int(key)] if isinstance(target, list) else target[key]
            expanded = walk(target, True, (*resolving, ref))
            siblings = {k: v for k, v in node.items() if k != '$ref'}
            return {'allOf': [expanded, walk(siblings, True, resolving)]} if siblings else expanded
        result = {}
        for key, value in node.items():
            if key in SCHEMA_MAPS and isinstance(value, dict):
                result[key] = {name: walk(child, hidden or name == 'enum', resolving)
                               for name, child in value.items()}
            elif key in SCHEMA_LISTS and isinstance(value, list):
                result[key] = [walk(child, hidden, resolving) for child in value]
            elif key == 'pattern' and isinstance(value, str):
                result[key] = lua_pattern(value)
            elif key in SCHEMA_VALUES:
                result[key] = ([walk(child, hidden, resolving) for child in value]
                               if isinstance(value, list) else walk(value, hidden, resolving))
            else:
                result[key] = value
        if csv_local_key:
            # The CSV 130 documents use scalar constants and implications.
            # Express these with the primitives of the APISIX 3.18 validator.
            if 'const' in result:
                result['enum'] = [result.pop('const')]
            if 'if' in result:
                condition = result.pop('if')
                clauses = result.setdefault('allOf', [])
                clauses.append({'anyOf': [{'not': condition}, result.pop('then')]})
                if 'else' in result:
                    clauses.append({'anyOf': [condition, result.pop('else')]})
            if 'contains' in result:
                # An array contains a match iff not every item fails to match.
                result.setdefault('allOf', []).append(
                    {'not': {'items': {'not': result.pop('contains')}}})
        names = result.get('propertyNames')
        if isinstance(names, dict) and set(names) == {'pattern'}:
            if 'properties' in result or 'patternProperties' in result or 'additionalProperties' not in result:
                raise ValueError('unsupported patterned propertyNames projection')
            # headerRows is a map with one value schema and a closed key pattern.
            result.pop('propertyNames')
            result['patternProperties'] = {names['pattern']: result['additionalProperties']}
            result['additionalProperties'] = False
        if result.get('required') == []:
            del result['required']
        for key in ARRAY_KEYWORDS:
            if result.get(key) == []:
                raise ValueError(f'APISIX Lua validator misreads an empty {key!r} array')
        return result
    return walk(schema)


def without_schema_ids(node):
    if isinstance(node, dict):
        return {key: without_schema_ids(value) for key, value in node.items() if key != '$id'}
    if isinstance(node, list):
        return [without_schema_ids(value) for value in node]
    return node
