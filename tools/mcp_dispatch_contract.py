"""Pinned MCP input and result contracts for Gateway JSON dispatch."""
import copy
import json
import re
from functools import cache
from pathlib import Path

from tools import release_family_semantic_mcp as semantic_mcp


MANIFEST = Path(__file__).resolve().parents[1] / 'contracts/mcp-capabilities.json'
DISCOVERY_REVIEW_MANIFEST = MANIFEST.with_name('mcp-discovery-review-capabilities.json')
REVIEW_BATCH_MANIFEST = MANIFEST.with_name('mcp-semantic-review-batch-capabilities.json')
REVIEW_BATCH_CAPABILITIES = {'ouf.semantic.approval.request', 'ouf.semantic.proposal.read'}
ONBOARDING_MANIFEST = MANIFEST.with_name('mcp-onboarding_mcp-capabilities.json')
ONBOARDING_DISPATCH = {
    'mcp-managed-file-profile': 'ouf.managed-source.file.profile',
    'mcp-source-revision-read': 'ouf.onboarding.revision.read',
    'mcp-permissions-read': 'authorization.permissions.read',
    'mcp-permissions-propose': 'authorization.permissions.propose',
    'mcp-permissions-status': 'authorization.proposal.read',
}
UPLOAD_ID = 'mcp-managed-file-upload'
POLICY_BUNDLE_ID = 'mcp-authorization-policy-bundle-read'
SEARCH_SCOPE = 'ouf.semantic.search'
SEARCH_BATCH = SEARCH_SCOPE + '.batch'
SEARCH_BINDINGS = {
    'mcp-semantic-search': (SEARCH_SCOPE, '/semantic/search', 'search'),
    'mcp-semantic-search-batch': (SEARCH_BATCH, '/semantic/consultation/search-batch', 'search-batch'),
}
SEARCH_BATCH_CONTRACT = MANIFEST.with_name('semantic-search-batch-v1.json')
DISCOVERY_SCOPE = 'ouf.semantic.discovery'
DISCOVERY_MODES = ('request', 'status', 'candidates', 'adopt')
DISCOVERY_REVIEW_SCHEMAS = {
    DISCOVERY_SCOPE + ('' if mode == 'request' else '.' + mode): 'semantic-discovery-' + mode
    for mode in DISCOVERY_MODES
}
DISCOVERY_REVIEW_SCHEMAS['ouf.managed-source.onboarding.review.prepare'] = 'onboarding-review-prepare'
# Arguments that guide the MCP decision and never reach the owner.
MCP_LOCAL_CONTEXT = {'ouf.managed-source.onboarding.review.prepare': ('draftAssetRef', 'revisionAssetRef')}
PICKER_CAPABILITY = 'ouf.managed-source.file.upload'
PICKER_ISSUE = 'ouf.managed-source.file.handoff-issue'
PICKER_MANIFEST = MANIFEST.with_name('mcp-picker-capabilities.json')
PICKER_ROUTES = {
    'mcp-managed-file-handoff': (PICKER_CAPABILITY, 'handoffInputSchema', 'handoffId'),
    'mcp-managed-file-handoff-issue': (PICKER_ISSUE, 'inputSchema', 'commandKey'),
}
INVALID_TOOL_ARGUMENTS = 'INVALID_TOOL_ARGUMENTS'
NEXT_RESULT_HEADROOM_BYTES = 2048
EXECUTE_PATH = '/internal/capabilities/v1/execute'
THS_LINK_PATH_PREFIX = '/api/internal/v1/onboarding/ths-links/'
THS_LINKS = {
    'ingestion-run-recovery': {'sourceId': 'string', 'runId': 'string', 'expectedVersion': 'integer'},
    'semantic-review': {'challengeId': 'string'},
}
THS_LINK_ROUTE_KEYS = {f'mcp-{key}-link': key for key in THS_LINKS}
MAX_SAFE_INTEGER = 2**53 - 1


def ths_link_schema_matches(schema, fields):
    properties = schema.get('properties', {})
    return (schema.get('type') == 'object' and schema.get('additionalProperties') is False
            and properties.keys() == fields.keys() and set(schema.get('required', [])) == fields.keys()
            and all(properties[name].get('type') == kind
                    and (kind != 'integer' or
                         0 <= properties[name].get('minimum', -1)
                         <= properties[name].get('maximum', MAX_SAFE_INTEGER + 1) <= MAX_SAFE_INTEGER)
                    for name, kind in fields.items()))


def manifest_execute_uri(binding_ref):
    """Resolve the canonical dispatch URI of a logical capability binding."""
    prefix = 'capability://'
    if not binding_ref.startswith(prefix):
        raise ValueError('expected a logical MCP capability binding')
    name = binding_ref.removeprefix(prefix)
    if not re.fullmatch(r'[a-z0-9][a-z0-9._-]*', name):
        raise ValueError('invalid MCP capability binding name')
    return f'{EXECUTE_PATH}/{name}'


BATCH_V2 = 'ouf.semantic.published-batch.v2'


# The only table of the readers that can prove a CSV column: contract -> reader -> type and counters bounded by
# validCount. Schemas, listener and Lua guards derive from it. A practice names its contract, so v1 never changes.
_READERS_V1 = {
    'INTEGER_V1': {'type': 'INTEGER', 'counters': ['leadingZeroCount', 'outsideIntCount', 'overLimitCount']},
    'DATE_ISO_V1': {'type': 'DATE', 'counters': []},
}
_READERS_V2 = {
    **_READERS_V1,
    'DATE_DMY_V1': {'type': 'DATE', 'counters': ['ambiguousCount']},
    'DATE_DMY_DASH_V1': {'type': 'DATE', 'counters': ['ambiguousCount']},
}
READER_PROOFS = {
    'ouf.csv-reader-proofs.v1': _READERS_V1,
    'ouf.csv-reader-proofs.v2': _READERS_V2,
    'ouf.csv-reader-proofs.v3': _READERS_V2,
}
# The contracts whose columns also declare `partial`: a few cells are unreadable and stay empty. Onboarding decides it
# and Semantic counts it again. The Gateway checks only that the field is there, and never in the other contracts.
PARTIAL_PROOFS = ['ouf.csv-reader-proofs.v3']
# A practice or a search that names no contract is v1.
READER_PROOFS_DEFAULT = 'ouf.csv-reader-proofs.v1'
READER_TYPES = {name: reader['type'] for readers in READER_PROOFS.values() for name, reader in readers.items()}


def column_contract():
    from hashlib import sha256
    from tools.csv_chat import column_projection
    from tools.shared_contracts import expected
    path = SEARCH_BATCH_CONTRACT.with_name('semantic-search-batch-v2.json')
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    if sha256(raw).hexdigest() != expected(path):
        raise ValueError('MCP column contract drift')
    return column_projection(json.loads(raw), proposal_arguments())


def proposal_arguments():
    path = MANIFEST.parents[1] / 'schemas/mcp-gateway-semantic-proposals-v1.json'
    return json.loads(path.read_bytes())['oneOf'][0]['properties']['Arguments']


def reader_transports():
    """The closed transport schema of every proof contract, without its dialect."""
    schemas = {}
    for contract in READER_PROOFS:
        schema = json.loads((MANIFEST.parent / contract / 'transport.schema.json').read_bytes())
        del schema['$schema']
        schemas[contract] = schema
    return schemas


def search_batch_contract(*, csv, column_meaning=False):
    batch = json.loads(SEARCH_BATCH_CONTRACT.read_bytes())
    if not csv:
        del batch['inputSchema']['properties']['publicationSetId']
    if column_meaning:
        if not csv:
            raise ValueError('column meaning requires CSV')
        batch['inputSchema'] = {'oneOf': [batch['inputSchema'], column_contract()['inputSchema']]}
    return batch


def install_csv_policy(single):
    """Onboarding InstallCsvPolicy / CsvPolicyEntry. The original change cannot recurse."""
    service = {'type': 'object', 'required': ['servicePrincipalId'], 'properties': {
        'servicePrincipalId': {'type': 'string', 'minLength': 1},
        'constraints': {'properties': {'externalRoleRef': {'type': 'null'}}},
    }}
    entry = {'allOf': [single, {'oneOf': [
        {'properties': {'operation': {'const': 'REPLACE_ROLES'}}},
        {'required': ['grant'], 'properties': {'operation': {'const': 'UPSERT'}, 'grant': service}},
    ]}]}
    return {'type': 'object', 'additionalProperties': False, 'required': ['operation', 'reason', 'entries'],
            'properties': {'operation': {'const': 'INSTALL_CSV_POLICY'},
                           'reason': {'type': 'string', 'minLength': 1, 'maxLength': 1000},
                           'entries': {'type': 'array', 'minItems': 1, 'maxItems': 32,
                                       'uniqueItems': True, 'items': entry}}}


def permission_change_schema(schema):
    """D-244 applies to grants and role assignments in every closed proposal branch."""
    change = copy.deepcopy(schema)
    for branch in [change, *change['oneOf']]:
        fields = branch['properties']
        assignment = fields['roleCatalogue']['properties']['assignments']['items']
        for item in [fields['grant'], assignment, *assignment['oneOf']]:
            properties = item['properties']
            end = properties['validUntil']
            if end != {'type': 'string', 'format': 'date-time'}:
                raise ValueError('unexpected pinned permission validity schema')
            # The trusted HUMAN CSV guard also consumes this schema before envelope_refs.
            properties['validUntil'] = {'oneOf': [
                {**end, 'pattern': DATE_TIME_WIRE_PATTERN},
                {'const': 'UNTIL_REVOKED'},
            ]}
    return change


def opaque_cursor(limit):
    return {'type': 'string', 'minLength': 1, 'maxLength': limit,
            'pattern': r'^[^\x00-\x1f\x7f]+(?![\s\S])'}


def related_arguments(schema, *, csv):
    # The receipt binds the entire query, including any continuation.
    ordinary = copy.deepcopy(schema)
    ordinary['properties']['continuation'] = {
        'type': 'string', 'minLength': 1, 'maxLength': 256, 'pattern': r'^[A-Za-z0-9_-]+(?![\s\S])'}
    if not csv:
        return ordinary
    # Reuse the four selectors of the published CSV receipt, without its limit.
    path = MANIFEST.parents[1] / 'schemas/mcp-gateway-object-search-dispatch-v1.json'
    publication = json.loads(path.read_bytes())['properties']['Arguments']['oneOf'][1]
    publication['required'].remove('limit')
    del publication['properties']['limit']
    for field in publication['properties'].values():
        field['pattern'] = field['pattern'].removesuffix('$') + r'(?![\s\S])'
    return {'oneOf': [ordinary, publication]}


def owner_request_schema(capability, schema):
    """Project the 34901b0 additions onto the installed owner contracts.

    Keep the historical snapshots intact. Use Draft 7 clauses for dependencies
    because APISIX does not enforce dependentRequired.
    """
    if capability == 'authorization.permissions.propose':
        single = {'$ref': '#/$defs/singleChange'}
        return {'$defs': {'singleChange': permission_change_schema(schema)},
                'oneOf': [single, install_csv_policy(single)]}
    if capability == 'ouf.operations.incidents':
        result = copy.deepcopy(schema)
        for branch in [result, *result['oneOf']]:
            if 'cursor' in branch.get('properties', {}):
                branch['properties']['cursor'] = opaque_cursor(256)
        return result
    if capability == 'urban.object.related_search':
        return related_arguments(schema, csv=True)
    if capability in (DISCOVERY_SCOPE + '.candidates', 'ouf.source.analysis.read'):
        limit = 1024 if capability == 'ouf.source.analysis.read' else 256
        return {**schema, 'properties': {**schema['properties'], 'cursor': opaque_cursor(limit)}}
    if capability not in (DISCOVERY_SCOPE, 'ouf.ingestion.status', 'urban.object.search'):
        return schema
    fields = schema['properties'].copy()
    result = {**schema, 'properties': fields}
    if capability == DISCOVERY_SCOPE:
        # SemanticDiscoveryProvider.Context limits rowClass and each sample.
        fields.update(description={'type': 'string', 'maxLength': 500},
                      rowClass={'type': 'string', 'minLength': 1, 'maxLength': 512},
                      sampleValues={'type': 'array', 'maxItems': 8,
                                    'items': {'type': 'string', 'maxLength': 128}})
    elif capability == 'ouf.ingestion.status':
        # OperationalAwarenessApi.Query only supports time zero by publicationId.
        fields['publicationId'] = {
            'type': 'string', 'format': 'uuid', 'maxLength': 36,
            'pattern': '^(?!00000000-0000-0000-0000-000000000000$)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$',
        }
        result['anyOf'] = [{'not': {'required': ['publicationId']}},
                           {'required': ['sourceId'], 'not': {'required': ['limit']}}]
    else:
        fields['cursor'] = opaque_cursor(128)
        reference = {'type': 'string', 'minLength': 1, 'maxLength': 128}
        fields['publicationRef'] = {
            **reference, 'pattern': r'^[A-Za-z0-9][A-Za-z0-9_.:-]*:[A-Za-z0-9][A-Za-z0-9_.-]*:sha256:[0-9a-f]{64}(?![\s\S])',
        }
        fields['practiceRef'] = {**reference, 'pattern': r'^[A-Za-z0-9][A-Za-z0-9_.:-]*(?![\s\S])'}
        result['anyOf'] = [{'required': ['publicationRef', 'practiceRef']},
                           {'not': {'anyOf': [{'required': ['publicationRef']}, {'required': ['practiceRef']}]}}]
    return result


@cache
def capability_contracts():
    rows = json.loads(MANIFEST.read_bytes())['capabilities']
    by_id = {row['capabilityId']: row for row in rows}
    if len(by_id) != len(rows):
        raise ValueError('duplicate capability ID in MCP manifest')
    subset = json.loads(DISCOVERY_REVIEW_MANIFEST.read_bytes())
    updated = {row['capabilityId']: row for row in subset}
    if len(updated) != len(subset) or updated.keys() != DISCOVERY_REVIEW_SCHEMAS.keys():
        raise ValueError('expected the five distinct discovery and review MCP declarations')
    # 59f supplies the historical proposal and the optional MCP-local context.
    # The extraction-unit snapshot adds one selector and a tagged proposal.
    review = 'ouf.managed-source.onboarding.review.prepare'
    unit_schema = by_id[review]['inputSchema']
    schema = updated[review]['inputSchema']
    fields = schema['properties']
    legacy = fields['executionProposal']
    _, managed = unit_schema['properties']['executionProposal']['oneOf']
    managed['properties']['limits'] = legacy['properties']['limits']
    managed['required'].remove('limits')
    fields['executionProposal'] = {'oneOf': [legacy, managed]}
    fields['unitProfileRef'] = unit_schema['properties']['unitProfileRef']
    schema['$defs'] = unit_schema['$defs']
    schema['allOf'] = unit_schema['allOf']
    by_id.update(updated)
    rows = json.loads(ONBOARDING_MANIFEST.read_bytes())['capabilities']
    onboard = {row['capabilityId']: row for row in rows}
    if len(rows) != len(onboard) or onboard.keys() != set(ONBOARDING_DISPATCH.values()) | {PICKER_CAPABILITY}:
        raise ValueError('expected six distinct Onboarding MCP declarations')
    # Keep the R-050 declarations and extend only their extraction-unit inputs.
    profile = ONBOARDING_DISPATCH['mcp-managed-file-profile']
    for cap, field in ((profile, 'readOptions'), (PICKER_CAPABILITY, 'file')):
        unit_schema = by_id[cap]['inputSchema']
        schema = onboard[cap]['inputSchema']
        schema['properties'][field] = unit_schema['properties'][field]
        schema['$defs'] = unit_schema['$defs']
    by_id.update(onboard)
    by_id.update(semantic_mcp.declarations())
    batch_rows = json.loads(REVIEW_BATCH_MANIFEST.read_bytes())
    batch_updates = {row['capabilityId']: row for row in batch_rows}
    if len(batch_rows) != len(batch_updates) or batch_updates.keys() != REVIEW_BATCH_CAPABILITIES:
        raise ValueError('expected the two distinct semantic review batch MCP declarations')
    by_id.update(batch_updates)
    if SEARCH_BATCH not in by_id:
        batch = search_batch_contract(csv=False)
        if batch['capabilityId'] != SEARCH_BATCH or batch['provenance']['kind'] != 'contract-derived':
            raise ValueError('invalid provisional semantic batch declaration')
        by_id[SEARCH_BATCH] = batch
    for capability, contract in by_id.items():
        contract['inputSchema'] = owner_request_schema(capability, contract['inputSchema'])
    return by_id


def dispatch_input_schema(capability, schema, *, verified_meaning_terms=False, csv_external_discovery_v2=False):
    """The MCP kernel consumes optional local context before dispatch for these tools.

    analysisId accompanies search, discovery, review and Semantic MCP commands. The draft and
    revision asset references guide the MCP decision for review.prepare and are
    removed from the owner command (MCP orchestration, withoutDraftContext).
    commandKey of source.file.profile stays MCP context (kernel removes it before dispatch).
    """
    if capability == 'ouf.semantic.propose':
        # The MCP delivery is pinned unchanged. Project only D-219, checking
        # that removing the added clauses recovers the delivered schema.
        from copy import deepcopy
        projected = proposal_arguments()
        baseline = deepcopy(projected)
        del baseline['allOf']
        fields = baseline['properties']['definition']['anyOf'][1]['properties']
        del fields['unit'], fields['notation']
        if baseline != envelope_refs(schema):
            raise ValueError('semantic proposal snapshot drift')
        proposal = deepcopy(schema)
        proposal['allOf'] = projected['allOf']
        for field in ('unit', 'notation'):
            proposal['properties']['definition']['anyOf'][1]['properties'][field] = (
                projected['properties']['definition']['anyOf'][1]['properties'][field])
        return proposal
    local = set()
    if (capability == SEARCH_SCOPE or capability in DISCOVERY_REVIEW_SCHEMAS
            or capability in semantic_mcp.CAPABILITIES.values() or capability in REVIEW_BATCH_CAPABILITIES):
        local.add('analysisId')
    if capability == 'ouf.managed-source.file.profile':
        local.add('commandKey')
    local.update(MCP_LOCAL_CONTEXT.get(capability, ()))
    preview = capability == 'ouf.managed-source.preview'
    if not local and not preview:
        return schema
    # Check required independently of properties, including in each alternative.
    for field in sorted(local):
        if field in schema.get('required', []):
            raise ValueError(f'{capability}: {field} must remain optional MCP context')
    projected = schema.copy()
    if 'properties' in schema:
        properties = {k: v for k, v in schema['properties'].items() if k not in local}
        if preview and properties.get('view', {}).get('const') == 'GEOMETRY':
            # APISIX may apply defaults while testing a nonmatching oneOf branch.
            # Leave the geometry sample default to the preview owner.
            properties['limit'] = {k: v for k, v in properties['limit'].items() if k != 'default'}
        if capability in REVIEW_BATCH_CAPABILITIES:
            # PCRE's $ also matches before a final LF. Bind hashes to their exact
            # width and require absolute end-of-string for variable-length keys.
            for name in ('reviewContextRef', 'expectedVersion'):
                if name in properties:
                    properties[name] = {**properties[name], 'maxLength': 64}
            key = properties.get('commandKey', {})
            if key.get('pattern', '').endswith('$'):
                properties['commandKey'] = {**key, 'pattern': key['pattern'][:-1] + r'(?![\s\S])'}
        projected['properties'] = properties
    if 'oneOf' in schema:
        projected['oneOf'] = [dispatch_input_schema(capability, branch) for branch in schema['oneOf']]
    if verified_meaning_terms and capability == DISCOVERY_SCOPE:
        from tools.analysis_batch_meaning import discovery_arguments
        return discovery_arguments(projected, v2=csv_external_discovery_v2)
    return projected


def picker_contract(route_id):
    capability, schema_key, field = PICKER_ROUTES[route_id]
    rows = json.loads(PICKER_MANIFEST.read_bytes())
    matches = [row for row in rows if row['capabilityId'] == capability]
    if len(matches) != 1 or schema_key not in matches[0]:
        raise ValueError(f'{route_id}: missing or ambiguous MCP declaration {capability}.{schema_key}; '
                         'synchronize the task-50n2 picker manifest')
    contract, = matches
    if (contract.get('publicationState') != 'ACTIVE' or contract.get('owner') != 'onboarding'
            or contract.get('operationClass') != 'COMMAND'
            or contract.get('requiredAuthorizationCapability') != PICKER_CAPABILITY
            or contract.get('gatewayBindingRef') != 'capability://' + capability
            or (capability == PICKER_ISSUE and contract.get('allowedActors') != ['HUMAN'])
            or contract.get('toolEligible') is not (capability == PICKER_CAPABILITY)):
        raise ValueError(f'{route_id}: inconsistent MCP contract for {capability}')
    schema = contract[schema_key]
    if (schema.get('type') != 'object' or schema.get('additionalProperties') is not False
            or schema.get('required') != [field] or set(schema.get('properties', {})) != {field}
            or schema['properties'][field].get('type') != 'string'
            or schema['properties'][field].get('format') != 'uuid'):
        raise ValueError(f'{route_id}: expected closed MCP dispatch schema with UUID {field}')
    return contract


def result_ceiling(capability, current):
    contract = capability_contracts().get(capability)
    if contract is None:
        return current
    limits = contract.get('operationalLimits', {})
    budget = max(limits.get('maxResultBytes', 0),
                 contract['baseCostEnvelope']['hardMaxResultBytes'])
    return max(current, budget + NEXT_RESULT_HEADROOM_BYTES)


def bound_capability(schema):
    field = schema['properties']['CapabilityID']
    if 'const' in field:
        return field['const']
    capability, = field['enum']
    return capability


# APISIX matches in PCRE byte mode. Expand classes above ASCII into
# alternatives that each match one complete UTF-8 character.
VALUE_MAP_SPACE_CLASS = '[\t-\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]'
VALUE_MAP_SPACE_ALTERNATIVES = r'(?:[\x09-\x0D ]|' + '|'.join(
    '\u0085\u00a0\u1680' + ''.join(chr(code) for code in range(0x2000, 0x200B))
    + '\u2028\u2029\u202f\u205f\u3000'
) + ')'
VALUE_MAP_CONTROL_CLASS = r'[\x00-\x1F\x7F-\x9F]'
VALUE_MAP_CONTROL_ALTERNATIVES = r'(?:[\x00-\x1F\x7F]|' + '|'.join(
    chr(code) for code in range(0x80, 0xA0)
) + ')'


# Assert the RFC 3339 wire form even when a validator treats format as annotation.
UUID_WIRE_PATTERN = (
    r'^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}(?![\s\S])'
)
DATE_TIME_WIRE_PATTERN = (
    r'^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[Tt]'
    r'([01][0-9]|2[0-3]):[0-5][0-9]:([0-5][0-9]|60)(\.[0-9]+)?'
    r'([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$'
)


def envelope_refs(node):
    """The root seen by APISIX is the HTTP envelope, one level above Arguments."""
    if isinstance(node, list):
        return [envelope_refs(child) for child in node]
    if isinstance(node, dict):
        if '$ref' in node:
            ref = node['$ref']
            if not ref.startswith('#/'):
                raise ValueError('expected a local MCP schema reference')
            projected = {'$ref': '#/properties/Arguments/' + ref[2:]}
            siblings = {key: value for key, value in node.items() if key != '$ref'}
            if not siblings:
                return projected
            # Draft 7 validators ignore siblings of $ref.
            result = envelope_refs(siblings)
            if ref == '#/$defs/valueMapIri' and set(siblings) == {'maxLength'}:
                result['type'] = 'string'
            result.setdefault('allOf', []).append(projected)
            return result
        result = {key: envelope_refs(value) for key, value in node.items()}
        if result.get('format') == 'date-time' and 'pattern' not in result:
            result['pattern'] = DATE_TIME_WIRE_PATTERN
        if result.get('format') == 'uuid' and 'pattern' not in result:
            result['pattern'] = UUID_WIRE_PATTERN
        if isinstance(result.get('pattern'), str):
            result['pattern'] = (result['pattern']
                                 .replace(VALUE_MAP_SPACE_CLASS, VALUE_MAP_SPACE_ALTERNATIVES)
                                 .replace(VALUE_MAP_CONTROL_CLASS, VALUE_MAP_CONTROL_ALTERNATIVES))
        # The installation's Lua validator handles boolean propertyNames only.
        # Express MCP's closed name lists using its supported object keywords.
        if 'propertyNames' in result and set(result['propertyNames']) != {'pattern'}:
            names = result.pop('propertyNames')
            properties = result.get('properties', {})
            if (set(names) != {'enum'} or set(properties) - set(names['enum'])
                    or 'patternProperties' in result
                    or result.get('additionalProperties', True) is not True):
                raise ValueError('unsupported propertyNames projection')
            result['properties'] = {key: properties.get(key, {}) for key in names['enum']}
            result['additionalProperties'] = False
        # APISIX's Lua validator reads an empty `required` table as "the object
        # must be empty". An empty `required` constrains nothing, so dropping it
        # is exact. A property named `required` maps to a schema, never to [].
        if result.get('required') == []:
            del result['required']
        return result
    return node

