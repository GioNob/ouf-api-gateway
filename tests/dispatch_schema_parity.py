"""Every JSON dispatch route, its pinned MCP contract and a differential corpus.

Shared by the offline dialect test and by the gate that runs the corpus through
the Lua validator of the APISIX image used in production.
"""
import copy
import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from tests.release_bundle_fixture import ci_profile, load_release_routes
from tests.extraction_unit_cases import unit_cases
from tests.test_geopackage_gateway import spatial_review_cases
from tools.release_family_read_operations_mcp import ROUTES as READ_IDS, arguments as read_arguments
from tests.schema_corpus import corpus
from tests.test_dispatch_schema_contract import (
    dispatch_body, dispatch_profiles, semantic_candidate_cases, semantic_review_batch_cases,
)
from tests.test_execute_delegation import runtime
from tests.test_onboarding_review import request as review_request
from tests.test_permission_role_contract import cases as permission_cases
from tools.gateway_release_bundle import generate
from tools.release_family_semantic_mcp import declarations as semantic_declarations
from tools.materialize_object_search import materialize as object_search
from tools.materialize_permission_proposals import materialize as permission_proposals
from tools.mcp_dispatch_contract import (
    DATE_TIME_WIRE_PATTERN, INVALID_TOOL_ARGUMENTS, MANIFEST, PICKER_ROUTES, UUID_WIRE_PATTERN,
    bound_capability, capability_contracts, dispatch_input_schema, envelope_refs, picker_contract,
)

ROOT = Path(__file__).resolve().parents[1]
# The MCP manifest of the release in service when this Gateway is released
# (D-086 train: the Gateway goes first, the MCP follows). Its requests must
# keep passing until the MCP is replaced.
PREDECESSOR_MANIFEST = ROOT / 'contracts/mcp-capabilities-predecessor.json'
PREDECESSOR_COMMIT = '8859406ad5f05ae030161431763ba7b47698c9eb'
PREDECESSOR_SHA256 = '03cadcb7747e60b0a4ede3d63dedfec620037216ce623c8cc52548aba8e3a1fa'
VALUE_TYPE_FIXTURES = {
    'ouf.semantic.propose': 'semantic.propose',
    'ouf.managed-source.onboarding.create': 'source.onboarding.create',
    'ouf.onboarding.revision.prepare': 'source.onboarding.revision.prepare',
}
# The managed-file create contract accepted by the Gateway in service.
PREDECESSOR_CREATE = {
    'assetId': '00000000-0000-4000-8000-000000000001', 'profileId': '00000000-0000-4000-8000-000000000002',
    'sourceId': 'cinema', 'name': 'Cinema', 'owner': 'Comune', 'targetClassIri': 'https://example.org/Cinema',
    'semanticRefs': ['core@1'], 'sourceObjectKeyFields': [],
    'fields': [{'fieldName': 'cinema', 'extractionDecision': 'INCLUDE', 'dataAccessLabel': 'OPEN',
                'targetPropertyIri': 'https://example.org/name'}],
}


def dispatch_routes(tmp_dir):
    """Unique JSON dispatch routes with request validation, keyed by URI."""
    routes = []
    routes += object_search(runtime(), '$ENV://OIDC_SECRET', 'DELEGATION_KEY', 'OWNER_KEY', 'UDP_KEY')['routes']
    routes += permission_proposals(runtime(), '$ENV://OIDC_SECRET', 'DELEGATION_KEY', 'OWNER_KEY')['routes']
    compiled, profiles = dispatch_profiles()
    routes += profiles + compiled['routes']
    commit, workflow = '1' * 40, '.github/workflows/ci.yml'
    generate(tmp_dir, commit, workflow, '50')
    profile = ci_profile({'installationId': 'fixture', 'revision': 1, **_install()}, 18080)
    # Where a legacy materializer and the release share a URI, exercise the released schema.
    routes = load_release_routes(tmp_dir, commit, workflow, '50', profile) + routes
    unique = {}
    for route in routes:
        validation = route.get('plugins', {}).get('request-validation')
        if not validation or 'CapabilityID' not in validation['body_schema'].get('properties', {}):
            continue
        unique.setdefault(route['uri'], route)
    return unique


def _install():
    from tests.test_value_type_schemas import INSTALL
    return INSTALL


def fixtures(capability):
    extra = []
    if capability in VALUE_TYPE_FIXTURES:
        path = ROOT / 'tests/fixtures/value-types' / (VALUE_TYPE_FIXTURES[capability] + '.json')
        extra.append(json.loads(path.read_bytes())['Arguments'])
    if capability == 'ouf.managed-source.onboarding.create':
        extra.append(PREDECESSOR_CREATE)
    for cap, arguments, _ in permission_cases():
        if cap == capability:
            extra.append(arguments)
    if capability == 'ouf.managed-source.onboarding.read':
        args = review_request('review-read')['Arguments']
        extra += [args, {'sourceId': args['sourceId'], 'view': 'LATEST'}]
    if capability == 'ouf.semantic.discovery.candidates':
        accepted, rejected = semantic_candidate_cases()
        extra += accepted + rejected
    return extra


# The Gateway boundary asserts formats: APISIX's Lua validator checks uuid,
# date, date-time and uri with its own expressions, and envelope_refs adds the
# RFC 3339 and UUID wire patterns. The reference verdict asserts the same
# forms (ASCII classes, as PCRE without UCP). APISIX rejects the RFC 3339 leap
# second ":60"; no MCP producer emits it. iri stays an annotation in both.
ASCII_SPACE = re.escape(''.join(map(chr, (32, 9, 10, 11, 12, 13))))
WIRE_FORMAT_PATTERNS = {
    'uuid': UUID_WIRE_PATTERN,
    'date': r'^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$',
    'date-time': (r'^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:'
                  r'[0-5][0-9](\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$'),
    'uri': r'^[A-Za-z][A-Za-z0-9+.-]*:[^' + ASCII_SPACE + r']*$',
}
WIRE_FORMATS = FormatChecker([])


def _wire_check(pattern):
    return lambda value: not isinstance(value, str) or re.search(pattern, value) is not None


for _name, _pattern in WIRE_FORMAT_PATTERNS.items():
    WIRE_FORMATS.checks(_name)(_wire_check(_pattern))


def review_predecessor_schemas():
    """Versioned copies of the 16c5228 input schemas, before Gateway projection."""
    read, = (r for r in json.loads(MANIFEST.read_bytes())['capabilities']
             if r['capabilityId'] == 'ouf.semantic.proposal.read')
    approval = semantic_declarations()['ouf.semantic.approval.request']
    return {row['capabilityId']: row['inputSchema'] for row in (approval, read)}


def predecessor_arguments():
    """Arguments emitted at ead98dd. At that point only approval consumed analysisId."""
    arguments = review_predecessor_schemas()
    del arguments['ouf.semantic.approval.request']['properties']['analysisId']
    return {cap: envelope_refs(schema) for cap, schema in arguments.items()}


def predecessor_contracts():
    rows = json.loads(PREDECESSOR_MANIFEST.read_bytes())['capabilities']
    return {row['capabilityId']: row for row in rows}


def predecessor_schemas():
    return {cap: row['inputSchema'] for cap, row in predecessor_contracts().items()} | review_predecessor_schemas()


def cases(routes):
    """(uri, body, expected, kind): expected is the verdict of the pinned MCP schema."""
    contracts, previous = capability_contracts(), predecessor_schemas()
    units = dict(unit_cases())
    units['source.onboarding.review.prepare'].extend((arguments, valid) for _, arguments, valid in spatial_review_cases())
    review_batch = semantic_review_batch_cases()
    result = []
    for uri, route in sorted(routes.items()):
        schema = route['plugins']['request-validation']['body_schema']
        capability = bound_capability(schema)
        route_id = route['id']
        if route_id in READ_IDS:
            source = read_arguments(capability)
        elif route_id in PICKER_ROUTES:
            _, field, _ = PICKER_ROUTES[route_id]
            source = picker_contract(route_id)[field]
        elif capability in contracts:
            source = dispatch_input_schema(capability, contracts[capability]['inputSchema'])
        else:
            continue
        check = Draft202012Validator(source, format_checker=WIRE_FORMATS)
        for arguments in corpus(source, fixtures(capability)):
            result.append((uri, dispatch_body(schema, copy.deepcopy(arguments)), check.is_valid(arguments), 'current'))
        if capability in contracts and route_id not in PICKER_ROUTES:
            for arguments, verdict in units.get(contracts[capability].get('toolName'), []):
                assert check.is_valid(arguments) == verdict
                result.append((uri, dispatch_body(schema, arguments), verdict, 'current'))
        if capability in review_batch:
            assert route['plugins']['request-validation']['rejected_msg'] == INVALID_TOOL_ARGUMENTS
            accepted, rejected = review_batch[capability]
            for expected, arguments_list in ((True, accepted), (False, rejected)):
                for arguments in arguments_list:
                    assert check.is_valid(arguments) == expected, (capability, arguments)
                    result.append((uri, dispatch_body(schema, arguments), expected, 'current'))
        if route_id == 'mcp-managed-file-handoff':
            arguments = {'handoffId': '00000000-0000-4000-8000-000000000001'}
            result.append((uri, dispatch_body(schema, arguments), True, 'predecessor'))
        elif capability in previous:
            old = dispatch_input_schema(capability, previous[capability])
            if capability == 'urban.object.search':
                # Python $ accepts a final LF. The predecessor's wire alphabet does not.
                cursor = old['properties']['cursor']
                assert cursor['pattern'] == '^[A-Za-z0-9_-]+$'
                cursor['pattern'] = r'^[A-Za-z0-9_-]+(?![\s\S])'
                for value, valid in [('old_A-9', True), ('old_A-9\n', False), ('opaque+/=', True)]:
                    args = {'cursor': value, 'type': 'a', 'pageSize': 1}
                    result.append((uri, dispatch_body(schema, args), valid, 'current'))
            old_check = Draft202012Validator(old, format_checker=WIRE_FORMATS)
            for arguments in corpus(old, fixtures(capability)):
                if old_check.is_valid(arguments):
                    result.append((uri, dispatch_body(schema, copy.deepcopy(arguments)), True, 'predecessor'))
    return result
