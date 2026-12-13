"""Generate the D-081 APISIX release from public inputs. Run as a module."""
import argparse
import copy
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from ops.apisix.deploy_semantic_human import validate
from tools.apply_installation_projection import apply_projection
from tools.compile_config import compile_config
from tools.delegation_functions import INSTALLATION_LABELS
from tools.materialize_apisix_internal_m2m_routes import materialize_route as internal_m2m
from tools.r2b_limits import ROUTE_CLASSES
from tools.release_family_handoff_outcomes import outcome_resource
from tools.release_family_onboarding_mcp import family_routes as onboarding_mcp
from tools.release_family_onboarding_rest import materialize as onboarding_rest
from tools.release_family_module_api import module_api_routes
from tools.release_family_read_operations_mcp import materialize as read_operations
from tools.release_family_public_mcp import public_mcp_resources
from tools.release_family_row_model import (
    RAW_ID, bind_row_model_raw, exchange_resources, periodic_resources, periodic_scope_guard, row_model_resources,
)
from tools.release_family_ths_pages import materialize as ths_pages
from tools.materialize_managed_file_mcp import materialize as managed_file
from tools.materialize_onboarding_review import RECOVERY_PAGE_ID, RUN_ROUTES, materialize as onboarding_review
from tools.materialize_semantic_discovery import materialize_governed as discovery_routes
from tools.materialize_semantic_read import materialize_governed as search_routes
from tools.materialize_semantic_proposals import add_to_existing as semantic_proposals
from tools.materialize_source_revision import materialize as revision_prepare
from tools.materialize_resolution_ths import UDP, materialize as resolution
from tools.materialize_semantic_human_runtime import materialize
from tools.release_family_ths_owner_api import owner_routes, recovery_resources
from tools.release_family_source_api import (
    FETCH_ID, conversation_resources, extend_revision_prepare, resources as source_api_resources,
)
from tools.apisix_request_schema import verify_dispatch_arguments
from tools import release_family_semantic_mcp as semantic_mcp
from tools.mcp_dispatch_contract import SEARCH_BINDINGS, THS_LINK_ROUTE_KEYS

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_SCHEMA = 'ouf.gateway-release-bundle.v3'
MANIFEST_SCHEMA = 'ouf.gateway-release-manifest.v3'
SOURCE_REPOSITORY = 'GioNob/ouf-api-gateway'
RETIRED_ROUTES_PATH = ROOT / 'ouf-config/release/retired-routes.json'
MATCH_FIELDS = {'uri', 'uris', 'methods', 'host', 'hosts', 'vars', 'remote_addrs',
                'priority', 'filter_func', 'status', 'labels'}
RESOURCE_KINDS = ('upstreams', 'services', 'plugin_configs', 'plugin_metadata', 'global_rules', 'routes')
RESOURCE_ID = re.compile(r'[A-Za-z0-9._-]{1,64}')
PLACEHOLDER_NAME = re.compile(r'[A-Za-z][A-Za-z0-9_.-]{0,127}')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('utf-8')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def installation(name):
    return {'$installation': name}


def placeholder_names(value):
    if isinstance(value, dict):
        if '$installation' in value:
            name = value['$installation']
            if set(value) != {'$installation'} or not isinstance(name, str) or not PLACEHOLDER_NAME.fullmatch(name):
                raise ValueError('invalid installation placeholder')
            yield name
        else:
            for child in value.values():
                yield from placeholder_names(child)
    elif isinstance(value, list):
        for child in value:
            yield from placeholder_names(child)


def placeholder_type(name):
    if (name.startswith('services.ports.') or name == 'gateway.sourceApi.readTimeoutSeconds' or
            name.startswith('gateway.rateLimits.') and name.endswith(('.count', '.timeWindowSeconds'))):
        return 'integer'
    # References and environment bindings for signing keys are sensitive too.
    if 'Secret' in name or 'Key' in name:
        return 'secret'
    if name.endswith('Url'):
        return 'url'
    return 'string'


def release_resources(*, include_analysis_batch_start=False, include_row_model=False):
    # Exercise the same D-058 projection and materializer guards as a private
    # installation. These build-only inputs must never be distributed.
    clients = {key: 'bundle-input-' + key for key in ('mcpServer', 'semantic', 'ingestion', 'udp', 'onboarding', 'sourceOnboarding')}
    projection = {
        'installationId': 'bundle-input-installation', 'revision': 'bundle-input-revision',
        'checksum': 'bundle-input-checksum', 'iam': {'workloadClients': clients},
        'mcp': {'environment': {'MCP_OIDC_CLIENT_ID': clients['mcpServer']}},
        'gateway': {'issuerUrl': 'https://bundle-input-issuer.invalid',
                    'publicApiBaseUrl': 'https://bundle-input-api.invalid',
                    'requiredAudience': 'bundle-input-audience', 'managedUploadMediaTypes': 'text/csv'},
    }
    runtime = apply_projection(compile_config(ROOT / 'ouf-config'), projection)
    secret_ref = '$ENV://BUNDLE_INPUT_OIDC'
    routes = validate(materialize(runtime, secret_ref))
    terms, = (r for r in routes if r['id'] == 'semantic-human-terms')
    resources = [route_resource(terms, 'ouf-semantic-registry')]
    bindings = {route['id']: route for route in runtime['routes']}
    for route_id in ROUTE_CLASSES:
        binding = bindings[route_id]
        route = internal_m2m(binding, runtime['x-ouf-installation'], secret_ref, release_template=True)
        for role in ('ingestion', 'udp'):
            label = f'ouf-{role}-workload'
            if label in route['labels']:
                route['labels'][label] = installation(f'iam.workloadClients.{role}')
        route['plugins']['openid-connect']['claim_validator']['issuer'] = {
            'valid_issuers': [installation('gateway.issuerUrl')]}
        resources.append(route_resource(route, binding['x-ouf-backend-binding']['service']))
    for route in resolution(runtime, secret_ref):
        service = 'ouf-onboarding' if route['id'] == 'trusted-human-resolution-review' else UDP
        resources.append(route_resource(route, service))
    delegation = 'BUNDLE_INPUT_DELEGATION'
    onboarding = 'BUNDLE_INPUT_ONBOARDING'
    managed = managed_file(runtime, secret_ref, delegation, onboarding, use_route_labels=True)
    reviewed = onboarding_review(managed, runtime, delegation, onboarding, use_route_labels=True)
    for route in ths_pages(reviewed, runtime, bindings, secret_ref):
        resources.append(route_resource(route, 'ouf-onboarding', optional_labels='uris' in route))
    for route in onboarding_rest(bindings, runtime['x-ouf-installation'], secret_ref):
        resources.append(route_resource(route, 'ouf-onboarding'))
    for route, service in owner_routes(runtime, secret_ref, routes, reviewed['routes']):
        resources.append(route_resource(route, service))
    resources.extend(recovery_resources(installation))
    for route, service in module_api_routes(runtime, bindings, routes, reviewed['routes'], clients, secret_ref, installation):
        resources.append(route_resource(route, service))
    for route in reviewed['routes']:
        if route['id'] == RECOVERY_PAGE_ID:
            resources.append(route_resource(route, 'ouf-onboarding'))
        elif route['id'] in RUN_ROUTES:
            resources.append(route_resource(route, 'ouf-ingestion-runtime'))
    revisions = revision_prepare(reviewed, runtime, delegation, onboarding, use_route_labels=True)
    mediated = semantic_proposals(revisions, runtime, delegation, 'BUNDLE_INPUT_SEMANTIC', use_route_labels=True)
    discovery = discovery_routes(mediated, runtime, delegation, 'BUNDLE_INPUT_DISCOVERY', 'BUNDLE_INPUT_SEMANTIC')
    mediated['routes'].extend(discovery)
    mediated['routes'].extend(search_routes(mediated, runtime, delegation, 'BUNDLE_INPUT_READ'))
    semantic_mcp.materialize(mediated, runtime, delegation, 'BUNDLE_INPUT_READ')
    dispatch_bindings = {
        **semantic_mcp.DISPATCH_BINDINGS,
        **{key: ('ouf-semantic-registry', 'gateway.semanticReadOwnerKeyEnv') for key in SEARCH_BINDINGS},
        'mcp-semantic-discovery-request': ('ouf-semantic-registry', 'gateway.semanticDiscoveryOwnerKeyEnv'),
        'mcp-semantic-discovery-status': ('ouf-semantic-registry', 'gateway.semanticDiscoveryOwnerKeyEnv'),
        'mcp-semantic-discovery-candidates': ('ouf-semantic-registry', 'gateway.semanticDiscoveryOwnerKeyEnv'),
        'mcp-semantic-discovery-adopt': ('ouf-semantic-registry', 'gateway.semanticProposalOwnerKeyEnv'),
        'mcp-managed-file-review-prepare': ('ouf-onboarding', 'gateway.sourceRevisionOwnerKeyEnv'),
        'semantic-proposal-create': ('ouf-semantic-registry', 'gateway.semanticProposalOwnerKeyEnv'),
        'semantic-proposal-read': ('ouf-semantic-registry', 'gateway.semanticProposalOwnerKeyEnv'),
        'mcp-managed-file-create': ('ouf-onboarding', 'gateway.sourceRevisionOwnerKeyEnv'),
        'mcp-managed-file-handoff': ('ouf-onboarding', 'gateway.sourceRevisionOwnerKeyEnv'),
        'mcp-managed-file-handoff-issue': ('ouf-onboarding', 'gateway.sourceRevisionOwnerKeyEnv'),
        'mcp-managed-file-preview': ('ouf-onboarding', 'gateway.sourceRevisionOwnerKeyEnv'),
        'mcp-managed-file-review-read': ('ouf-onboarding', 'gateway.sourceRevisionOwnerKeyEnv'),
        'mcp-source-revision-prepare': ('ouf-onboarding', 'gateway.sourceRevisionOwnerKeyEnv'),
    }
    dispatch_bindings.update({route['id']: ('ouf-onboarding', 'gateway.sourceRevisionOwnerKeyEnv')
                              for route in mediated['routes'] if route['id'] in THS_LINK_ROUTE_KEYS})
    for route_id, (service, owner_env) in dispatch_bindings.items():
        route, = (r for r in mediated['routes'] if r.get('id') == route_id)
        # A full HTTPS issuer contains ":" and cannot be stored in an APISIX label.
        # Bind OIDC and the delegated request check to the same projected issuer.
        route['plugins']['openid-connect']['claim_validator']['issuer'] = {
            'valid_issuers': [installation('gateway.issuerUrl')],
        }
        settings = {'AUDIENCE': 'gateway.requiredAudience',
                    'MCP_WORKLOAD': 'iam.workloadClients.mcpServer',
                    'DELEGATION_KEY_ENV': 'gateway.delegationKeyEnv', 'OWNER_KEY_ENV': owner_env}
        route['labels'].update({label: installation(settings[key]) for key, label in INSTALLATION_LABELS.items()})
        resources.append(route_resource(route, service))
    resources.extend(route_resource(route, 'ouf-onboarding') for route in
                     onboarding_mcp(runtime, managed, secret_ref, delegation, onboarding, installation))
    generic, = (r for r in managed['routes'] if r['id'] == 'mcp-generic-execution')
    resources.extend(read_operations(runtime, generic, route_resource, installation))
    resources.extend(public_mcp_resources(managed, runtime['x-ouf-installation'], installation, route_resource,
                                          include_analysis_batch_start=include_analysis_batch_start,
                                          include_row_model=include_row_model))
    return resources


def route_resource(route, service, *, optional_labels=False):
    route = copy.deepcopy(route)
    route_id = route.pop('id')
    nodes = route['upstream']['nodes']
    # Keep APISIX's weight and the binding checked by the materializer. Array
    # notation makes host and port separately substitutable JSON values.
    address, = nodes
    host, _, port = address.rpartition(':')
    if host != service or not port.isdigit():
        raise ValueError('unexpected materialized backend for ' + route_id)
    route['upstream']['nodes'] = [{'host': installation('services.bindings.' + service),
                                  'port': installation('services.ports.' + service), 'weight': nodes[address]}]
    if 'openid-connect' in route['plugins']:
        route['plugins']['openid-connect'].update(client_id=installation('gateway.requiredAudience'),
                                                  client_secret=installation('gateway.oidcClientSecretRef'),
                                                  discovery=installation('caddy.oidcDiscoveryUrl'))
    if not optional_labels or 'labels' in route:
        labels = route['labels']
        labels['ouf-installation'] = installation('installationId')
        if 'ouf-installation-revision' in labels:
            labels['ouf-installation-revision'] = installation('revision')
    return {'kind': 'routes', 'id': route_id, 'body': route}


def ordered_resources(resources):
    seen = set()
    for item in resources:
        kind, resource_id = item['kind'], item['id']
        if kind not in RESOURCE_KINDS:
            raise ValueError('unsupported release resource kind: ' + kind)
        if not isinstance(resource_id, str) or not RESOURCE_ID.fullmatch(resource_id):
            raise ValueError('invalid release resource ID')
        if (kind, resource_id) in seen:
            raise ValueError('duplicate release resource ID: ' + kind + '/' + resource_id)
        seen.add((kind, resource_id))
    return sorted(resources, key=lambda item: (RESOURCE_KINDS.index(item['kind']), item['id']))


def check_public_retirement_value(value, location):
    # Scan keys as well as values, including nested labels and literal vars.
    literal = json.dumps(value, ensure_ascii=False)
    dns = r'(?<![\w-])(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*(?![\w-]|\.[\w-])'
    ipv4 = r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])'
    if '//' in literal or re.search(dns, literal, re.IGNORECASE) or re.search(ipv4, literal):
        raise ValueError(f'{location}: installation URL, domain or IP is not public retirement metadata')
    for token in re.findall(r'[a-fA-F0-9:]+', literal):
        if token.count(':') >= 2:
            try:
                ipaddress.IPv6Address(token)
            except ValueError:
                continue
            raise ValueError(f'{location}: installation IPv6 address is not public retirement metadata')


def route_selector(body):
    uris = set(body.get('uris') or [])
    if body.get('uri'):
        uris.add(body['uri'])
    host_values = list(body.get('hosts') or [])
    if body.get('host'):
        host_values.append(body['host'])
    # A projected or wildcard host cannot prove two selectors disjoint.
    hosts = {host.lower() for host in host_values} if all(
        isinstance(host, str) and '*' not in host for host in host_values) else set()
    return uris, set(body.get('methods') or []), hosts


def selectors_overlap(left, right):
    uris, methods, hosts = left
    other_uris, other_methods, other_hosts = right
    if methods and other_methods and methods.isdisjoint(other_methods):
        return False
    if hosts and other_hosts and hosts.isdisjoint(other_hosts):
        return False
    # An APISIX trailing wildcard can cover the same request as a literal URI.
    return any(a == b or (a.endswith('*') and b.startswith(a[:-1])) or (b.endswith('*') and a.startswith(b[:-1]))
               for a in uris for b in other_uris)


def check_obsolete_route(match, resources, location):
    if not isinstance(match, dict) or set(match) != MATCH_FIELDS:
        raise ValueError(f'{location}: match must contain exactly {", ".join(sorted(MATCH_FIELDS))}')
    if any(placeholder_names(match)):
        raise ValueError(f'{location}: match must contain literal values, not installation placeholders')
    check_public_retirement_value(match, f'{location}.match')
    for field in ('uri', 'host', 'filter_func'):
        if match[field] is not None and not isinstance(match[field], str):
            raise ValueError(f'{location}: match.{field} must be a string or null')
    for field in ('uris', 'methods', 'hosts', 'remote_addrs'):
        values = match[field]
        if values is not None and not (isinstance(values, list) and all(isinstance(v, str) for v in values)):
            raise ValueError(f'{location}: match.{field} must be a string array or null')
    for field, kind in (('status', int), ('priority', int), ('labels', dict), ('vars', list)):
        if match[field] is not None and type(match[field]) is not kind:
            raise ValueError(f'{location}: invalid type for match.{field}')

    selector = route_selector(match)
    for resource in resources:
        if resource['kind'] == 'routes' and selectors_overlap(selector, route_selector(resource['body'])):
            raise ValueError(f'{location}: obsolete selector overlaps bundle route {resource["id"]}')


def load_retired_routes(path, resources):
    try:
        entries = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f'{path}: cannot read retired routes: {exc}') from exc
    if not isinstance(entries, list):
        raise ValueError(f'{path}: expected a list of retired routes')

    resource_ids = {item['id'] for item in resources}
    route_ids = {item['id'] for item in resources if item['kind'] == 'routes'}
    retired = []
    seen = set()
    for index, entry in enumerate(entries):
        location = f'{path}: retired[{index}]'
        if not isinstance(entry, dict) or 'supersededBy' not in entry:
            raise ValueError(f'{location}: retired route must declare supersededBy (route ID or null)')
        replacement = entry['supersededBy']
        field = 'match' if replacement is None else 'vars'
        if set(entry) != {'kind', 'id', 'supersededBy', field, 'reason'}:
            raise ValueError(f'{location}: expected exactly kind, id, supersededBy, {field} and reason')
        if entry['kind'] != 'routes':
            raise ValueError(f'{location}: kind must be routes')
        resource_id = entry['id']
        if not isinstance(resource_id, str) or not RESOURCE_ID.fullmatch(resource_id):
            raise ValueError(f'{location}: invalid retired route ID')
        if resource_id in seen:
            raise ValueError(f'{location}: duplicate retired route ID: {resource_id}')
        if retired and resource_id < retired[-1]['id']:
            raise ValueError(f'{location}: retired routes must be sorted by ID')
        if resource_id in resource_ids:
            raise ValueError(f'{location}: retired route ID already in resources: {resource_id}')
        if not isinstance(entry['reason'], str) or not entry['reason'].strip():
            raise ValueError(f'{location}: reason must be a non-empty string')
        seen.add(resource_id)
        if replacement is None:
            check_public_retirement_value(entry['reason'], f'{location}.reason')
            check_obsolete_route(entry['match'], resources, location)
            retired.append(entry)
            continue
        if not isinstance(replacement, str) or replacement not in route_ids:
            raise ValueError(f'{location}: supersededBy must identify a routes resource in the bundle')
        route_vars = entry['vars']
        # The executor deletes only a live route whose vars equal these literal APISIX conditions.
        if (not isinstance(route_vars, list) or not route_vars
                or not all(isinstance(c, list) and c and all(isinstance(x, str) for x in c) for c in route_vars)):
            raise ValueError(f'{location}: vars must be a non-empty list of APISIX string conditions')
        retired.append({'kind': 'routes', 'id': resource_id, 'supersededBy': replacement, 'vars': route_vars})
    return retired


def release_checksums(bundle_sha256, manifest_sha256):
    return f'{bundle_sha256}  bundle.json\n{manifest_sha256}  manifest.json\n'.encode('ascii')


def validate_provenance(source_commit, workflow_path, run_id):
    if not re.fullmatch(r'[0-9a-f]{40}', source_commit):
        raise ValueError('expected full Git commit SHA')
    if not re.fullmatch(r'\.github/workflows/[^/\\\r\n]+\.yml', workflow_path):
        raise ValueError('expected workflow path .github/workflows/<file>.yml')
    if not re.fullmatch(r'[0-9]+', run_id):
        raise ValueError('expected numeric workflow run ID')


def fetch_resource(periodic_lots):
    resource, = source_api_resources(installation)
    if periodic_lots:
        functions = resource['body']['plugins']['serverless-post-function']['functions']
        functions.insert(0, periodic_scope_guard(fetch=True))
    return resource


def verify_exchange(output, expected_bundle_sha256=None, *, periodic_lots=None):
    """Verify the packaged exchange against the trusted checkout and inventory it."""
    payload = (output / 'bundle.json').read_bytes()
    manifest_payload = (output / 'manifest.json').read_bytes()
    bundle_sha256, manifest_sha256 = digest(payload), digest(manifest_payload)
    if expected_bundle_sha256 is not None and bundle_sha256 != expected_bundle_sha256:
        raise ValueError('bundle.json does not match the expected bundle SHA-256')
    if (output / 'SHA256SUMS').read_bytes() != release_checksums(bundle_sha256, manifest_sha256):
        raise ValueError('release SHA256SUMS mismatch')

    bundle, manifest = json.loads(payload), json.loads(manifest_payload)
    if payload != canonical(bundle) or manifest_payload != canonical(manifest):
        raise ValueError('release bundle or manifest is not canonical JSON')
    resources = bundle['resources']
    resources_sha256 = digest(canonical(resources))
    retired_sha256 = digest(canonical(bundle['retired']))
    source_commit = bundle['sourceCommit']
    validate_provenance(source_commit, manifest['workflowPath'], manifest['runId'])
    if (bundle['schema'] != BUNDLE_SCHEMA or manifest['schema'] != MANIFEST_SCHEMA
            or bundle['sourceRepository'] != SOURCE_REPOSITORY
            or manifest['sourceRepository'] != SOURCE_REPOSITORY or manifest['sourceCommit'] != source_commit
            or manifest['bundleSha256'] != bundle_sha256
            or bundle['resourcesSha256'] != resources_sha256 or manifest['resourcesSha256'] != resources_sha256
            or bundle['retiredSha256'] != retired_sha256 or manifest['retiredSha256'] != retired_sha256):
        raise ValueError('release bundle and manifest are inconsistent')
    names = sorted(set(placeholder_names(resources)))
    if (manifest['placeholders'] != names
            or bundle['placeholders'] != [{'name': name, 'type': placeholder_type(name)} for name in names]):
        raise ValueError('release placeholders are inconsistent')
    if resources != ordered_resources(resources):
        raise ValueError('release resources are out of order')

    base = release_resources()
    bind_row_model_raw(installation, base)
    raw, = (resource for resource in base if resource['id'] == RAW_ID)
    routes = {resource['id']: resource for resource in resources if resource['kind'] == 'routes'}
    periodic_ids = {'row-model-' + action for action, _, _ in periodic_resources()}
    if periodic_lots is None:
        periodic_lots = bool(periodic_ids & routes.keys())
    expected_routes = {resource['id']: resource for resource in
                       row_model_resources(installation, base, v2=True, exchange=True, periodic_lots=periodic_lots)}
    exchange_ids = {'row-model-' + action for action, _, _ in exchange_resources()}
    if len(exchange_ids) != 18 or not exchange_ids <= expected_routes.keys():
        raise ValueError('incomplete exchange route definitions')
    if len(periodic_ids) != 8 or periodic_ids & exchange_ids or (periodic_lots and not periodic_ids <= expected_routes.keys()):
        raise ValueError('incomplete periodic route definitions')
    if periodic_lots:
        exchange_ids.update(periodic_ids)
        if FETCH_ID in routes:
            expected_routes[FETCH_ID] = fetch_resource(periodic_lots)
    if {key for key in routes if key.startswith('row-model-')} - expected_routes.keys():
        raise ValueError('unexpected row-model route in release')
    for expected in [raw, *expected_routes.values()]:
        route_id = expected['id']
        if route_id not in routes:
            raise ValueError(f'missing private release route: {route_id}')
        if canonical(routes[route_id]) != canonical(expected):
            raise ValueError(f'unexpected private release route: {route_id}')

    protected = {key: route_selector(routes[key]['body']) for key in sorted(exchange_ids | {RAW_ID})}
    for route_id, route in routes.items():
        if route_id in protected:
            continue
        selector = route_selector(route['body'])
        for private_id, private_selector in protected.items():
            if selectors_overlap(selector, private_selector):
                raise ValueError(f'release route {route_id} overlaps private release route: {private_id}')

    def describe(resource):
        body = resource['body']
        return {'id': resource['id'], 'method': body['methods'][0], 'uri': body['uri'],
                'caller': body['labels']['ouf-caller'],
                'scope': body['plugins']['openid-connect']['required_scopes'][0],
                'sha256': digest(canonical(resource))}

    exchange = {'routes': [describe(routes[route_id]) for route_id in sorted(exchange_ids)],
                'raw': {**describe(routes[RAW_ID]), 'negotiation': {'X-OUF-Lake-Receipt': 'ouf.raw-receipt.v2'}}}
    return {'sourceCommit': source_commit, 'bundleSha256': bundle_sha256, 'manifestSha256': manifest_sha256,
            'resourcesSha256': resources_sha256, 'exchangeSha256': digest(canonical(exchange)), **exchange}


def generate(output, source_commit, workflow_path, run_id, *, include_source_api=False,
             include_source_api_conversation=False, include_handoff_outcome_read=False, include_schema_change=False,
             include_analysis_batch_start=False, include_row_model=False, include_row_model_v2=False,
             include_row_model_exchange=False, include_periodic_lots=False):
    if any(type(flag) is not bool for flag in (include_row_model_exchange, include_row_model_v2, include_periodic_lots)):
        raise ValueError('row-model exchange, periodic and v2 options must be booleans')
    if include_periodic_lots and not (include_row_model_exchange and include_row_model_v2):
        raise ValueError('--include-periodic-lots requires --include-row-model-v2 and --include-row-model-exchange')
    if include_row_model_exchange and not include_row_model_v2:
        raise ValueError('private exchange requires --include-row-model-v2')
    validate_provenance(source_commit, workflow_path, run_id)
    resources = release_resources(include_analysis_batch_start=include_analysis_batch_start,
                                  include_row_model=include_row_model)
    if include_source_api or include_source_api_conversation or include_schema_change:
        resources.append(fetch_resource(include_periodic_lots))
    if include_source_api_conversation or include_schema_change:
        resources.extend(list(conversation_resources(installation, resources, schema_change=include_schema_change)))
    if include_row_model or include_row_model_v2:
        resources.extend(list(row_model_resources(
            installation, resources, v2=include_row_model_v2, exchange=include_row_model_exchange,
            periodic_lots=include_periodic_lots)))
    if include_row_model_exchange:
        bind_row_model_raw(installation, resources)
    if include_schema_change:
        extend_revision_prepare(resources)
    if include_handoff_outcome_read:
        resources.append(outcome_resource(installation, resources))
    resources = ordered_resources(resources)
    verify_dispatch_arguments(resources)
    encoded = canonical(resources)
    if b'bundle-input-' in encoded or b'BUNDLE_INPUT_' in encoded or b'installation://' in encoded:
        raise ValueError('unconverted installation input')
    names = sorted(set(placeholder_names(resources)))
    resources_sha256 = digest(encoded)
    retired = load_retired_routes(RETIRED_ROUTES_PATH, resources)
    retired_sha256 = digest(canonical(retired))
    source = {'sourceRepository': SOURCE_REPOSITORY, 'sourceCommit': source_commit}
    bundle = {'schema': BUNDLE_SCHEMA, **source, 'resources': resources, 'resourcesSha256': resources_sha256,
              'retired': retired, 'retiredSha256': retired_sha256,
              'placeholders': [{'name': name, 'type': placeholder_type(name)} for name in names]}
    payload = canonical(bundle)
    manifest = {'schema': MANIFEST_SCHEMA, **source, 'workflowPath': workflow_path, 'runId': run_id,
                'bundleSha256': digest(payload), 'resourcesSha256': resources_sha256, 'retiredSha256': retired_sha256,
                'placeholders': names}
    manifest_payload = canonical(manifest)
    sums = release_checksums(manifest['bundleSha256'], digest(manifest_payload))
    # Install the checksums last so validation detects an interrupted replacement.
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as staging:
        staged = Path(staging)
        for name, content in [('bundle.json', payload), ('manifest.json', manifest_payload), ('SHA256SUMS', sums)]:
            (staged / name).write_bytes(content)
        if include_row_model_exchange:
            verify_exchange(staged, manifest['bundleSha256'], periodic_lots=include_periodic_lots)
        for name in ('bundle.json', 'manifest.json', 'SHA256SUMS'):
            (staged / name).replace(output / name)


def main():
    if sys.argv[1:2] == ['verify-exchange']:
        parser = argparse.ArgumentParser(prog=f'{sys.argv[0]} verify-exchange', description=verify_exchange.__doc__)
        parser.add_argument('directory', type=Path)
        parser.add_argument('--expected-bundle-sha256', help='bundle digest from a trusted release manifest')
        args = parser.parse_args(sys.argv[2:])
        try:
            inventory = verify_exchange(args.directory, args.expected_bundle_sha256)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.exit(1, f'exchange verification failed: {exc}\n')
        sys.stdout.buffer.write(canonical(inventory) + b'\n')
        return

    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog='Use verify-exchange DIRECTORY for offline verification and inventory.')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--workflow-path', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--include-source-api', action='store_true',
                        help='include fetch for a profile provisioned for the source API')
    parser.add_argument('--include-source-api-conversation', action='store_true',
                        help='include D-109 routes and fetch for a provisioned installation')
    parser.add_argument('--include-handoff-outcome-read', action='store_true',
                        help='include the Ingestion-only UDP handoff outcome lookup')
    parser.add_argument('--include-schema-change', action='store_true',
                        help='include D-110 routes after the owners and scoped IAM grants are ready')
    parser.add_argument('--include-analysis-batch-start', action='store_true',
                        help='include the D-104 start proof for a provisioned batch listener')
    parser.add_argument('--include-row-model', action='store_true',
                        help='include private row-model mediation and signed starts')
    parser.add_argument('--include-row-model-v2', action='store_true',
                        help='publish the private v1/v2 routes without enabling new signed starts')
    parser.add_argument('--include-row-model-exchange', action='store_true',
                        help='requires --include-row-model-v2 (18 private routes and RAW negotiation)')
    parser.add_argument('--include-periodic-lots', action='store_true',
                        help='add eight private scheduler routes to the v2 exchange profile')
    args = parser.parse_args()
    if args.include_periodic_lots and not (args.include_row_model_exchange and args.include_row_model_v2):
        parser.error('--include-periodic-lots requires --include-row-model-v2 and --include-row-model-exchange')
    if args.include_row_model_exchange and not args.include_row_model_v2:
        parser.error('--include-row-model-exchange requires --include-row-model-v2')
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    generate(args.output, commit, args.workflow_path, args.run_id, include_source_api=args.include_source_api,
             include_source_api_conversation=args.include_source_api_conversation,
             include_handoff_outcome_read=args.include_handoff_outcome_read,
             include_schema_change=args.include_schema_change, include_analysis_batch_start=args.include_analysis_batch_start,
             include_row_model=args.include_row_model, include_row_model_v2=args.include_row_model_v2,
             include_row_model_exchange=args.include_row_model_exchange, include_periodic_lots=args.include_periodic_lots)


if __name__ == '__main__':
    main()
