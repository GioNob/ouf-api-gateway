"""Generate the D-081 APISIX release from public inputs. Run as a module."""
import argparse
import copy
import hashlib
import ipaddress
import json
import re
import subprocess
import tempfile
from pathlib import Path

from ops.apisix.deploy_semantic_human import validate
from tools.analysis_protocol import (
    ACTIONS, BASE as MANDATE_PATH, RENEWALS, RENEWAL_REQUEST_MAX, RENEWAL_SELECTORS, STATUS_MAX_BYTES,
)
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
from tools.release_family_source_api import conversation_resources, extend_revision_prepare, resources as source_api_resources
from tools.apisix_request_schema import verify_dispatch_arguments
from tools import release_family_semantic_mcp as semantic_mcp
from tools.mcp_dispatch_contract import SEARCH_BINDINGS, THS_LINK_ROUTE_KEYS

ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = ROOT / 'ouf-config'
BUNDLE_SCHEMA = 'ouf.gateway-release-bundle.v3'
MANIFEST_SCHEMA = 'ouf.gateway-release-manifest.v3'
SOURCE_REPOSITORY = 'GioNob/ouf-api-gateway'
RETIRED_ROUTES_PATH = CONFIG_DIR / 'release/retired-routes.json'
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


def renewal_page(template, binding, action):
    method, uri, regex = RENEWAL_SELECTORS[binding['id']]
    selector = [['uri', '~~', regex]]
    cap = 'ouf.analysis.renewal.' + action
    policy = binding['x-ouf-policy']
    if (binding['uri'] != uri or binding['methods'] != [method] or binding.get('vars') != selector
            or binding['x-ouf-backend-binding'] != {'service': 'ouf-onboarding', 'port': 8080, 'path': uri}
            or binding['labels']['exposure'] != 'public' or policy['identity'] != 'OIDC'
            or policy['allowedActorTypes'] != ['HUMAN'] or policy['requiredScope'] != cap
            or binding['x-ouf-capability']['capabilityId'] != cap
            or not 1 <= policy['maxRequestBytes'] <= RENEWAL_REQUEST_MAX or not 1 <= policy['timeoutSeconds'] <= 30):
        raise ValueError('renewal THS binding drift: ' + binding['id'])
    route = copy.deepcopy(template)
    route.update(id=binding['id'], uri=binding['uri'], methods=[method], vars=selector)
    route['labels'].update({'ouf-capability': cap, 'ouf-installation-revision': installation('revision')})
    route['plugins']['client-control'] = {'max_body_size': policy['maxRequestBytes']}
    timeout = policy['timeoutSeconds']
    route['upstream']['timeout'] = dict(connect=min(3, timeout), send=min(3, timeout), read=timeout)
    return route


def release_resources():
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
    runtime = apply_projection(compile_config(CONFIG_DIR), projection)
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
            for action in ('read', 'decide'):
                binding = bindings['trusted-human-analysis-renewal-' + action]
                resources.append(route_resource(renewal_page(route, binding, action), 'ouf-onboarding'))
        elif route['id'] in RUN_ROUTES:
            resources.append(route_resource(route, 'ouf-ingestion-runtime'))
    revisions = revision_prepare(reviewed, runtime, delegation, onboarding, use_route_labels=True)
    mediated = semantic_proposals(revisions, runtime, delegation, 'BUNDLE_INPUT_SEMANTIC', use_route_labels=True)
    discovery = discovery_routes(mediated, runtime, delegation, 'BUNDLE_INPUT_DISCOVERY', 'BUNDLE_INPUT_SEMANTIC')
    mediated['routes'].extend(discovery)
    mediated['routes'].extend(search_routes(mediated, runtime, delegation, 'BUNDLE_INPUT_READ'))
    semantic_mcp.materialize(mediated, runtime, delegation, 'BUNDLE_INPUT_READ')
    # Use the same verified OIDC boundary as execute, preserving the raw JSON
    # (the mandate authority rejects duplicate keys before any normalization).
    execute, = (r for r in mediated['routes'] if r.get('uri') == '/internal/capabilities/v1/execute')
    mandate_lua = (Path(__file__).parent / 'lua/analysis_mandate.lua').read_text(encoding='utf-8')
    for action in (*ACTIONS, 'read', 'decide'):
        review = action in ('read', 'decide')
        renewal = review or action == 'renewal-check'
        route_id = ('onboarding-analysis-renewal-' if review else 'mcp-analysis-mandate-') + action
        binding = bindings[route_id]
        path = (RENEWALS if review else MANDATE_PATH) + action
        backend = binding['x-ouf-backend-binding']
        cap, policy = binding['x-ouf-capability'], binding['x-ouf-policy']
        if (binding['uri'] != path or binding['methods'] != ['POST'] or binding.get('vars')
                or backend['path'] != path or backend['service'] != 'ouf-gateway-analysis-mandates'
                or binding['labels']['exposure'] != 'internal' or cap['owner'] != ('mcp' if review else 'gateway')
                or binding['labels']['source'] != 'gateway-analysis-mandates@1.0.0'
                or cap['capabilityId'] != ('ouf.analysis.renewal.' if review else 'ouf.analysis.mandate.') + action
                or cap['toolEligible'] or cap['operationType'] != ('READ' if action in ('status', 'read', 'renewal-check') else 'COMMAND')
                or cap['humanRequired'] != (renewal or action == 'issue')
                or policy['identity'] != ('OIDC' if review else 'M2M')
                or policy['allowedActorTypes'] != (['HUMAN'] if review else ['SERVICE'])
                or policy['requiredScope'] != cap['capabilityId']
                or policy['allowedServiceIdentities'] != (['ouf-onboarding'] if review else [clients['mcpServer']])
                or renewal and (backend['port'] != 8443 or not 1 <= policy['maxRequestBytes'] <= RENEWAL_REQUEST_MAX
                                or not 1 <= policy['timeoutSeconds'] <= 30)):
            raise ValueError(f'{route_id}: mandate binding drift')
        oidc = copy.deepcopy(execute['plugins']['openid-connect'])
        oidc['claim_validator']['issuer'] = {'valid_issuers': [installation('gateway.issuerUrl')]}
        oidc['required_scopes'] = [policy['requiredScope']]
        timeout = policy['timeoutSeconds']
        relay = mandate_lua.replace('__SERVICE_ONLY_PATH__', path if review or action == 'status' else MANDATE_PATH + 'dispatch')
        relay = relay.replace('__MAX_RESPONSE_BYTES__', str(STATUS_MAX_BYTES if action == 'status' else 1048576))
        route = {'id': route_id, 'uri': path, 'methods': ['POST'],
                 'labels': {'ouf-mediation': 'analysis-mandate-v1', 'ouf-exposure': 'internal',
                            'ouf-installation-revision': installation('revision')},
                 'plugins': {'openid-connect': oidc, 'client-control': {'max_body_size': policy['maxRequestBytes']},
                             'serverless-post-function': {'phase': 'access', 'functions': [relay]}},
                 'upstream': {'scheme': 'https', 'type': 'roundrobin', 'retries': 0,
                              'timeout': dict(connect=timeout, send=timeout, read=timeout),
                              'nodes': {f"{backend['service']}:{backend['port']}": 1}}}
        if renewal:
            route['labels']['ouf-capability'] = cap['capabilityId']
            route['plugins']['response-rewrite'] = {
                'vars': [['status', 'in', [401, 403]]], 'status_code': 403,
                'headers': {'set': {'Content-Type': 'application/json', 'Cache-Control': 'no-store'}},
                'body': '{"code":"ANALYSIS_AUTHORITY_DENIED"}',
            }
        resources.append(route_resource(route, backend['service']))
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
    resources.extend(public_mcp_resources(managed, runtime['x-ouf-installation'], installation, route_resource))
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


def retirement_selector(body):
    uris = set(body.get('uris') or [])
    if body.get('uri'):
        uris.add(body['uri'])
    host_values = list(body.get('hosts') or [])
    if body.get('host'):
        host_values.append(body['host'])
    # A projected or wildcard host cannot prove two public selectors disjoint.
    hosts = {host.lower() for host in host_values} if all(
        isinstance(host, str) and '*' not in host for host in host_values) else set()
    return uris, set(body.get('methods') or []), hosts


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

    uris, methods, hosts = retirement_selector(match)
    for resource in resources:
        if resource['kind'] != 'routes':
            continue
        other_uris, other_methods, other_hosts = retirement_selector(resource['body'])
        if methods and other_methods and methods.isdisjoint(other_methods):
            continue
        if hosts and other_hosts and hosts.isdisjoint(other_hosts):
            continue
        # An APISIX trailing wildcard can cover the same request as a literal URI.
        if any(a == b or (a.endswith('*') and b.startswith(a[:-1])) or (b.endswith('*') and a.startswith(b[:-1]))
               for a in uris for b in other_uris):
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


def generate(output, source_commit, workflow_path, run_id, *, include_source_api=False,
             include_source_api_conversation=False, include_handoff_outcome_read=False, include_schema_change=False):
    if not re.fullmatch(r'[0-9a-f]{40}', source_commit):
        raise ValueError('expected full Git commit SHA')
    if not re.fullmatch(r'\.github/workflows/[^/\\\r\n]+\.yml', workflow_path):
        raise ValueError('expected workflow path .github/workflows/<file>.yml')
    if not re.fullmatch(r'[0-9]+', run_id):
        raise ValueError('expected numeric workflow run ID')
    resources = release_resources()
    if include_source_api or include_source_api_conversation or include_schema_change:
        resources.extend(source_api_resources(installation))
    if include_source_api_conversation or include_schema_change:
        resources.extend(list(conversation_resources(installation, resources, schema_change=include_schema_change)))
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
    sums = (f"{manifest['bundleSha256']}  bundle.json\n"
            f"{digest(manifest_payload)}  manifest.json\n").encode('ascii')
    # Install the checksums last so validation detects an interrupted replacement.
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as staging:
        for name, content in [('bundle.json', payload), ('manifest.json', manifest_payload), ('SHA256SUMS', sums)]:
            staged = Path(staging) / name
            staged.write_bytes(content)
            staged.replace(output / name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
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
    args = parser.parse_args()
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    generate(args.output, commit, args.workflow_path, args.run_id, include_source_api=args.include_source_api,
             include_source_api_conversation=args.include_source_api_conversation,
             include_handoff_outcome_read=args.include_handoff_outcome_read,
             include_schema_change=args.include_schema_change)


if __name__ == '__main__':
    main()
