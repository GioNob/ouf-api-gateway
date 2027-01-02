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
from tools.owner_timeouts import align_owner_reads
from tools.analysis_batch_protocol import INSTALLATIONS, INSTALLATION_V2
from tools.apply_installation_projection import THS_CLIENT_FIELD, ProjectionError, apply_projection, require_ths_client_id
from tools.compile_config import compile_config
from tools.delegation_functions import INSTALLATION_LABELS
from tools.materialize_apisix_internal_m2m_routes import materialize_route as internal_m2m
from tools.r2b_limits import ROUTE_CLASSES
from tools.release_family_handoff_outcomes import outcome_resource
from tools.release_family_onboarding_mcp import family_routes as onboarding_mcp
from tools.release_family_onboarding_rest import materialize as onboarding_rest
from tools.release_family_module_api import module_api_routes
from tools.release_family_read_operations_mcp import materialize as read_operations
from tools.release_family_mcp_recovery import recovery_resource
from tools.release_family_public_mcp import public_mcp_resources
from tools.release_family_open_data import public_route, object_refusals, DEFAULT_PREFIX, DEFAULT_STEM
from tools.release_family_row_model import bind_row_model_file, bind_row_model_raw, lot_scope_guard, row_model_resources
from tools.release_family_ths_pages import materialize as ths_pages
from tools.materialize_managed_file_mcp import materialize as managed_file
from tools.materialize_onboarding_review import RECOVERY_PAGE_ID, RUN_ROUTES, materialize as onboarding_review
from tools.materialize_semantic_discovery import materialize_governed as discovery_routes
from tools.materialize_semantic_read import materialize_governed as search_routes
from tools.materialize_semantic_proposals import add_to_existing as semantic_proposals
from tools.materialize_source_revision import materialize as revision_prepare
from tools.materialize_resolution_ths import UDP, materialize as resolution
from tools.materialize_semantic_human_runtime import materialize
from tools.release_family_codelist_doubts import resources as codelist_doubt_resources
from tools.large_files import DEFAULT as CSV_ROWS, DEFAULT_CONCURRENCY, MOST_ROWS as MOST_CSV_ROWS, admit_large_files
from tools.release_family_lot_bulk import custody_route, lot_bulk_routes
from tools.release_family_ths_owner_api import owner_routes, recovery_resources
from tools.release_family_table_review import resources as table_review_resources
from tools.release_family_source_api import conversation_resources, extend_revision_prepare, resources as source_api_resources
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


def release_resources(*, include_analysis_batch_start=False, include_row_model=False, include_row_model_v2=False,
                      include_row_model_exchange=False, analysis_batch_contract=INSTALLATION_V2, publishedData=False,
                      column_meaning=False, csv_meaning_review=False, open_data=False, csv_version=False,
                      include_source_api_conversation=False, table_review=False, certificate_settings=False,
                      codelist_doubts=False, references=False, verified_meaning_terms=False, csv_external_discovery_v2=False):
    if any(type(value) is not bool for value in (table_review, certificate_settings, include_source_api_conversation)):
        raise ValueError('THS profile switches must be boolean')
    if type(csv_meaning_review) is not bool:
        raise ValueError('csv_meaning_review must be boolean')
    if csv_meaning_review and not include_row_model_v2:
        raise ValueError('--csv-meaning-review requires --include-row-model-v2')
    if type(open_data) is not bool:
        raise ValueError('open_data must be boolean')
    if type(publishedData) is not bool:
        raise ValueError('publishedData must be boolean')
    if analysis_batch_contract not in INSTALLATIONS:
        raise ValueError('unknown analysis batch contract')
    if analysis_batch_contract != INSTALLATION_V2 and not (include_analysis_batch_start or include_row_model):
        raise ValueError('analysis batch v3 requires signed starts')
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
    if references:
        from tools.materialize_semantic_human_runtime import reference_create_guard
        create, = (r for r in routes if r['id'] == 'semantic-human-proposal-create')
        create['plugins']['serverless-pre-function']['functions'] = [reference_create_guard()]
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
    for route in ths_pages(reviewed, runtime, bindings, secret_ref, csv=include_row_model_v2, csv_version=csv_version,
                           release_template=True, publishedData=publishedData, csv_meaning_review=csv_meaning_review,
                           open_data=open_data, source=include_source_api_conversation, rows=include_row_model,
                           table_review=table_review, certificate_settings=certificate_settings, references=references,
                           csv_external_discovery_v2=csv_external_discovery_v2):
        resources.append(route_resource(route, 'ouf-onboarding'))
    for route in onboarding_rest(bindings, runtime['x-ouf-installation'], secret_ref):
        resources.append(route_resource(route, 'ouf-onboarding'))
    for route, service in owner_routes(runtime, secret_ref, routes, reviewed['routes'], publishedData=publishedData,
                                       open_data=open_data):
        resources.append(route_resource(route, service))
    resources.extend(recovery_resources(installation))
    for route, service in module_api_routes(runtime, bindings, routes, reviewed['routes'], clients, secret_ref, installation):
        if (include_row_model_v2 and route['id'].startswith('semantic-human-proposal-')
                or table_review and route['id'] == 'semantic-human-proposal-read'):
            route['labels']['ouf-ths-client-id'] = installation(THS_CLIENT_FIELD)
        resources.append(route_resource(route, service))
        if csv_external_discovery_v2 and route['id'] == 'semantic-human-proposal-review':
            from tools.materialize_semantic_human_runtime import adoption_route
            resources.append(route_resource(adoption_route(route, installation), service))
    for route in reviewed['routes']:
        if route['id'] == RECOVERY_PAGE_ID:
            resources.append(route_resource(route, 'ouf-onboarding'))
        elif route['id'] in RUN_ROUTES:
            resources.append(route_resource(route, 'ouf-ingestion-runtime'))
    revisions = revision_prepare(reviewed, runtime, delegation, onboarding, use_route_labels=True)
    mediated = semantic_proposals(revisions, runtime, delegation, 'BUNDLE_INPUT_SEMANTIC', use_route_labels=True)
    discovery = discovery_routes(mediated, runtime, delegation, 'BUNDLE_INPUT_DISCOVERY', 'BUNDLE_INPUT_SEMANTIC',
                                 verified_meaning_terms=verified_meaning_terms,
                                 csv_external_discovery_v2=csv_external_discovery_v2)
    mediated['routes'].extend(discovery)
    mediated['routes'].extend(search_routes(mediated, runtime, delegation, 'BUNDLE_INPUT_READ',
                                             csv=include_row_model_v2, column_meaning=column_meaning))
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
    resources.extend(read_operations(runtime, generic, route_resource, installation, csv=include_row_model_v2))
    if include_row_model_exchange:
        resources.append(recovery_resource(installation, bindings, resources))
    endpoint, metadata = public_mcp_resources(
        managed, runtime['x-ouf-installation'], installation, route_resource,
        policy=bindings['public-mcp-endpoint']['x-ouf-policy'], codelist_doubts=codelist_doubts,
        include_analysis_batch_start=include_analysis_batch_start,
        analysis_batch_contract=analysis_batch_contract, csv_version=csv_version,
        include_row_model=include_row_model, include_row_model_v2=include_row_model_v2)
    resources.extend((endpoint, metadata))
    if table_review:
        resources.extend(table_review_resources(installation, runtime['x-ouf-installation'], delegation, endpoint['body']))
    align_owner_reads(resources)
    return resources


def route_resource(route, service):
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
    labels = route.get('labels')
    if not isinstance(labels, dict):
        raise ValueError(f'{route_id}: missing ouf-exposure')
    if 'ouf-installation' in labels:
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
    hosts = list(body.get('hosts') or [])
    if body.get('host') is not None:
        hosts.append(body['host'])
    # A site-selected method (row-model v1) cannot prove disjointness.
    methods = body.get('methods') or []
    return uris, set(methods) if all(isinstance(m, str) for m in methods) else set(), hosts


def requests_overlap(left, methods, right, other_methods):
    if methods and other_methods and methods.isdisjoint(other_methods):
        return False
    # APISIX matches literal URIs and terminal prefix wildcards.
    return any(a == b or (a.endswith('*') and b.startswith(a[:-1])) or (b.endswith('*') and a.startswith(b[:-1]))
               for a in left for b in right)


def validate_route_exposure(resources):
    """Check the portable selectors before installation resolves host names."""
    public_host = installation('gateway.publicApiHost')
    public, internal = [], []
    for item in resources:
        if item['kind'] != 'routes':
            continue
        route_id, body = item['id'], item['body']
        labels = body.get('labels')
        if not isinstance(labels, dict) or labels.get('ouf-exposure') not in ('internal', 'public'):
            raise ValueError(f'{route_id}: ouf-exposure must be internal or public')
        uris, methods, hosts = route_selector(body)
        if labels['ouf-exposure'] == 'public':
            if any(host != public_host for host in hosts):
                raise ValueError(f'{route_id}: public route requires gateway.publicApiHost or no host')
            public.append((route_id, uris, methods))
        elif not hosts or public_host in hosts or any(not h or isinstance(h, str) and '*' in h for h in hosts):
            # A wildcard host cannot prove separation before site projection.
            internal.append((route_id, uris, methods))

    for route_id, uris, methods in internal:
        for public_id, paths, verbs in public:
            if requests_overlap(uris, methods, paths, verbs):
                raise ValueError(f'{route_id}: internal route overlaps public route {public_id}')


def retirement_selector(body):
    uris, methods, host_values = route_selector(body)
    # A projected or wildcard host cannot prove two public selectors disjoint.
    hosts = {host.lower() for host in host_values} if all(
        isinstance(host, str) and host and '*' not in host for host in host_values) else set()
    return uris, methods, hosts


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
        if hosts and other_hosts and hosts.isdisjoint(other_hosts):
            continue
        if requests_overlap(uris, methods, other_uris, other_methods):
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


def protect_source_binding(resources):
    """Reserve the header on the complete v2 bundle, including legacy routes."""
    guard = """return function(conf, ctx)
    local headers, err = ngx.req.get_headers(0)
    if err then return ngx.exit(400) end
    for name in pairs(headers) do
        if name:lower() == 'x-ouf-source-binding' then return ngx.exit(400) end
    end
end"""
    for resource in resources:
        if resource['kind'] != 'routes':
            continue
        plugins = resource['body']['plugins']
        hook = plugins.setdefault('serverless-pre-function', {'phase': 'rewrite', 'functions': []})
        if hook['phase'] in ('header_filter', 'body_filter'):
            # Search and schema notices already use the pre hook on the response.
            hook = plugins['serverless-post-function']
        if hook['phase'] not in ('rewrite', 'access'):
            raise ValueError(f"{resource['id']}: missing request hook for source binding")
        hook['functions'].insert(0, guard)


def generate(output, source_commit, workflow_path, run_id, *, include_source_api=False,
             include_source_api_conversation=False, include_handoff_outcome_read=False, include_schema_change=False,
             include_analysis_batch_start=False, include_row_model=False, include_row_model_v2=False,
             include_row_model_exchange=False, analysis_batch_contract=INSTALLATION_V2, csv_local_key=False,
             csv_reader_proofs=False, csv_reader_drain=False, publishedData=False, codelist_v2=False,
             codelist_v3=False, column_meaning=False, csv_meaning_review=False, codelist_doubts=False,
             lot_bulk=False, csv_version=False, csv_max_rows=CSV_ROWS, csv_concurrency=DEFAULT_CONCURRENCY,
             open_data=False, open_data_object_url=False, open_data_prefix=DEFAULT_PREFIX, open_data_file_stem=DEFAULT_STEM,
             table_review=False, certificate_settings=False, verified_meaning_terms=False, references=False,
             csv_external_discovery_v2=False):
    if type(csv_external_discovery_v2) is not bool or csv_external_discovery_v2 and not verified_meaning_terms:
        raise ValueError("--csv-external-discovery-v2 requires --verified-meaning-terms and a boolean switch")
    for option, enabled in (('--references', references), ('--verified-meaning-terms', verified_meaning_terms)):
        if type(enabled) is not bool or enabled and not include_row_model_v2:
            raise ValueError(option + ' requires --include-row-model-v2 and a boolean switch')
    if type(open_data_object_url) is not bool or open_data_object_url and not open_data:
        raise ValueError('--open-data-object-url requires --open-data and a boolean switch')
    if type(csv_concurrency) is not int or not 1 <= csv_concurrency <= 2:
        raise ValueError('csv_concurrency must be 1 or 2')
    if type(csv_max_rows) is not int or not CSV_ROWS <= csv_max_rows <= MOST_CSV_ROWS:
        raise ValueError(f'csv_max_rows must be an integer from {CSV_ROWS} to {MOST_CSV_ROWS}')
    if csv_max_rows != CSV_ROWS and not include_row_model_v2:
        raise ValueError('--csv-max-rows requires --include-row-model-v2')
    version = None
    if type(csv_version) is not bool:
        raise ValueError('csv_version must be boolean')
    if csv_version:
        if not include_row_model_exchange:
            raise ValueError('--csv-version requires --include-row-model-exchange')
        from tools.csv_version import CsvVersion
        version = CsvVersion(csv_max_rows, csv_concurrency, csv_reader_proofs, codelist_v2, codelist_v3)
    if type(lot_bulk) is not bool:
        raise ValueError('lot_bulk must be boolean')
    if lot_bulk and not include_row_model_exchange:
        raise ValueError('--lot-bulk requires --include-row-model-exchange')
    if type(codelist_doubts) is not bool:
        raise ValueError('codelist_doubts must be boolean')
    if type(column_meaning) is not bool:
        raise ValueError('column_meaning must be boolean')
    if column_meaning and not include_row_model_v2:
        raise ValueError('--column-meaning requires --include-row-model-v2')
    if type(codelist_v3) is not bool:
        raise ValueError('codelist_v3 must be boolean')
    if codelist_v3 and not include_row_model_exchange:
        raise ValueError('--codelist-v3 requires --include-row-model-exchange')
    if type(codelist_v2) is not bool:
        raise ValueError('codelist_v2 must be boolean')
    if codelist_v2 and not include_row_model_exchange:
        raise ValueError('--codelist-v2 requires --include-row-model-exchange')
    if (csv_reader_proofs or csv_reader_drain) and not include_row_model_v2:
        raise ValueError('CSV reader proofs require --include-row-model-v2')
    if csv_reader_proofs and csv_reader_drain:
        raise ValueError('choose admission or drain')
    if csv_local_key and not include_row_model_v2:
        raise ValueError('--csv-local-key requires --include-row-model-v2')
    if include_row_model_exchange and not include_row_model_v2:
        raise ValueError('private exchange requires --include-row-model-v2')
    if not re.fullmatch(r'[0-9a-f]{40}', source_commit):
        raise ValueError('expected full Git commit SHA')
    if not re.fullmatch(r'\.github/workflows/[^/\\\r\n]+\.yml', workflow_path):
        raise ValueError('expected workflow path .github/workflows/<file>.yml')
    if not re.fullmatch(r'[0-9]+', run_id):
        raise ValueError('expected numeric workflow run ID')
    resources = release_resources(include_analysis_batch_start=include_analysis_batch_start,
                                  analysis_batch_contract=analysis_batch_contract,
                                  include_row_model=include_row_model, include_row_model_v2=include_row_model_v2,
                                  include_row_model_exchange=include_row_model_exchange, publishedData=publishedData,
                                  column_meaning=column_meaning, csv_meaning_review=csv_meaning_review,
                                  open_data=open_data, csv_version=csv_version,
                                  codelist_doubts=codelist_doubts, references=references,
                                  verified_meaning_terms=verified_meaning_terms, csv_external_discovery_v2=csv_external_discovery_v2,
                                  include_source_api_conversation=include_source_api_conversation or include_schema_change,
                                  table_review=table_review, certificate_settings=certificate_settings)
    if include_source_api or include_source_api_conversation or include_schema_change:
        fetch, = source_api_resources(installation)
        if include_row_model_exchange:
            fetch['body']['plugins']['serverless-post-function']['functions'].insert(0, lot_scope_guard(fetch=True))
        resources.append(fetch)
    if include_source_api_conversation or include_schema_change:
        resources.extend(list(conversation_resources(installation, resources, schema_change=include_schema_change)))
    if include_row_model or include_row_model_v2:
        resources.extend(list(row_model_resources(installation, resources, v2=include_row_model_v2,
                                                  csv_external_discovery_v2=csv_external_discovery_v2,
                                                  exchange=include_row_model_exchange, visibility=publishedData,
                                                  open_data=open_data,
                                                  csv_local_key=csv_local_key,
                                                  csv_meaning_review=csv_meaning_review,
                                                  csv_reader_proofs=csv_reader_proofs or csv_reader_drain,
                                                  csv_reader_create=csv_reader_proofs, lot_state=lot_bulk,
                                                  large=csv_max_rows != CSV_ROWS, version=version,
                                                  references=references)))
    if include_row_model_exchange:
        from tools.release_family_codelist import exchange_routes
        resources.extend(list(exchange_routes(installation, resources, local_key=csv_local_key, dual=codelist_v2,
                                              triple=codelist_v3, meaning_review=csv_meaning_review,
                                              large=csv_max_rows != CSV_ROWS, version=version,
                                              references=references, csv_external_discovery_v2=csv_external_discovery_v2)))
        bind_row_model_raw(installation, resources)
        resources.append(bind_row_model_file(installation, resources))
    if column_meaning:
        for resource in resources:
            if resource['id'] in ('row-model-pin', 'codelist-pin-csv'):
                resource['body']['labels']['ouf-profile-key-env'] = installation('gateway.semanticReadOwnerKeyEnv')
    if lot_bulk:
        resources.extend(lot_bulk_routes(installation))
        resources.append(custody_route(resources))
    if include_schema_change:
        extend_revision_prepare(resources)
    if include_handoff_outcome_read:
        resources.append(outcome_resource(installation, resources))
    if codelist_doubts:
        resources.extend(list(codelist_doubt_resources(resources)))
    if verified_meaning_terms:
        from tools.verified_meaning import enable
        enable(resources, installation, v2=csv_external_discovery_v2)
    if references:
        from tools.release_family_references import enable
        enable(resources, installation)
    if include_row_model_v2:
        protect_source_binding(resources)
    # Public requests discard all identity headers, including the reserved source binding.
    if open_data:
        resources.append(public_route(installation, open_data_prefix, open_data_file_stem,
                                      object_url=open_data_object_url))
        if open_data_object_url:
            resources.append(object_refusals(installation, open_data_prefix))
    align_owner_reads(resources)
    resources = ordered_resources(resources)
    verify_dispatch_arguments(resources, column_meaning=column_meaning,
                              csv_reader_proofs=csv_reader_proofs or csv_reader_drain,
                              csv_reader_create=csv_reader_proofs, version=version,
                              verified_meaning_terms=verified_meaning_terms, references=references,
                              csv_external_discovery_v2=csv_external_discovery_v2)
    if csv_max_rows != CSV_ROWS:
        admit_large_files(resources, csv_max_rows, csv_concurrency)
    if version:
        version.close_failures(resources)
    validate_route_exposure(resources)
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


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--workflow-path', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--table-review', action='store_true',
                        help='Onboarding table review page and private MCP routes (requires iam.thsClientId)')
    parser.add_argument('--certificate-settings', action='store_true', help='Onboarding certificate settings enabled')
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
    parser.add_argument('--analysis-batch-contract', choices=INSTALLATIONS, default=INSTALLATION_V2,
                        help='match the installation contract of the batch listener')
    parser.add_argument('--include-row-model', action='store_true',
                        help='include private row-model mediation and signed starts')
    parser.add_argument('--include-row-model-v2', action='store_true',
                        help='publish the private v1/v2 routes and CSV column access (requires iam.thsClientId at the site)')
    parser.add_argument('--check-site-profile', type=Path,
                        help='validate the THS client in the private executor profile before writing the portable bundle')
    parser.add_argument('--csv-meaning-review', action='store_true',
                        help='enable CSV column review with --include-row-model-v2')
    parser.add_argument('--column-meaning', action='store_true',
                        help='accept D-187 search batches in the CSV profile')
    parser.add_argument('--codelist-v3', action='store_true',
                        help='accept v1, v2 and v3 on the existing private exchange')
    parser.add_argument('--codelist-v2', action='store_true',
                        help='accept either codelist profile on the existing private exchange')
    parser.add_argument('--include-row-model-exchange', action='store_true',
                        help='requires --include-row-model-v2 (private controls, codelists, file and RAW bindings)')
    parser.add_argument('--csv-local-key', action='store_true',
                        help='allow technical keys on CSV v2 routes (requires --include-row-model-v2)')
    parser.add_argument('--codelist-doubts', action='store_true',
                        help='include the THS page of the codelist doubts and the counts for MCP')
    parser.add_argument('--lot-bulk', action='store_true',
                        help='include the bulk delivery of a lot (requires --include-row-model-exchange)')
    parser.add_argument('--csv-external-discovery-v2', action='store_true',
                        help='Enable verified CSV discovery V2 and the private Semantic authority check together')
    parser.add_argument('--verified-meaning-terms', action='store_true')
    parser.add_argument('--references', action='store_true')
    parser.add_argument('--csv-version', action='store_true',
                        help='admit private CSV version commands with --include-row-model-exchange')
    parser.add_argument('--csv-max-rows', type=int, default=CSV_ROWS,
                        help=f'most rows of a CSV file, up to {MOST_CSV_ROWS}, the same as Onboarding '
                             '(above the default requires --include-row-model-v2)')
    parser.add_argument('--csv-concurrency', type=int, choices=(1, 2), default=DEFAULT_CONCURRENCY,
                        help='large CSV checks per worker with --csv-max-rows (default 2)')
    readers = parser.add_mutually_exclusive_group()
    readers.add_argument('--csv-reader-proofs', action='store_true', help='allow typed CSV create and assess')
    readers.add_argument('--csv-reader-drain', action='store_true', help='retain typed assess without new typed creates')
    parser.add_argument('--publishedData', action='store_true', help='include THS published data and HUMAN UDP read')
    parser.add_argument('--open-data', action='store_true', help='publish anonymous GET/HEAD and enabled owner routes')
    parser.add_argument('--open-data-object-url', action='store_true', help='enable public GET/HEAD of approved objects')
    parser.add_argument('--open-data-prefix', default=DEFAULT_PREFIX)
    parser.add_argument('--open-data-file-stem', default=DEFAULT_STEM)
    return parser


def main():
    parser = arguments()
    args = parser.parse_args()
    if (args.csv_reader_proofs or args.csv_reader_drain) and not args.include_row_model_v2:
        parser.error('CSV reader proofs require --include-row-model-v2')
    if args.csv_local_key and not args.include_row_model_v2:
        parser.error('--csv-local-key requires --include-row-model-v2')
    if args.csv_meaning_review and not args.include_row_model_v2:
        parser.error('--csv-meaning-review requires --include-row-model-v2')
    if args.column_meaning and not args.include_row_model_v2:
        parser.error('--column-meaning requires --include-row-model-v2')
    if args.codelist_v3 and not args.include_row_model_exchange:
        parser.error('--codelist-v3 requires --include-row-model-exchange')
    if args.codelist_v2 and not args.include_row_model_exchange:
        parser.error('--codelist-v2 requires --include-row-model-exchange')
    if args.open_data_object_url and not args.open_data:
        parser.error('--open-data-object-url requires --open-data')
    if args.csv_version and not args.include_row_model_exchange:
        parser.error('--csv-version requires --include-row-model-exchange')
    if args.lot_bulk and not args.include_row_model_exchange:
        parser.error('--lot-bulk requires --include-row-model-exchange')
    if not CSV_ROWS <= args.csv_max_rows <= MOST_CSV_ROWS:
        parser.error(f'--csv-max-rows must be from {CSV_ROWS} to {MOST_CSV_ROWS}')
    if args.csv_max_rows != CSV_ROWS and not args.include_row_model_v2:
        parser.error('--csv-max-rows requires --include-row-model-v2')
    if args.include_row_model_exchange and not args.include_row_model_v2:
        parser.error('--include-row-model-exchange requires --include-row-model-v2')
    if (args.include_row_model_v2 or args.table_review) and args.check_site_profile:
        try:
            profile = json.loads(args.check_site_profile.read_bytes())
        except (OSError, ValueError):
            parser.error('cannot read the site profile as JSON')
        try:
            require_ths_client_id(profile['gateway']['values'][THS_CLIENT_FIELD])
        except (KeyError, TypeError):
            parser.error(f'THS requires gateway.values["{THS_CLIENT_FIELD}"] in the site profile')
        except ProjectionError as exc:
            parser.error(str(exc))
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    generate(args.output, commit, args.workflow_path, args.run_id, include_source_api=args.include_source_api,
             table_review=args.table_review, certificate_settings=args.certificate_settings,
             include_source_api_conversation=args.include_source_api_conversation,
             include_handoff_outcome_read=args.include_handoff_outcome_read,
             include_schema_change=args.include_schema_change, include_analysis_batch_start=args.include_analysis_batch_start,
             analysis_batch_contract=args.analysis_batch_contract,
             include_row_model=args.include_row_model, include_row_model_v2=args.include_row_model_v2,
             include_row_model_exchange=args.include_row_model_exchange, csv_local_key=args.csv_local_key,
             column_meaning=args.column_meaning, csv_meaning_review=args.csv_meaning_review,
             codelist_v2=args.codelist_v2, codelist_v3=args.codelist_v3,
             csv_reader_proofs=args.csv_reader_proofs, csv_reader_drain=args.csv_reader_drain,
             publishedData=args.publishedData, codelist_doubts=args.codelist_doubts, lot_bulk=args.lot_bulk,
             open_data=args.open_data, open_data_object_url=args.open_data_object_url,
             open_data_prefix=args.open_data_prefix,
             open_data_file_stem=args.open_data_file_stem,
             csv_external_discovery_v2=args.csv_external_discovery_v2,
             verified_meaning_terms=args.verified_meaning_terms, references=args.references,
             csv_version=args.csv_version, csv_max_rows=args.csv_max_rows, csv_concurrency=args.csv_concurrency)


if __name__ == '__main__':
    main()
