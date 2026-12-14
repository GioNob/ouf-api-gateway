"""Check pytest JUnit evidence independently of test discovery and selection."""
from collections import defaultdict
import sys
import xml.etree.ElementTree as ET


# Minimum distinct cases per function. Keep the two IAM profiles individually pinned.
REQUIRED = {
    'tests.test_config': {
        'test_output_is_deterministic': 1,
    },
    'tests.test_gateway_empty_start': {
        'test_rebuild_from_checkout': 1,
        'test_rebuild_with_obsolete_route': 1,
        'test_runtime_bindings_blocked_for_installers': 1,
        'test_recovery_requires_materialized_route': 1,
        'test_missing_gateway_listener_route_denied': 2,
        'test_private_projections_and_status_owner[keycloak-ouf]': 1,
        'test_private_projections_and_status_owner[existing-iam]': 1,
        'test_bad_projection_stops_before_materialization': 11,
        'test_tampered_checksum': 1,
        'test_remote_listener_rejected': 8,
        'test_proxy_to_remote_mcp_over_tls': 1,
        'test_empty_collectors_restart_and_recover': 1,
    },
    'tests.test_gateway_release_bundle': {
        'test_published_terms_release': 1,
        'test_missing_picker_issue_stops_release': 1,
        'test_build_only_inputs_cannot_escape_through_retirements': 1,
        'test_retirement_ipv4_stops_generation': 4,
        'test_retirement_denies_ipv4_even_in_known_replacement_id': 1,
        'test_public_uuid_selector_is_preserved_verbatim': 2,
        'test_non_public_conditions_stop_generation': 16,
        'test_public_dotted_paths_and_capabilities_are_preserved': 1,
        'test_invalid_retirements_stop_bundle_generation': 37,
        'test_obsolete_match_preserves_literal_json': 1,
    },
    'tests.test_gateway_operational_owner_api': {
        'test_private_owner_cold_start_and_restore': 1,
        'test_owner_api_requires_verified_gateway_and_authorization': 1,
        'test_owner_api_returns_safe_persisted_incident_projection': 1,
        'test_owner_api_is_bounded': 1,
        'test_tenant_owner_api_returns_safe_persisted_incident_projection': 1,
        'test_tenant_owner_requires_verified_headers_and_bounds': 1,
    },
    'tests.test_gateway_operational_collector': {
        'test_collector_freshness_persists_and_expires': 1,
        'test_apisix_failures_deduplicate_and_recovery_closes_same_incident': 1,
        'test_collector_restart_recovers_existing_open_incident': 1,
        'test_apisix_reopens_as_new_episode_and_tracks_open_keys': 1,
        'test_etcd_healthy_probes_preserve_closure_transitions_and_last_event': 1,
        'test_etcd_failure_success_failure_produces_two_episodes': 1,
        'test_authority_noop_and_renewed_open_nothing': 1,
        'test_authority_blocked_opens_with_reason_and_noop_resolves': 1,
        'test_authority_stale_status_is_silent': 1,
        'test_authority_near_expiry': 1,
        'test_authority_missing_status': 1,
        'test_authority_unavailable_keeps_other_rules_and_recovers': 1,
        'test_authority_malformed_status_is_unreadable_and_never_echoed': 24,
        'test_authority_status_custody_defects': 6,
        'test_authority_default_owner_is_root': 1,
        'test_authority_cli_mode_is_registered': 1,
    },
    'tests.test_channel_neutral_system_status': {
        'test_system_status_is_channel_neutral_and_not_mcp_protocol_backed': 1,
        'test_compiled_routes_share_capability_and_owner_backend': 1,
    },
    'tests.test_source_api_adapter': {
        'test_rate_store_startup_authentication_with_pinned_psycopg': 1,
        'test_shared_rate_limit_across_replicas_and_restart': 1,
    },
}


def check(report):
    seen = defaultdict(set)
    problems = []
    for case in report.iter('testcase'):
        module = case.get('classname')
        name = case.get('name', '')
        required = REQUIRED.get(module, {})
        function = name if name in required else name.partition('[')[0]
        if function not in required:
            continue
        key = module, function
        # Never copy parameter values, captured output or exception text into the summary.
        if name in seen[key]:
            problems.append(f'{module}::{function} duplicate')
        seen[key].add(name)
        for status in ('skipped', 'failure', 'error'):
            if case.find(status) is not None:
                problems.append(f'{module}::{function} {status}')

    for module, functions in REQUIRED.items():
        for function, minimum in functions.items():
            count = len(seen[module, function])
            if count < minimum:
                problems.append(f'{module}::{function} expected at least {minimum}, found {count}')
    if problems:
        raise ValueError('\n'.join(sorted(set(problems))))
    return {key: len(names) for key, names in seen.items()}


if __name__ == '__main__':
    try:
        counts = check(ET.parse(sys.argv[1]))
    except (OSError, ET.ParseError, ValueError) as error:
        sys.exit(f'Gateway qualification failed\n{error}')
    print(f'\nGateway qualification · {sum(counts.values())} passed · 0 skipped\n')
    print('- PET-gateway-081 · deterministic generation and bundle rebuild')
    print('- PET-gateway-067 · status routes and both IAM projections')
    print('- PET-gateway-066 · collector and SQLite restart with synthetic upstreams\n')
    for (module, function), count in sorted(counts.items()):
        print(f'- `{module}::{function}` · {count} passed')
