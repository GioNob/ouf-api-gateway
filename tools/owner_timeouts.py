"""Owner read deadlines in seconds, applied after route cloning.

Use fixed values so neither the source adapter profile nor the timeout of
a template changes the reservation made by the caller. Keep the existing
transport budgets outside the table, including the implicit 60s reads.
"""

# All Semantic mandate operations are search, Discovery or column assessment.
SEMANTIC_READ_SECONDS = 15


def _routes(seconds, names):
    return dict.fromkeys(names.split(), seconds)


OWNER_READ_SECONDS = {
    **_routes(3, """
        execute-ouf.ingestion.operations.incidents execute-ouf.ingestion.operations.summary
        mcp-ingestion-history mcp-ingestion-run-recovery-link mcp-ingestion-status mcp-managed-file-handoff
        mcp-managed-file-handoff-issue mcp-operations-explain mcp-permissions-propose mcp-permissions-read
        mcp-permissions-status mcp-semantic-review-link source-api-schema-notices-read
    """),
    'mcp-generic-recovery': 5,
    **_routes(8, """
        mcp-source-api-cadence-set mcp-source-api-collections-select mcp-source-api-delta-read
        mcp-source-api-notices-read mcp-source-api-read source-api-schema-notice
    """),
    **_routes(10, """
        authorization-ths-api authorization-ths-login authorization-ths-logout authorization-ths-page
        onboarding-identity-preflight-read r2b-publication-resolution r2b-semantic-reference
        r2b-semantic-reference-batch r2b-udp-handoff-outcome-read r4a-onboarding-ingestion-compatibility-read
        r4a-onboarding-runtime-publications-list r4a-udp-runtime-handoff-write semantic-human-card
        semantic-human-decision semantic-human-publish semantic-human-terms semantic-rdf-import
        semantic-revision-validate ths-identity-preflight-read trusted-human-authorization-delete
        trusted-human-authorization-get trusted-human-authorization-post trusted-human-authorization-put
        trusted-human-installation-get trusted-human-installation-post trusted-human-onboarding-approvals-get
        trusted-human-onboarding-lifecycle-get trusted-human-onboarding-lifecycle-post
        trusted-human-onboarding-lifecycle-put trusted-human-onboarding-sources-get
        trusted-human-onboarding-sources-post
    """),
    # Files, revisions, searches, Discovery and semantic proposals.
    **_routes(SEMANTIC_READ_SECONDS, """
        execute-urban-object-search mcp-codelist-doubts-count mcp-managed-file-create mcp-managed-file-preview
        mcp-managed-file-profile mcp-related-search mcp-semantic-discovery-adopt
        mcp-semantic-discovery-candidates mcp-semantic-discovery-request mcp-semantic-discovery-status
        mcp-semantic-get mcp-semantic-search mcp-semantic-search-batch mcp-source-revision-prepare
        mcp-source-revision-read row-model-adopt row-model-discovery-assess row-model-get
        semantic-approval-request semantic-artifact-propose semantic-artifact-search
        semantic-human-proposal-create semantic-human-proposal-read semantic-human-proposal-review
        semantic-human-proposal-validate semantic-proposal-create semantic-proposal-read
        semantic-proposal-review semantic-proposal-validate trusted-human-ingestion-run-abort
        trusted-human-ingestion-run-read trusted-human-ingestion-run-resume
        trusted-human-managed-file-preview-get
    """),
    **_routes(20, """
        ths-codelist-doubts-approve ths-codelist-doubts-read ths-open-data-preview ths-published-data-read
        ths-resolution-package-confirm ths-resolution-package-read trusted-human-semantic-review
    """),
    # Acquisition evidence can take two 10s phases.
    **_routes(25, """
        execute-ouf-ingestion-acquisition-read execute-urban-acquisition-read
    """),
    # Bulk storage and outer THS pages.
    **_routes(30, """
        lot-bulk-group lot-bulk-manifest lot-bulk-original lot-bulk-original-custody
        trusted-human-codelist-doubts trusted-human-codelist-doubts-approve trusted-human-open-data
        trusted-human-open-data-post trusted-human-published-data trusted-human-published-data-post
        trusted-human-resolution-review
    """),
    # CSV chain, including callbacks, evidence and exchange. Single RAW writes and uploads.
    **_routes(35, """
        codelist-artifact-i-receipt codelist-catalog codelist-check-i codelist-check-u codelist-first-lot
        codelist-mandate codelist-manifest-i codelist-open codelist-pin-csv codelist-preflight
        codelist-probe-mandate codelist-probe-read codelist-probe-recheck codelist-probe-snapshot
        codelist-project codelist-propose codelist-read codelist-ready-first-lot codelist-ready-verify
        codelist-recheck codelist-snapshot codelist-source-chat codelist-summary codelist-verify
        mcp-managed-file-review-prepare mcp-managed-file-review-read mcp-managed-file-upload
        mcp-source-api-collections-read mcp-source-api-registration-prepare onboarding-managed-file-read
        onboarding-managed-file-read-own r4a-udp-runtime-lake-write row-model-attest row-model-attest-ready
        row-model-authorization-ingestion-decision row-model-catalog row-model-catalog-changed
        row-model-catalog-changed-retry row-model-catalog-ready row-model-create row-model-csv-evidence
        row-model-csv-evidence-ready row-model-csv-version-differences row-model-csv-version-finish
        row-model-csv-version-group row-model-csv-version-lists row-model-csv-version-lookup
        row-model-csv-version-resume row-model-csv-version-start row-model-destinations row-model-families
        row-model-handoff-outcomes row-model-handoff-read row-model-ingestion-authorization-decisions
        row-model-ingestion-authorization-decisions-lookup row-model-ingestion-mapping-compatibility
        row-model-ingestion-onboarding-decisions row-model-ingestion-onboarding-decisions-lookup
        row-model-ingestion-onboarding-withdrawals row-model-ingestion-onboarding-withdrawals-lookup
        row-model-lot-candidate row-model-lot-distinct row-model-lot-grant row-model-lot-handoffs
        row-model-lot-preflight row-model-lot-run row-model-managed-review-prepare row-model-mapping-bundle
        row-model-mapping-evidence row-model-onboarding-ingestion-decision row-model-onboarding-lot-outcomes
        row-model-pin row-model-pin-ready row-model-project row-model-propose row-model-publication
        row-model-publication-active row-model-read row-model-reconcile row-model-source row-model-terms
        row-model-udp-authorization-decision row-model-udp-authorization-decision-lookup
        row-model-udp-authorization-decisions row-model-udp-authorization-decisions-lookup
        row-model-udp-installed-authorization row-model-udp-installed-onboarding
        row-model-udp-lot-head-authorization row-model-udp-lot-head-ingestion row-model-udp-lot-head-onboarding
        row-model-udp-lot-outcomes row-model-udp-mapping-compatibility row-model-udp-onboarding-decisions
        row-model-udp-onboarding-decisions-lookup row-model-udp-onboarding-install
        row-model-udp-onboarding-install-lookup row-model-udp-onboarding-open-data
        row-model-udp-onboarding-open-data-lookup row-model-udp-onboarding-visibility
        row-model-udp-onboarding-visibility-lookup row-model-udp-onboarding-withdrawals
        row-model-udp-onboarding-withdrawals-lookup trusted-human-ingestion-onboarding-readiness
        trusted-human-ingestion-run-recovery trusted-human-managed-file-actions-post
        trusted-human-managed-file-upload
    """),
    # Row model assessment can take up to 45s.
    **_routes(50, """
        row-model-assess row-model-assess-ready row-model-codelist
    """),
    'trusted-human-onboarding-approvals-post': 55,
    **_routes(60, """
        mcp-authorization-policy-bundle-read public-open-data r4a-ingestion-human-quarantine-list
        r4a-ingestion-human-quarantine-read r4a-ingestion-human-quarantine-retry
        r4a-onboarding-ingestion-compatibility r4a-onboarding-ingestion-configuration-read
        r4a-udp-human-materialization-list r4a-udp-human-materialization-retry
        r4a-udp-human-materialization-review semantic-discovery-operations-read
        semantic-discovery-operations-resume ths-identity-preflight-create trusted-human-onboarding-review
    """),
    # The file picker waits up to 60s for its upload.
    'trusted-human-managed-file-picker': 65,
    # Four catalogue/schema pairs, each with a 5s turn and 25s transport.
    'mcp-source-api-prepare': 4 * 2 * (5 + 25) + 5,
}


# The standalone dispatcher uses the original binding IDs.
BINDINGS = {
    'mcp-semantic-create': 'semantic-proposal-create',
    'mcp-semantic-read': 'semantic-proposal-read',
    'r4a-mcp-object-search': 'execute-urban-object-search',
}


def read_seconds(route_id, current):
    return OWNER_READ_SECONDS.get(BINDINGS.get(route_id, route_id), current)


def align_owner_reads(resources):
    for item in resources:
        if item['kind'] != 'routes' or item['id'] not in OWNER_READ_SECONDS:
            continue
        upstream = item['body']['upstream']
        timeout = upstream.get('timeout', {'connect': 60, 'send': 60})
        upstream['timeout'] = dict(timeout, read=OWNER_READ_SECONDS[item['id']])
