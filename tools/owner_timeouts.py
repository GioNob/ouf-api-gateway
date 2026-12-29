# Upstream read inactivity, in seconds. Apply after cloning routes so an owner
# never inherits a shorter timeout from an unrelated dispatch/adapter template.
OWNER_READ_SECONDS = {
    # WorkflowThsApi forwards to its owner for up to 15s.
    'trusted-human-semantic-review': 20,
    # SourceApiRecovery.TURN (5s) + SourceApiTransport (25s default) per read.
    # SourceApiService.readSchema can compare four catalogue/schema pairs.
    'mcp-source-api-collections-read': 35, 'mcp-source-api-registration-prepare': 35,
    'mcp-source-api-prepare': 4 * 2 * (5 + 25) + 5,
    'trusted-human-managed-file-upload': 35, 'trusted-human-managed-file-actions-post': 35,
    # Picker waits for its own upload (60s). ExcelTables and RowCsvReadings allow 30s.
    'trusted-human-managed-file-picker': 65,
    'mcp-managed-file-upload': 35,
    'onboarding-managed-file-read': 35,
    'row-model-managed-review-prepare': 35,
    'mcp-managed-file-review-prepare': 35,
    # The CSV chain rereads the practice here. MCP reserves 40s.
    'mcp-managed-file-review-read': 35,
    # CSV owner replies within 30s (catalogue <=20s, synchronous proposal
    # assessment <=5s then VERIFYING). MCP reserves the route read + 5s.
    'row-model-create': 35, 'row-model-read': 35, 'row-model-propose': 35,
    'row-model-project': 35, 'row-model-reconcile': 35, 'row-model-csv-evidence': 35,
    'row-model-pin': 35, 'row-model-source': 35,
    'codelist-open': 35, 'codelist-propose': 35, 'codelist-source-chat': 35, 'codelist-pin-csv': 35,
    # RowSemantic.patience grows to 45s for large tables.
    'row-model-assess': 50, 'row-model-codelist': 50,
    # UDP checks the run (11s) and waits for object storage (16s).
    'r4a-udp-runtime-lake-write': 35,
    # UDP serving and Semantic commands use 10s transactions.
    'execute-urban-object-search': 12, 'mcp-related-search': 12,
    'semantic-proposal-create': 12, 'semantic-proposal-validate': 12, 'semantic-proposal-review': 12,
    'mcp-semantic-discovery-adopt': 12, 'row-model-adopt': 12,
}


# The standalone dispatcher uses the original binding IDs.
BINDINGS = {
    'mcp-semantic-create': 'semantic-proposal-create',
    'r4a-mcp-object-search': 'execute-urban-object-search',
}


# Unlike minimum read times, these routes also have a fixed outer reservation.
CSV_CHAIN = frozenset({
    'row-model-pin', 'row-model-source', 'row-model-read', 'row-model-reconcile', 'row-model-propose',
    'codelist-pin-csv', 'codelist-source-chat', 'codelist-propose', 'row-model-assess', 'mcp-managed-file-review-read',
})


def read_seconds(route_id, current):
    seconds = OWNER_READ_SECONDS.get(BINDINGS.get(route_id, route_id))
    if route_id in CSV_CHAIN:
        return seconds
    if not seconds:
        return current
    # Row and vocabulary clones inherited the source adapter's installation placeholder.
    return max(seconds, current) if isinstance(current, int) else seconds


def align_owner_reads(resources):
    for item in resources:
        if item['kind'] != 'routes' or item['id'] not in OWNER_READ_SECONDS:
            continue
        upstream = item['body']['upstream']
        timeout = upstream.get('timeout')
        if timeout:  # no route override in some base profiles
            upstream['timeout'] = dict(timeout, read=read_seconds(item['id'], timeout['read']))
