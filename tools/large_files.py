"""Admit CSV files above 10000 rows in one release (--csv-max-rows).

The pinned contracts keep their numbers and their hashes. Only the graphs and the guards compiled for the routes change,
after every other option. Without the option nothing runs, so the bundle stays byte for byte the same.
"""
import json
import re

DEFAULT = 10_000
DEFAULT_CONCURRENCY = 2
# The counts of the contracts. The option stops earlier, see MOST_ROWS.
MOST = 1_000_000
# A candidate carries one hash and one group for each row. 16 MiB is also the default ceiling of Ingestion.
CANDIDATE_BYTES = 16 * 1024 * 1024
# Quoted, with their commas: 74 bytes of hash and a group name of 23. UDP counts the same 100 bytes for each copy.
ROW_BYTES = 100
# Everything else keeps the 2 MiB it has without the option.
OTHER_BYTES = 2 * 1024 * 1024
# The most rows whose candidate fits. A release never admits a number that its own checks would refuse.
MOST_ROWS = (CANDIDATE_BYTES - OTHER_BYTES) // ROW_BYTES
CANDIDATES = {
    'row-model-ingestion-mapping-compatibility': 1, 'row-model-udp-mapping-compatibility': 1,
    'codelist-check-i': 1, 'codelist-check-u': 1,
    'row-model-udp-onboarding-install': 2,  # once in the candidate and once beside it
}
ROW_LISTS = ('rowHashes', 'rowGroups')
# Observations are distinct values, not rows.
COUNT = r'(?!observationCount")\w+Count'
NESTED = r'\{(?:[^{}]|\{[^{}]*\})*\}'
COUNT_RULE = re.compile(rf'("{COUNT}":\{{[^{{}}]*?"maximum":){DEFAULT}\b')
LIST_RULE = re.compile(rf'("(?:{"|".join(ROW_LISTS)})":\{{(?:[^{{}}]|{NESTED})*?"maxItems":){DEFAULT}\b')
# Onboarding declares the usual limit, or the rows of a larger file.
FIXED = {'const': DEFAULT}
FIXED_RULE = re.compile(rf'("maxRows":)\{{"const":{DEFAULT}\}}')
COMPARISON = re.compile(rf'\b((?:receipt\.count >|a\.rowCount <=) ){DEFAULT}\b')


def declared(rows):
    return {'type': 'integer', 'minimum': DEFAULT, 'maximum': rows}


def widen(node, rows):
    """A count comes from Onboarding, which already admitted the file. The lists of rows follow the installation."""
    if isinstance(node, str):
        node = COMPARISON.sub(rf'\g<1>{MOST}', COUNT_RULE.sub(rf'\g<1>{MOST}', node))
        node = FIXED_RULE.sub(lambda found: found[1] + json.dumps(declared(rows), separators=(',', ':')), node)
        return LIST_RULE.sub(rf'\g<1>{rows}', node)
    if isinstance(node, list):
        return [widen(item, rows) for item in node]
    if not isinstance(node, dict):
        return node
    result = {}
    for name, value in node.items():
        value = widen(value, rows)
        if isinstance(value, dict):
            if re.fullmatch(COUNT, name) and value.get('maximum') == DEFAULT:
                value['maximum'] = MOST
            elif name in ROW_LISTS and value.get('maxItems') == DEFAULT:
                value['maxItems'] = rows
            elif name == 'maxRows' and value == FIXED:
                value = declared(rows)
        result[name] = value
    return result


def admission(concurrency, exchange, *, pool='ouf.csv.active'):
    # Each route has a separate compiled closure. package.loaded belongs to the worker Lua VM.
    busy = """ngx.status = 503
                ngx.header['Cache-Control'] = 'no-store'
                ngx.send_headers()
                """ if exchange else ''
    return f"""return function(conf, ctx)
    if ctx.ouf_csv_slot then return end
    local key = '{pool}'
    local limit = {concurrency}
    if (package.loaded[key] or 0) >= limit then
        local deadline = ngx.now() + 5
        repeat
            ngx.sleep(0.05)
            if ngx.now() >= deadline then
                ngx.header['Retry-After'] = '5'
                {busy}return ngx.exit(503)
            end
        until (package.loaded[key] or 0) < limit
    end
    -- APISIX runs log even when ngx.exit, errors, client aborts or timeouts skip the rest of the guard.
    local function release(_, request)
        if request.ouf_csv_slot then
            request.ouf_csv_slot = nil
            package.loaded[key] = math.max(0, package.loaded[key] - 1)
        end
    end
    -- Both serverless phases are occupied. Extend only this request's plugin/config pairs.
    local plugins = {{}}
    for i, item in ipairs(ctx.plugins) do plugins[i] = item end
    plugins[#plugins + 1] = {{name = 'ouf-csv-slot', log = release}}
    plugins[#plugins + 1] = {{}}
    ctx.plugins = plugins
    -- No yield between the capacity check and increment.
    ctx.ouf_csv_slot = true
    package.loaded[key] = (package.loaded[key] or 0) + 1
end"""


def admit_large_files(resources, rows, concurrency):
    for resource in resources:
        if resource['kind'] != 'routes':
            continue
        plugins = resource['body']['plugins'] = widen(resource['body']['plugins'], rows)
        copies = CANDIDATES.get(resource['id'])
        if not copies:
            continue
        pre = plugins['serverless-pre-function']
        pre['functions'].insert(0, admission(concurrency, resource['id'].startswith('codelist-')))
        limit, previous = copies * CANDIDATE_BYTES, plugins['client-control']['max_body_size']
        plugins['client-control']['max_body_size'] = limit
        if 'request-validation' in plugins:
            plugins['request-validation']['max_req_body_size'] = limit
        hook = plugins['serverless-post-function']
        hook['functions'] = [source.replace(f'"requestLimit":{previous}', f'"requestLimit":{limit}')
                             for source in hook['functions']]
