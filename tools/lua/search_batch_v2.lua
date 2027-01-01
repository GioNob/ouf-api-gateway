-- Only the CSV release installs this access hook, after delegation and signing.
if a.contract == 'ouf.semantic.published-batch.v1' then
    if not unique_members(cjson, body) then return fail(400) end
    return
end

__READER_COUNTS__
local function counts(s)
    local available = a.rowCount - s.nullCount
    if s.distinctCount > available then return false end
    local r = s.readers
    if not r then return true end
    local contract = reader_contract(r)
    return contract and a.rowCount <= 10000 and r.blankCount + r.nonNullCount == available
        and column_counts(contract, r)
end
local function invalid()
    ngx.status = 400
    ngx.header.content_type = 'application/json'
    ngx.say('{"code":"SEM_BATCH_ARGUMENTS_INVALID","reason":"Contratto o riepiloghi delle colonne incoerenti."}')
    return ngx.exit(400)
end
if a.contract ~= 'ouf.semantic.published-batch.v2' or not unique_members(cjson, body, nil, true) then return invalid() end
for _, intent in ipairs(a.intents) do
    if a.rowCount and not counts(intent.summary) then return invalid() end
end

local function ordered(left, right)
    if left.score ~= right.score then return left.score > right.score end
    if #left.path ~= #right.path then return #left.path < #right.path end
    for i, iri in ipairs(left.path) do
        if iri ~= right.path[i] then return iri < right.path[i] end
    end
    return true
end

local function distinct(values)
    local seen = {}
    for _, value in ipairs(values) do
        if seen[value] then return false end
        seen[value] = true
    end
    return true
end

local function valid(raw)
    local _, _, err = ngx.re.find(raw, '.', 'su')
    if err then return false end
    local json = require('cjson.safe').new()
    json.decode_invalid_numbers(false)
    json.decode_array_with_array_mt(true)
    local doc = json.decode(raw)
    if type(doc) ~= 'table' or not unique_members(json, raw, nil, true) then return false end
    local schema = json.decode([==[__OUTPUT__]==])
    if not require('apisix.core').schema.check(schema, doc)
        or doc.publicationSetId ~= a.publicationSetId or #doc.results ~= #a.intents then return false end
    for index, result in ipairs(doc.results) do
        local hits = result.hits
        if result.intentId ~= a.intents[index].intentId or getmetatable(hits) ~= json.array_mt
            or #hits > a.limitPerIntent or (result.hasMore and #hits < a.limitPerIntent) then return false end
        local readers = a.intents[index].summary.readers
        local known = a.rowCount and READER_PROOFS[reader_contract(readers)]
            or readers and {[readers.reader]=true} or {}
        local seen = {}
        for j, hit in ipairs(hits) do
            local path = hit.path
            if (hit.unit or hit.vocabularyRef) and a.includeTermDetails ~= true then return false end
            -- The answer reads the column only with a reader of its own contract.
            if hit.reader ~= 'IDENTITY' and not known[hit.reader] then return false end
            if not distinct(path) or not distinct(hit.reasons)
                or #path > a.maxDepth + 1 or path[#path] ~= hit.semanticId
                or (j > 1 and not ordered(hits[j-1], hit)) then return false end
            local key = json.encode(path) .. hit.revisionId
            if seen[key] then return false end
            seen[key] = true
        end
    end
    return true
end

-- A body filter cannot replace an already committed 200. Contact only the
-- bound owner, with the original signed bytes and the screened headers.
local client = require('resty.http').new()
__OWNER_EXIT__
local function reply(status, data)
    if client then client:close() end
    ngx.header.content_type = 'application/json'
    ngx.header['Cache-Control'] = 'no-store'
    ngx.status = owner_exit_status(status)
    ngx.print(data)
    return ngx.exit(ngx.status)
end
local function malformed()
    return reply(502, '{"code":"SEM_BATCH_RESPONSE_INVALID","reason":"Risultati non conformi agli intenti, ai lettori o ai dettagli richiesti."}')
end
local function unavailable()
    ngx.header['Retry-After'] = '5'
    return reply(503, '{"code":"SEM_BATCH_UNAVAILABLE"}')
end
local upstream = ctx.matched_route.value.upstream
local node, timeout = upstream.nodes[1], upstream.timeout
if not client or #upstream.nodes ~= 1 or (upstream.scheme ~= 'http' and upstream.scheme ~= 'https') then return unavailable() end
client:set_timeouts(timeout.connect * 1000, timeout.send * 1000, timeout.read * 1000)
local options = {scheme=upstream.scheme, host=node.host, port=node.port,
    ssl_verify=true, ssl_server_name=node.host}
if options.scheme == 'https' then
    local reply = unavailable
    __GATEWAY_CLIENT__
    options.ssl_cert, options.ssl_key = pem, key
end
if not client:connect(options) then return unavailable() end
local response = client:request({method='POST', path=receipt.path, body=body, headers={
    ['Content-Type']='application/json', ['X-Correlation-ID']=e.CorrelationID,
    ['Idempotency-Key']=e.IdempotencyKey, ['X-Tool-Attempt-ID']=e.AttemptID,
    ['X-OUF-Semantic-Read-Receipt']=encoded..'.'..encode64(signed)}})
if not response then return unavailable() end
local h, status = response.headers, response.status
local limit = math.min(e.MaxResultBytes or 262144, 262144)
__RETRY_AFTER__
local wait = status == 408 or status == 425 or status == 429 or status >= 500 and status <= 599
if status >= 400 then ngx.header['Retry-After'] = retry_after(h['Retry-After'], wait and '5' or nil) end
local function incomplete(interrupted)
    if wait then return reply(status, '{"code":"SEM_BATCH_REQUEST_FAILED"}') end
    if interrupted then return unavailable() end
    return malformed()
end
if not response.body_reader or h['Content-Encoding'] or (status ~= 200 and (status < 400 or status > 599))
    or (h['Content-Length'] and (not tonumber(h['Content-Length']) or tonumber(h['Content-Length']) > limit))
    then return incomplete() end
local chunks, size = {}, 0
while true do
    local chunk, read_err = response.body_reader(math.min(16384, limit + 1 - size))
    if read_err then return incomplete(true) end
    if not chunk or #chunk == 0 then break end
    size = size + #chunk
    if size > limit then return incomplete() end
    chunks[#chunks+1] = chunk
end
if h['Content-Length'] and size ~= tonumber(h['Content-Length']) then return incomplete(size < tonumber(h['Content-Length'])) end
local data = table.concat(chunks)
if status == 200 then
    local ok, accepted = pcall(valid, data)
    if not ok or not accepted then return malformed() end
else
    -- MCP column_search and catalogConflict. RESPONSE_INVALID belongs to this gateway only.
    local allowed = cjson.decode([==[__BATCH_DIAGNOSTICS__]==])
    local ok, doc = pcall(cjson.decode, data)
    local code = ok and type(doc) == 'table' and doc.code
    if status == 409 and size == 0 then
        -- Semantic ProblemHandler.rowConflict sends a bodyless conflict on publication drift.
        code = 'SEM_BATCH_CATALOG_CHANGED'
    elseif allowed[code] ~= status or not unique_members(cjson, data, nil, true) then
        code = 'SEM_BATCH_REQUEST_FAILED'
    end
    data = '{"code":"' .. code .. '"}'
end
return reply(status, data)
