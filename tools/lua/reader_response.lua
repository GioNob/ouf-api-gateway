-- Last access hook. A body filter would see the bytes only after sending 200.
local route = ctx.matched_route.value
local pin = route.labels['ouf-action'] == 'pin'
local compact = pin and not ctx.ouf_technical_pin
local limit = tonumber(route.labels[compact and 'ouf-mcp-response-limit' or 'ouf-owner-response-limit'])
__READER_COUNTS__
local function valid(raw)
    local _, _, invalid = ngx.re.find(raw, '.', 'su')
    if invalid then return false end
    local json = require('cjson.safe').new()
    json.decode_array_with_array_mt(true)
    local doc = json.decode(raw)
    local capture = {key='readerProofs'}
    if type(doc) ~= 'table' or not unique_members(json, raw, nil, true, capture) then return false end
    local schema = json.decode([==[__READER_SCHEMA__]==])
    if not require('apisix.core').schema.check(schema, doc) then return false end
    local proofs = doc.readerProofs
    local owner = doc.source or doc
    if pin then
        local a = ctx.ouf_pin_selectors
        if not a or doc.unitProfileRef.profileId ~= a.profileId
            or doc.unitProfileRef.profileVersion ~= tonumber(a.profileVersion)
            or (a.practiceRef and (doc.practiceRef ~= a.practiceRef or not doc.typedColumns))
            then return false end
        local c = doc.contracts
        if c[1] ~= 'ouf.row-model.v2' or c[2] ~= 'ouf.mapping-bundle.v1' or c[3] ~= 'ouf.lot-outcome.v1'
            or (proofs ~= nil) ~= (not compact and doc.typedColumns ~= nil) then return false end
        for _, name in ipairs({'classifications','points','sharedLists'}) do
            if getmetatable(doc[name]) ~= json.array_mt then return false end
        end
    else
        local names = {}
        local projection, observed = owner.projection, owner.observed
        for i, name in ipairs(projection.header) do
            local column, counts = projection.columns[name], observed.columns[name]
            if names[name] or not column or column.description ~= name or not counts
                or column.nullable ~= (counts.nullCount > 0)
                or (proofs and counts.nullCount ~= proofs.columns[i].nullCount) then return false end
            names[name] = true
        end
        for _, map in ipairs({projection.columns, observed.columns}) do
            for name in pairs(map) do if not names[name] then return false end end
        end
        if proofs and (#projection.header ~= #proofs.columns or observed.rowCount ~= proofs.rowCount)
            then return false end
    end
    if not proofs then return true end
    if not capture.last or capture.last - capture.first + 1 > 262144
        or proofs.fileHash ~= (pin and owner.fileHash or owner.observed.fileHash)
        or (pin and proofs.profileHash ~= owner.profileHash) then return false end
    for key, value in pairs(owner.unitProfileRef) do
        if proofs.unitProfileRef[key] ~= value then return false end
    end
    for i, column in ipairs(proofs.columns) do
        if column.ordinal ~= i-1 or column.nullCount + column.blankCount + column.nonNullCount ~= proofs.rowCount
            or not column_counts(proofs.contract, column) then return false end
    end
    return true
end

-- Use only the installed owner and screened headers. Never relay diagnostics.
local client = require('resty.http').new()
local function reply(status, body)
    if client then client:close() end
    ngx.status = status
    ngx.header['Cache-Control'] = 'no-store'
    ngx.header.content_type = 'application/json'
    ngx.print(body)
    return ngx.exit(status)
end
local function unavailable()
    ngx.header['Retry-After'] = '5'
    return reply(503, '{"code":"SOURCE_UNAVAILABLE"}')
end
local function size_error()
    return reply(413, '{"code":"ROW_SIZE"}')
end
local upstream = route.upstream
local node, timeout = upstream.nodes[1], upstream.timeout
if not client or #upstream.nodes ~= 1 or upstream.scheme ~= 'https' then return unavailable() end
client:set_timeouts(timeout.connect * 1000, timeout.send * 1000, timeout.read * 1000)
do
    local reply = unavailable
    __GATEWAY_CLIENT__
    if not client:connect({scheme='https', host=node.host, port=node.port, ssl_verify=true, ssl_server_name=node.host,
        ssl_cert=pem, ssl_key=key}) then
        return unavailable()
    end
end
local headers = ngx.req.get_headers(0)
local response = client:request({method='GET', path=ngx.var.request_uri,
    headers={Accept='application/json', Authorization=headers.authorization,
        ['X-OUF-Source-Api-Receipt']=headers['x-ouf-source-api-receipt'],
        ['X-Correlation-ID']=headers['x-correlation-id']}})
if not response then return unavailable() end
local h, status = response.headers, response.status
if status >= 400 and status <= 599 then
    if status == 408 or status == 425 or status == 429 or status >= 500 then
        local after = h['Retry-After']
        ngx.header['Retry-After'] = type(after) == 'string' and after:match('^[1-9]%d*$') or '5'
    end
    return reply(status, '{"code":"OWNER_REQUEST_FAILED"}')
end
local length = h['Content-Length']
if status ~= 200 or length == '0' then return reply(502, '{"code":"INVALID_OWNER_EVIDENCE"}') end
if not response.body_reader then return unavailable() end
if type(length) ~= 'string' or not length:match('^[1-9]%d*$') or tonumber(length) > limit
    or h['Content-Encoding'] or h['Transfer-Encoding'] then return size_error() end
local chunks, size = {}, 0
while true do
    local chunk, err = response.body_reader(math.min(16384, tonumber(length) + 1 - size))
    if err then return unavailable() end
    if not chunk or #chunk == 0 then break end
    size = size + #chunk
    if size > tonumber(length) then return size_error() end
    chunks[#chunks+1] = chunk
end
if size ~= tonumber(length) then return unavailable() end
local raw = table.concat(chunks)
local ok, accepted = pcall(valid, raw)
if not ok or not accepted then return reply(502, '{"code":"INVALID_OWNER_EVIDENCE"}') end
return reply(200, raw)
