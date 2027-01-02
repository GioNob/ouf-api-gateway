-- Terminate access before sending headers. A single verified owner call, no redirect or retry.
local route = ctx.matched_route.value
local op = '__OP__'
local selection = op == 'destination-selection'
local search = selection or op == 'destinations'
local input = search and ctx.ouf_source_api_envelope or ctx.ouf_row_document
local limit = tonumber(route.labels['ouf-owner-response-limit'])
__VERSION_FAILURE__
local client
ctx.ouf_response_invalid = nil
__OWNER_EXIT__
local function reply(status, body, pause)
    if client then client:close() end
    ngx.status = owner_exit_status(status)
    ngx.header['Cache-Control'] = 'no-store'
    ngx.header['Content-Type'] = 'application/json'
    if waits(status) then ngx.header['Retry-After'] = delay(pause) end
    ngx.print(body or plain_failure(status))
    return ngx.exit(ngx.status)
end
if search then
    local request = document(ctx.ouf_source_api_body)
    if not request or type(request.Arguments) ~= 'table' or array(request.Arguments)
        or not selection and next(request.Arguments) then return reply(400) end
    limit = math.min(limit, input.MaxResultBytes)
end
-- The owner admits only the certificate of this Gateway. While it is being installed or renewed the work waits.
__GATEWAY_CLIENT__
client = require('resty.http').new()
local upstream = route.upstream
local node, timeout = upstream.nodes[1], upstream.timeout
if not client or #upstream.nodes ~= 1 or upstream.scheme ~= 'https' then return reply(503) end
client:set_timeouts(timeout.connect*1000, timeout.send*1000, timeout.read*1000)
local connected, reason = client:connect({scheme='https', host=node.host, port=node.port,
    ssl_verify=true, ssl_server_name=node.host, ssl_cert=pem, ssl_key=key})
if not connected then return reply(reason == 'timeout' and 504 or 502) end
local h = ngx.req.get_headers(0)
local headers = {Accept='application/json', ['Content-Type']='application/json'}
if search then
    headers['X-OUF-Source-Api-Receipt'] = h['x-ouf-source-api-receipt']
else
    if op == 'differences' then
        if not ctx.ouf_differences_receipt or ngx.time() >= ctx.ouf_differences_exp then return reply(403) end
        headers['X-OUF-UDP-Csv-Differences-Receipt'] = ctx.ouf_differences_receipt
    end
    headers.Authorization = h.authorization
    headers['X-OUF-Source-Binding'] = h['x-ouf-source-binding']
end
local response = client:request({method='POST', path=route.uri, headers=headers,
    body=search and ctx.ouf_source_api_body or ctx.ouf_row_body})
if not response then return reply(504) end
local status, fields = response.status, response.headers
local length, media = fields['Content-Length'], fields['Content-Type']
local readable = not fields['Content-Encoding'] and type(media) == 'string'
    and media:match('^([^;%s]+)') == 'application/json'
local function oversized()
    return reply(413, '{"code":"ROW_SIZE","status":"REJECTED"}')
end
if status >= 400 and status <= 599 then
    if search and status == 413 then return oversized() end
    local after = retry_after(fields['Retry-After'])
    local raw, size = whole(readable and response.body_reader, 4096)
    if length and (fields['Transfer-Encoding'] or type(length) ~= 'string'
        or not length:match('^%d+$') or size ~= tonumber(length)) then raw = nil end
    local verdict, body, pause = owner_failure(status, after, raw)
    if raw and not search and not waits(status) then
        -- A comparison that has ended says so with its own reference.
        local doc = document(raw)
        if doc and doc.code and matches(defs.result,doc)
            and (not input.comparisonRef or input.comparisonRef == doc.comparisonRef) then return reply(status,raw) end
    end
    return reply(verdict, body, pause)
end
if search and status == 200 and type(length) == 'string' and length:match('^%d+$')
    and tonumber(length) > limit then return oversized() end
if status ~= 200 or not readable or length and (fields['Transfer-Encoding'] or type(length) ~= 'string'
    or not length:match('^%d+$') or tonumber(length) > limit) then return reply(502) end
local raw, size = whole(response.body_reader, limit)
if search and size and size > limit then return oversized() end
if not raw or length and size ~= tonumber(length) then return reply(502) end
local function invalid()
    -- A broken transfer is not a verdict. Parsed contradictions remain readable.
    if json.decode(raw) == nil then return reply(503, nil, fields['Retry-After']) end
    if op == 'differences' then return reply(409, '{"code":"CSV_REF","status":"REJECTED"}') end
    if search then return reply(502) end
    ctx.ouf_response_invalid = true
    return reply(502, '{"code":"CSV_VERSION_RESPONSE_INVALID","status":"REJECTED"}')
end
if search then
    -- CodelistChatProjection.destinations exposes the selector and visibility instant only.
    if not ngx.re.find(raw, [[\A.*\z]], 'jsu') then return invalid() end
    local items = json.decode(raw)
    if selection then
        local asked = input.Arguments.selectionRef
        if type(items) ~= 'table' or array(items) or not unique_members(json,raw)
            or not matches(defs.answer,items) or asked and asked ~= items.selectionRef then return invalid() end
        return reply(200,raw)
    end
    if type(items) ~= 'table' or not array(items) or not unique_members(json,raw,nil,true)
        or not matches(defs.answer,items) then return invalid() end
    local seen = {}
    for _, item in ipairs(items) do
        if item.destination then
            local source = item.destination.sourceId
            local y,m,d,h,n,s = item.visibleSince:match('^(%d+)%-(%d+)%-(%d+)T(%d+):(%d+):(%d+)Z$')
            if not y or seen[source] then return invalid() end
            seen[source] = true
            y,m,d = tonumber(y),tonumber(m),tonumber(d)
            local leap = y%4 == 0 and (y%100 ~= 0 or y%400 == 0)
            local days = {31,leap and 29 or 28,31,30,31,30,31,31,30,31,30,31}
            if not days[m] or d < 1 or d > days[m] or tonumber(h)>23 or tonumber(n)>59 or tonumber(s)>59 then
                return invalid()
            end
        end
    end
    return reply(200,raw)
end
local doc = document(raw)
if not doc or not matches(defs.answer,doc) or doc.code
    or input.comparisonRef and input.comparisonRef ~= doc.comparisonRef
    or input.comparisonHash and input.comparisonHash ~= doc.comparisonHash then return invalid() end
if op == 'lists' then
    if input.groupNo ~= doc.groupNo or doc.lastRow ~= doc.firstRow + #doc.items - 1
        or hash(doc.items) ~= doc.itemsHash then return invalid() end
    for i, item in ipairs(doc.items) do
        if item.ordinal ~= doc.firstRow + i - 1 then return invalid() end
    end
elseif op == 'differences' then
    if input.offset ~= doc.offset or #doc.items > input.limit or doc.nextOffset ~= json.null
        and (#doc.items == 0 or doc.nextOffset ~= doc.offset + #doc.items) then return invalid() end
    for _, item in ipairs(doc.items) do
        local absent = item.action == 'KEPT' or item.action == 'CEASED'
        if absent ~= (item.ordinal == json.null) or (item.action == 'NEW') ~= (item.previous == json.null)
            or not absent and item.uncertain then return invalid() end
    end
elseif doc.state == 'RECEIVING' and size > 1048576 then return invalid() end
return reply(200,raw)
