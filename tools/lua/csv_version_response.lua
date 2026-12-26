-- Terminate access before sending headers. A single verified owner call, no redirect or retry.
local route = ctx.matched_route.value
local op = '__OP__'
local search = op == 'destinations'
local input = search and ctx.ouf_source_api_envelope or ctx.ouf_row_document
local limit = tonumber(route.labels['ouf-owner-response-limit'])
if search then
    local request = document(ctx.ouf_source_api_body)
    if not request or type(request.Arguments) ~= 'table' or array(request.Arguments)
        or next(request.Arguments) then return ngx.exit(400) end
    limit = math.min(limit, input.MaxResultBytes)
end
local client = require('resty.http').new()
local function reply(status, body)
    if client then client:close() end
    ngx.status = status
    ngx.header['Cache-Control'] = 'no-store'
    ngx.header.content_type = 'application/json'
    if body then ngx.print(body) else ngx.send_headers() end
    return ngx.exit(status)
end
local upstream = route.upstream
local node, timeout = upstream.nodes[1], upstream.timeout
if not client or #upstream.nodes ~= 1 or upstream.scheme ~= 'https' then return reply(503) end
client:set_timeouts(timeout.connect*1000, timeout.send*1000, timeout.read*1000)
local connected, reason = client:connect({scheme='https', host=node.host, port=node.port,
    ssl_verify=true, ssl_server_name=node.host})
if not connected then return reply(reason == 'timeout' and 504 or 502) end
local h = ngx.req.get_headers(0)
local headers = {Accept='application/json', ['Content-Type']='application/json'}
if search then
    headers['X-OUF-Source-Api-Receipt'] = h['x-ouf-source-api-receipt']
else
    headers.Authorization = h.authorization
    headers['X-OUF-Source-Binding'] = h['x-ouf-source-binding']
end
local response = client:request({method='POST', path=route.uri, headers=headers,
    body=search and ctx.ouf_source_api_body or ctx.ouf_row_body})
if not response then return reply(504) end
local status, fields = response.status, response.headers
local failed = status >= 400 and status <= 599
if status ~= 200 and not failed then return reply(502) end
local invalid = failed and status or 502
if failed then
    ngx.header['Retry-After'] = fields['Retry-After']
    limit = 4096
end
local length = fields['Content-Length']
if not response.body_reader or fields['Content-Encoding'] or
    type(fields['Content-Type']) ~= 'string' or fields['Content-Type']:match('^([^;%s]+)') ~= 'application/json' or
    length and (fields['Transfer-Encoding'] or type(length) ~= 'string'
        or not length:match('^%d+$') or tonumber(length) > limit) then return reply(invalid) end
local parts, size = {}, 0
while true do
    local part, err = response.body_reader(math.min(16384,limit+1-size))
    if err then return reply(invalid) end
    if not part or #part == 0 then break end
    size = size + #part
    if size > limit then return reply(invalid) end
    parts[#parts+1] = part
end
if length and size ~= tonumber(length) then return reply(invalid) end
local raw = table.concat(parts)
if search and not failed then
    -- CsvVersionDestinations.list returns an array. Keep only the closed selector and display name.
    if not ngx.re.find(raw, [[\A.*\z]], 'jsu') then return reply(502) end
    local items = json.decode(raw)
    if type(items) ~= 'table' or not array(items) or not unique_members(json,raw,nil,true)
        or not matches(defs.answer,items) then return reply(502) end
    return reply(200,raw)
end
local doc = document(raw)
if not doc then return reply(invalid) end
if failed then
    -- Never reflect arbitrary diagnostics, including free-form instructions.
    if matches(defs.failure,doc) then
        if doc.code == 'CSV_RENAME' then
            doc.instruction = 'Conferma quale colonna ha cambiato nome'
        elseif doc.code == 'CSV_KEY_CHANGE' then
            doc.instruction = 'Ripristina la chiave e i ruoli precedenti. Se hai un altro elenco, crealo come elenco distinto'
        end
        return reply(status,canonical(doc))
    end
    if not search and doc.code and matches(defs.result,doc)
        and (not input.comparisonRef or input.comparisonRef == doc.comparisonRef) then return reply(status,raw) end
    return reply(status)
end
if not matches(defs.answer,doc) or doc.code
    or input.comparisonRef and input.comparisonRef ~= doc.comparisonRef
    or input.comparisonHash and input.comparisonHash ~= doc.comparisonHash then return reply(502) end
if op == 'lists' then
    if input.groupNo ~= doc.groupNo or doc.lastRow ~= doc.firstRow + #doc.items - 1
        or hash(doc.items) ~= doc.itemsHash then return reply(502) end
    for i, item in ipairs(doc.items) do
        if item.ordinal ~= doc.firstRow + i - 1 then return reply(502) end
    end
elseif op == 'differences' then
    if input.offset ~= doc.offset or #doc.items > input.limit or doc.nextOffset ~= json.null
        and (#doc.items == 0 or doc.nextOffset ~= doc.offset + #doc.items) then return reply(502) end
elseif doc.state == 'RECEIVING' and size > 1048576 then return reply(502) end
return reply(200,raw)
