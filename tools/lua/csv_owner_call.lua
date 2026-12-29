-- Use only the installed owner and screened headers. Never relay diagnostics.
local client = require('resty.http').new()
__OWNER_EXIT__
local function reply(status, body)
    if client then client:close() end
    ngx.status = owner_exit_status(status)
    ngx.header['Cache-Control'] = 'no-store'
    ngx.header['Content-Type'] = 'application/json'
    ngx.print(body)
    return ngx.exit(ngx.status)
end
local function unavailable()
    ngx.header['Retry-After'] = '5'
    return reply(503, '{"code":"SOURCE_UNAVAILABLE"}')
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
local response = client:request(request)
if not response then return unavailable() end
local h, status = response.headers, response.status
if status >= 400 and status <= 599 then
    if status == 408 or status == 425 or status == 429 or status >= 500 then
        __RETRY_AFTER__
        local after = h['Retry-After']
        ngx.header['Retry-After'] = retry_after(after, '5')
    end
    if (status == 400 or status == 403 or status == 409 or status == 422) and response.body_reader
        and not h['Content-Encoding'] and not h['Transfer-Encoding'] then
        __CSV_CHAT_ERRORS__
        local function reason()
            local length = tonumber(h['Content-Length'])
            if not length or length < 1 or length > 65536 then return end
            local chunks, size = {}, 0
            while size < length do
                local chunk, err = response.body_reader(length - size)
                if err or not chunk or #chunk == 0 then return end
                size = size + #chunk
                chunks[#chunks+1] = chunk
            end
            local doc = size == length and owner_error(table.concat(chunks))
            if status == 403 and not denied_by_owner(doc) then return end
            if status == 422 and doc and doc.state == 'RETURNED' then
                local envelope = ctx.ouf_source_api_envelope
                local answer = returned_rows(doc, envelope and envelope.Arguments, limit)
                if answer then return answer end
            end
            if doc and public_codes[doc.code] then
                return canonical({code=doc.code,reason=reader_reason[doc.code]})
            end
        end
        local ok, safe = pcall(reason)
        if ok and safe and #safe <= limit then return reply(status, safe) end
    end
    if status == 403 then
        __RETRY_AFTER__
        ngx.header['Retry-After'] = retry_after(h['Retry-After'], '5')
        return reply(503, '{"code":"SOURCE_UNAVAILABLE"}')
    end
    return reply(status, '{"code":"OWNER_REQUEST_FAILED"}')
end
local length = h['Content-Length']
if status ~= 200 or length == '0' then return reply(502, '{"code":"INVALID_OWNER_EVIDENCE"}') end
if not response.body_reader then return unavailable() end
if type(length) ~= 'string' or not length:match('^[1-9]%d*$') or tonumber(length) > limit
    or h['Content-Encoding'] or h['Transfer-Encoding'] then return unavailable() end
local chunks, size = {}, 0
while true do
    local chunk, err = response.body_reader(math.min(16384, tonumber(length) + 1 - size))
    if err then return unavailable() end
    if not chunk or #chunk == 0 then break end
    size = size + #chunk
    if size > tonumber(length) then return unavailable() end
    chunks[#chunks+1] = chunk
end
if size ~= tonumber(length) then return unavailable() end
local raw = table.concat(chunks)
local ok, accepted = pcall(valid, raw)
if not ok or not accepted then
    local reason = 'Stato o riferimenti della pratica non coerenti.'
    if route.labels['ouf-action'] == 'pin' then reason = 'Profilo o decisioni sulle colonne incoerenti.'
    elseif route.labels['ouf-action'] == 'source' then reason = 'Sorgente o prove dei lettori incoerenti.' end
    return reply(502, '{"code":"INVALID_OWNER_EVIDENCE","reason":"'..reason..'"}')
end
return reply(200, raw)
