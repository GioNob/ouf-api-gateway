-- One bounded call. The caller holding the durable work item owns retry and reconciliation.
__OWNER_EXIT__
__RETRY_AFTER__
local function finish(status, data)
    ctx.ouf_d245_final = true
    ngx.status = owner_exit_status(status)
    ngx.header['Cache-Control'] = 'no-store'
    ngx.header['Content-Type'] = 'application/json'
    ngx.print(data)
    return ngx.exit(ngx.status)
end
local function reject(status, reason)
    return finish(status, canonical({status='REJECTED', code=reason}))
end
local function pause(hint, quota)
    local seconds = math.min(86400, tonumber(retry_after(hint, '5')))
    ngx.header['Retry-After'] = tostring(seconds)
    return finish(quota and 429 or 503, canonical({status='WAITING', retryAfterSeconds=seconds,
        code=quota and 'RATE_LIMITED' or wait_reason}))
end
local function call(node, timeout, request, deadline, limit)
    local function reply() return pause() end
    __GATEWAY_CLIENT__
    local client = require('resty.http').new()
    if not client then return pause() end
    client:set_timeouts(timeout.connect*1000, timeout.send*1000, timeout.read*1000)
    if not client:connect({scheme='https', host=node.host, port=node.port, ssl_verify=true,
        ssl_server_name=node.host, ssl_cert=pem, ssl_key=key}) then client:close() return pause() end
    if ngx.time() >= deadline then client:close() return reject(403, denied_reason) end
    local response = client:request(request)
    if not response then client:close() return pause() end
    local status, h = response.status, response.headers
    if status == 408 or status == 425 or status == 429 or status >= 500 then
        client:close()
        return pause(h['Retry-After'], status == 429)
    end
    local function read()
        local len, media = h['Content-Length'], h['Content-Type']
        if h['Content-Encoding'] or type(media) ~= 'string' or media:match('^([^;%s]+)') ~= 'application/json'
            or not response.body_reader or len and (h['Transfer-Encoding'] or type(len) ~= 'string'
            or not len:match('^%d+$') or tonumber(len) > limit) then return end
        local chunks, size = {}, 0
        while true do
            local chunk, err = response.body_reader(math.min(16384, limit + 1 - size))
            if err then return end
            if not chunk or #chunk == 0 then break end
            size = size + #chunk
            if size > limit then return end
            chunks[#chunks+1] = chunk
        end
        if not len or size == tonumber(len) then return table.concat(chunks) end
    end
    local raw = read()
    client:close()
    if ngx.time() >= deadline then return reject(403, denied_reason) end
    if status == 401 or status == 403 then
        local denial = raw and document(raw)
        if status == 403 and denied_reason == 'REFERENCE_AUTHORITY' and type(denial) == 'table'
-- BEGIN REFERENCES
            and ctx.ouf_row_document.contract ~= 'ReferenceKeysV1'
            and ctx.ouf_row_document.contract ~= 'ReferenceCandidatesV1'
-- END REFERENCES
            and denial.code == 'REFERENCE_TARGET_DENIED' then return reject(403,denial.code) end
        return reject(403, denied_reason)
    end
    if not raw then return pause() end
    return {status=status, raw=raw, doc=document(raw)}
end
