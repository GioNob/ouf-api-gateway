-- One bounded call. The caller holding the durable work item owns retry and reconciliation.
-- BEGIN AUTHORITY
--[[ LEGACY
__OWNER_EXIT__
__RETRY_AFTER__
--]]
-- END AUTHORITY
local function finish(status, data)
    ctx.ouf_d245_final = true
-- BEGIN AUTHORITY
    ngx.status = status
--[[ LEGACY
    ngx.status = owner_exit_status(status)
--]]
-- END AUTHORITY
    ngx.header['Cache-Control'] = 'no-store'
    ngx.header['Content-Type'] = 'application/json'
    ngx.print(data)
-- BEGIN AUTHORITY
    -- The 408 is already on the wire. An exit code of 408 would close the client socket.
    if status == 408 then return ngx.exit(200) end
-- END AUTHORITY
    return ngx.exit(ngx.status)
end
local function reject(status, reason)
-- BEGIN DISCOVERY_V2
    local error = {status='REJECTED', code=reason, retryable=false}
    if reason == 'MEANING_METADATA_STALE' and ctx.ouf_meaning_envelope then
        error.operationId = ctx.ouf_meaning_envelope.Arguments.meaningEvidence.operationId
    end
    return finish(status, canonical(error))
--[[ LEGACY
    return finish(status, canonical({status='REJECTED', code=reason}))
--]]
-- END DISCOVERY_V2
end
-- BEGIN AUTHORITY
local function pause(hint, quota, status)
    -- Preserve the owner's delta or HTTP date. Never reflect a malformed or repeated header.
    local seconds
    if type(hint) == 'string' and not hint:find('%c') then
        if hint:match('^%d+$') then
            seconds = math.min(tonumber(hint), 9007199254740991)
        elseif #hint <= 40 and ngx.parse_http_time then
            local date = ngx.parse_http_time(hint)
            if date then seconds = math.max(0, date - ngx.time()) end
        end
    end
    ngx.header['Retry-After'] = seconds and hint or '5'
    return finish(status or 503, canonical({status='WAITING', retryAfterSeconds=seconds or 5,
--[[ LEGACY
local function pause(hint, quota)
-- BEGIN DISCOVERY_V2
    local seconds = tonumber(retry_after(hint, '5'))
--[[ LEGACY
    local seconds = math.min(86400, tonumber(retry_after(hint, '5')))
--]]
-- END DISCOVERY_V2
    ngx.header['Retry-After'] = retry_after(hint, '5')
    return finish(quota and 429 or 503, canonical({status='WAITING', retryAfterSeconds=seconds,
--]]
-- END AUTHORITY
-- BEGIN DISCOVERY_V2
        retryable=true,
-- END DISCOVERY_V2
        code=quota and 'RATE_LIMITED' or wait_reason}))
end
local function call(node, timeout, request, deadline, limit)
-- BEGIN DISCOVERY_V2
    local function reply() return reject(403,denied_reason) end
    local function failed(transport,reason)
        transport:close()
        if reason == 'timeout' or reason == 'closed' or reason == 'connection refused'
            or reason == 'connection reset by peer' then return pause() end
        return reject(403,denied_reason)
    end
--[[ LEGACY
    local function reply() return pause() end
--]]
-- END DISCOVERY_V2
    __GATEWAY_CLIENT__
    local client = require('resty.http').new()
    if not client then return pause() end
    client:set_timeouts(timeout.connect*1000, timeout.send*1000, timeout.read*1000)
-- BEGIN DISCOVERY_V2
    local connected, err = client:connect({scheme='https', host=node.host, port=node.port, ssl_verify=true,
        ssl_server_name=node.host, ssl_cert=pem, ssl_key=key})
    if not connected then return failed(client,err) end
--[[ LEGACY
    if not client:connect({scheme='https', host=node.host, port=node.port, ssl_verify=true,
        ssl_server_name=node.host, ssl_cert=pem, ssl_key=key}) then client:close() return pause() end
--]]
-- END DISCOVERY_V2
    if ngx.time() >= deadline then client:close() return reject(403, denied_reason) end
-- BEGIN DISCOVERY_V2
    local response, failure = client:request(request)
    if not response then return failed(client,failure) end
--[[ LEGACY
    local response = client:request(request)
    if not response then client:close() return pause() end
--]]
-- END DISCOVERY_V2
    local status, h = response.status, response.headers
-- BEGIN AUTHORITY
    if status == 408 or status == 425 or status == 429 or status >= 500 and status <= 599 then
        client:close()
        return pause(h['Retry-After'], status == 429, status)
    end
    if status == 400 then client:close() return reject(400,'SEM_DISCOVERY_ARGUMENTS_INVALID') end
-- BEGIN DISCOVERY_PROOF
    if status ~= 200 and status ~= 409 then client:close() return reject(403,denied_reason) end
--[[ LEGACY
    if status ~= 200 then client:close() return reject(403,denied_reason) end
--]]
-- END DISCOVERY_PROOF
--[[ LEGACY
-- BEGIN DISCOVERY_V2
    if status == 408 or status == 425 or status == 429 or status >= 500 and status <= 599 then
--[[ LEGACY
    if status == 408 or status == 425 or status == 429 or status >= 500 then
--]]
-- END DISCOVERY_V2
        client:close()
        return pause(h['Retry-After'], status == 429)
    end
-- BEGIN DISCOVERY_V2
    if status == 400 then client:close() return reject(400,'SEM_DISCOVERY_ARGUMENTS_INVALID') end
    if status ~= 200 and status ~= 409 and status ~= 422 then
        client:close()
        return reject(403,denied_reason)
    end
-- END DISCOVERY_V2
--]]
-- END AUTHORITY
    local function read()
        local len, media = h['Content-Length'], h['Content-Type']
-- BEGIN AUTHORITY
        local transfer = h['Transfer-Encoding']
        if transfer and (type(transfer) ~= 'string' or transfer:lower() ~= 'chunked') then return end
-- END AUTHORITY
        if h['Content-Encoding'] or type(media) ~= 'string' or media:match('^([^;%s]+)') ~= 'application/json'
            or not response.body_reader or len and (h['Transfer-Encoding'] or type(len) ~= 'string'
            or not len:match('^%d+$') or tonumber(len) > limit) then return end
        local chunks, size = {}, 0
        while true do
-- BEGIN AUTHORITY
            if ngx.time() >= deadline then return end
-- END AUTHORITY
            local chunk, err = response.body_reader(math.min(16384, limit + 1 - size))
-- BEGIN DISCOVERY_V2
            if err then return nil,err end
--[[ LEGACY
            if err then return end
--]]
-- END DISCOVERY_V2
            if not chunk or #chunk == 0 then break end
            size = size + #chunk
            if size > limit then return end
            chunks[#chunks+1] = chunk
        end
        if not len or size == tonumber(len) then return table.concat(chunks) end
    end
-- BEGIN DISCOVERY_V2
    local raw, read_error = read()
    if read_error then return failed(client,read_error) end
--[[ LEGACY
    local raw = read()
--]]
-- END DISCOVERY_V2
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
-- BEGIN DISCOVERY_V2
    if not raw then return reject(403,denied_reason) end
--[[ LEGACY
    if not raw then return pause() end
--]]
-- END DISCOVERY_V2
    return {status=status, raw=raw, doc=document(raw)}
end
