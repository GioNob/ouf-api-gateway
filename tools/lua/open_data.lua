return function(conf, ctx)
    __OWNER_EXIT__
    __RETRY_AFTER__
    local route = ctx.matched_route.value
    local method = ngx.req.get_method()
    local allowed = {'Content-Type', 'Content-Length', 'ETag', 'Last-Modified', 'Content-Range',
                     'Accept-Ranges', 'Content-Disposition', 'Cache-Control', 'Retry-After',
                     'Access-Control-Allow-Origin'}
    local messages = __TEXTS__
    local function reject(status, retry, range)
        if ngx.headers_sent then return ngx.exit(ngx.ERROR) end
        local message = messages[status] or messages[503]
        for _, name in ipairs(allowed) do
            if name ~= 'Access-Control-Allow-Origin' then ngx.header[name] = nil end
        end
        ngx.status = owner_exit_status(status)
        ngx.header['Cache-Control'] = 'no-store'
        ngx.header['Content-Type'] = 'text/plain; charset=utf-8'
        ngx.header['Content-Length'] = #message
        ngx.header['Content-Range'] = range
        ngx.header['Retry-After'] = retry
        if method == 'HEAD' then ngx.send_headers() else ngx.print(message) end
        return ngx.exit(ngx.HTTP_OK)
    end

    -- The router uses the normalized URI. Only the exact original spelling is a capability.
    local raw = ngx.var.request_uri
-- BEGIN OBJECT_URL
    local object = ngx.var.uri:sub(#route.uri - 1):match('^/[^/]+/oggetti/') ~= nil
    if object then
        ngx.header['Access-Control-Allow-Origin'] = '*'
        ngx.header['X-Content-Type-Options'] = 'nosniff'
        ngx.header['Cache-Control'] = 'no-store'
        if method ~= 'GET' and method ~= 'HEAD' then return reject(405) end
    end
-- END OBJECT_URL
    if raw:find('?', 1, true) then return reject(400) end
    if (method ~= 'GET' and method ~= 'HEAD') or raw ~= ngx.var.uri
        or not ngx.re.find(raw, route.vars[1][3], 'j') then return reject(404) end
    if ngx.var.http_transfer_encoding or (ngx.var.content_length and ngx.var.content_length ~= '0') then
        return reject(400)
    end
    -- HTTP/2 DATA can arrive without Content-Length. client-control bounds this read.
    if ngx.req.http_version() >= 2 then
        ngx.req.read_body()
        if ngx.req.get_body_file() or ngx.req.get_body_data() then return reject(400) end
    end
    local suffix = raw:sub(#route.uri - 1)
    if not suffix:find('.', 1, true) then
        ngx.header['Content-Security-Policy'] = "default-src 'none'; script-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    end
    -- Build a new request. No client authority, forwarding chain, bearer, cookie or custom headers.
-- BEGIN OBJECT_URL
    local incoming = not object and ngx.req.get_headers(0) or {}
--[[ LEGACY
    local incoming = ngx.req.get_headers(0)
--]]
-- END OBJECT_URL
    local outgoing = {Connection='close'}
    for _, key in ipairs({'range', 'if-range', 'if-none-match', 'if-modified-since'}) do
        if incoming[key] and type(incoming[key]) ~= 'string' then return reject(400) end
        outgoing[key] = incoming[key]
    end

    local function positive(label, maximum)
        local value = route.labels[label]
        if type(value) ~= 'string' or not value:match('^[1-9]%d*$') then return end
        if tonumber(value) <= maximum then return tonumber(value) end
    end
    local duration = positive('ouf-duration', 86400)
    local per_address = positive('ouf-address-limit', 4096)
    local total = positive('ouf-total-limit', 4096)
    local slots = ngx.shared.ouf_open_data
    if not slots or not duration or not per_address or not total or per_address > total then
        return reject(503, '5')
    end

    -- Set by open_data_client.lua. Without a readable address no limit would hold.
    local address = ctx.var.ouf_open_data_client
    if not address then return reject(503, '5') end

    -- safe_add is atomic across workers and never evicts another download. Expire orphaned
    -- reservations after a worker crash. A late log hook must not delete a replacement.
    local watching = ngx.on_abort(function() ngx.exit(499) end)
    if not watching then return reject(503, '5') end
    -- The log hook gets its state as an argument. An aborted request loses the locals of its coroutine.
    local held = {expires=ngx.now() + duration}
    local function release(state)
        for _, key in ipairs(state) do
            if ngx.now() < state.expires then ngx.shared.ouf_open_data:delete(key) end
        end
    end
    local function reserve(prefix, limit)
        for i = 1, limit do
            local key = prefix .. i
            local ok, err = slots:safe_add(key, true, duration + 1)
            if ok then
                held[#held+1] = key
                return true
            end
            if err ~= 'exists' then return false end
        end
        return false
    end
    local plugins = {}
    for i, item in ipairs(ctx.plugins) do plugins[i] = item end
    plugins[#plugins+1] = {name='ouf-open-data-slots', log=release}
    plugins[#plugins+1] = held
    ctx.plugins = plugins
    if not reserve('ip:' .. address .. ':', per_address) then return reject(429, '1') end
    if not reserve('total:', total) then return reject(503, '5') end

    local function stream()
        local client = require('resty.http').new()
        -- A silent owner must not hold a slot for the whole download time.
        client:set_timeouts(5000, 30000, 30000)
        local node = route.upstream.nodes[1]
        local options = {scheme=route.upstream.scheme, host=node.host, port=node.port,
            ssl_verify=true, ssl_server_name=node.host}
        if options.scheme == 'https' then
            local reply = function(status) return status end
            __GATEWAY_CLIENT__
            options.ssl_cert, options.ssl_key = pem, key
        end
        local connected = client:connect(options)
        if not connected then return 503 end
        local response = client:request({method=method, path='/api/public/v1/open-data' .. suffix, headers=outgoing})
        if not response then client:close() return 503 end
        local status, headers = response.status, response.headers
-- BEGIN OBJECT_URL
        if object then
            local cjson = require('cjson.safe')
            __OBJECT_HANDLER__
        end
-- END OBJECT_URL
        -- The page of a withdrawn table stays readable and says so. A withdrawn file has only the fixed text.
        local media = headers['Content-Type']
        local withdrawn = status == 410 and not suffix:find('.', 1, true)
            and type(media) == 'string' and media:find('^text/html') ~= nil
        if status ~= 200 and status ~= 206 and status ~= 304 and not withdrawn then
            client:close()
            if status ~= 400 and status ~= 404 and status ~= 410 and status ~= 416
                and status ~= 408 and status ~= 425 and status ~= 429 and (status < 500 or status > 599) then
                status = 503
            end
            local retry = retry_after(headers['Retry-After'])
            local range = headers['Content-Range']
            if type(range) ~= 'string' or not range:match('^bytes %*/%d+$') then range = nil end
            if headers['Access-Control-Allow-Origin'] == '*' then ngx.header['Access-Control-Allow-Origin'] = '*' end
            return status, retry, range
        end
        ngx.status = owner_exit_status(status)
        for _, key in ipairs(allowed) do
            if type(headers[key]) == 'string' then ngx.header[key] = headers[key] end
        end
        if method == 'HEAD' or status == 304 then
            client:close()
            ngx.send_headers()
            return true
        end
        -- Do not wait for a full block before delivering the first byte.
        local size = 1
        while true do
            local chunk, err = response.body_reader(size)
            if err then client:close() return 503 end
            if not chunk then break end
            if #chunk > 0 then
                if not ngx.print(chunk) or not ngx.flush(true) then client:close() return 503 end
                size = 16384
            end
        end
        client:close()
        if not ngx.headers_sent then ngx.send_headers() end
        return true
    end

    -- A socket timeout alone resets on every read. Race the entire transfer, including
    -- downstream backpressure, against one deadline. No retries, redirects or keepalive pool.
    local timer = ngx.thread.spawn(function() ngx.sleep(duration) return 'deadline' end)
    local reader = ngx.thread.spawn(stream)
    local ok, status, retry, range = ngx.thread.wait(reader, timer)
    if status == 'deadline' then
        ngx.thread.kill(reader)
        return reject(503, '5')
    end
    ngx.thread.kill(timer)
    if ok and status == true then return ngx.exit(ngx.HTTP_OK) end
    if not ok then status, retry, range = 503, nil, nil end
    if status == 408 or status == 425 or status == 429 or status >= 500 then retry = retry or '5' end
    return reject(status, retry, range)
end
