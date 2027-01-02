return function(conf, ctx)
-- BEGIN OBJECT_URL
    local suffix = ngx.var.uri:sub(#ctx.matched_route.value.uri - 1)
    if suffix:match('^/[^/]+/oggetti/') then
        ngx.header['Access-Control-Allow-Origin'] = '*'
        ngx.header['Cache-Control'] = 'no-store'
        ngx.header['X-Content-Type-Options'] = 'nosniff'
        -- Disable nginx's own conditional and range filters as well as owner forwarding.
        for _, name in ipairs({'Range','If-Range','If-Match','If-None-Match','If-Modified-Since','If-Unmodified-Since'}) do
            ngx.req.clear_header(name)
        end
        if ngx.var.http_transfer_encoding or ngx.var.content_length and ngx.var.content_length ~= '0' then
            ngx.status = 400
            local message = __BAD_REQUEST__
            ngx.header['Content-Type'] = 'text/plain; charset=utf-8'
            ngx.header['Content-Length'] = #message
            if ngx.req.get_method() == 'HEAD' then ngx.send_headers() else ngx.print(message) end
            return ngx.exit(ngx.HTTP_OK)
        end
    end
-- END OBJECT_URL
    -- First hook of the route: the headers also cover the requests refused by the plugins that follow.
    local plugins = {}
    for i, item in ipairs(ctx.plugins) do plugins[i] = item end
    plugins[#plugins+1] = {name='ouf-open-data-headers', header_filter=function(_, request)
        ngx.header['X-Content-Type-Options'] = 'nosniff'
        if ngx.status == 429 and not ngx.header['Retry-After'] then
            ngx.header['Retry-After'] = tostring(request.matched_route.value.plugins['limit-count'].time_window)
            ngx.header['Cache-Control'] = 'no-store'
        end
    end}
    plugins[#plugins+1] = {}
    ctx.plugins = plugins

    -- One key for one client, whatever the spelling: a whole IPv4 address, also inside IPv6, or an IPv6 /64.
    -- An unreadable address leaves the key empty, and the streaming function refuses the request.
    local ip = require('resty.ipmatcher')
    local address = ngx.var.remote_addr
    local four, six = ip.parse_ipv4(address), nil
    if not four then six = ip.parse_ipv6(address) end
    if six and six[1] == 0 and six[2] == 0 and six[3] == 0xffff then four = six[4] end
    if four then ctx.var.ouf_open_data_client = string.format('4:%08x', four)
    elseif six then ctx.var.ouf_open_data_client = string.format('6:%08x%08x', six[1], six[2]) end
end
