-- OIDC authenticates the person. Only the Gateway may supply MCP identity.
return function(conf, ctx)
    local headers, err = ngx.req.get_headers(0)
    if err or type(headers.authorization) ~= 'string' then return ngx.exit(401) end
    for name in pairs(headers) do
        local key = name:lower():gsub('_', '-')
        if key:sub(1, 6) == 'x-ouf-' or key == 'cookie' or key == 'x-access-token'
            or key == 'x-id-token' or key == 'x-userinfo' or key == 'x-tool-attempt-id'
            or key == 'idempotency-key' then ngx.req.clear_header(name) end
    end
    if headers['content-encoding'] then return ngx.exit(415) end
    local raw = ngx.var.request_uri
    if ngx.req.get_method() == 'GET' then
        local length = headers['content-length']
        if headers['transfer-encoding'] or (length and length ~= '0') then return ngx.exit(413) end
        if raw == ngx.var.uri then return end
        local path, query = raw:match('^([^?]+)%?(.+)$')
        if path ~= ngx.var.uri then return ngx.exit(400) end
        local size, rest = query:match('^limit=[1-8]&maxBytes=([1-9]%d?%d?%d?)(.*)$')
        if not size or tonumber(size) > 8192 then return ngx.exit(400) end
        if rest ~= '' then
            local token = rest:match('^&cursor=([%w._~*+%%-]+)$')
            if not token or not cursor(token,8192) then return ngx.exit(400) end
        end
    else
        if raw ~= ngx.var.uri then return ngx.exit(400) end
        if headers['content-type'] ~= 'application/json' then return ngx.exit(415) end
        local limit = ctx.matched_route.value.plugins['client-control'].max_body_size
        local body = require('apisix.core').request.get_body(limit)
        if not body or #body > limit then return ngx.exit(413) end
        -- MCP checks the revision and commandKey against the original bytes.
        if not body:match('^%s*{') then return ngx.exit(400) end
    end
end
