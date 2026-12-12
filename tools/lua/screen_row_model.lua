return function(conf, ctx)
    local labels = ctx.matched_route.value.labels
    local headers, err = ngx.req.get_headers(0)
    if err then return ngx.exit(400) end
    for name, value in pairs(headers) do
        if type(value) ~= 'string' then return ngx.exit(400) end
    end
    if ngx.var.ouf_source_api_tls_verified ~= '1' then return ngx.exit(503) end
    local names = {'onboarding', 'semantic', 'mcp'}
    if labels['ouf-mediation'] == 'row-model-v2' then
        names = {'onboarding', 'semantic', 'mcp', 'ingestion', 'udp'}
        if labels['ouf-authorization-workload'] then names[#names+1] = 'authorization' end
        if labels['ouf-caller'] ~= 'human' and ngx.var.ssl_client_verify ~= 'SUCCESS' then
            return ngx.exit(403)
        end
    end
    local seen = {}
    for _, name in ipairs(names) do
        local client = labels['ouf-' .. name .. '-workload']
        if type(client) ~= 'string' or #client == 0 or client:find('[%s%c]') or seen[client] then
            return ngx.exit(503)
        end
        seen[client] = true
    end
end
