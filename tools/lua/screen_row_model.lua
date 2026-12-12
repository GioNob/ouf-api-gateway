return function(conf, ctx)
    local labels = ctx.matched_route.value.labels
    if ngx.var.ouf_source_api_tls_verified ~= '1' then return ngx.exit(503) end
    local names = {'onboarding', 'semantic', 'mcp'}
    if labels['ouf-mediation'] == 'row-model-v2' then
        names = {'onboarding', 'semantic', 'mcp', 'ingestion', 'udp'}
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
