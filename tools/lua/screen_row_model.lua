return function(conf, ctx)
    local labels = ctx.matched_route.value.labels
    local onboarding, semantic, mcp = labels['ouf-onboarding-workload'], labels['ouf-semantic-workload'],
        labels['ouf-mcp-workload']
    local function valid(client)
        return type(client) == 'string' and #client > 0 and not client:find('[%s%c]')
    end
    if ngx.var.ouf_source_api_tls_verified ~= '1'
        or not valid(onboarding) or not valid(semantic) or not valid(mcp)
        or onboarding == semantic or onboarding == mcp or semantic == mcp then return ngx.exit(503) end
end
