return function(conf, ctx)
    -- Only after OIDC verification. Preserve the bearer for independent owner checks.
    local route = ctx.matched_route.value
    local auth = ngx.var.http_authorization
    local raw = auth and auth:match('^[Bb]earer%s+[^.]+%.([%w_-]+)%.[^%s.]+$')
    if not raw then return ngx.exit(401) end
    raw = raw:gsub('-', '+'):gsub('_', '/')
    local claims = require('cjson.safe').decode(ngx.decode_base64(raw .. string.rep('=', (4-#raw%4)%4)) or '')
    local client = route.labels['ouf-update-client']
    if type(claims) ~= 'table' or claims.ouf_actor_type ~= 'SERVICE'
        or not client or (claims.azp or claims.client_id) ~= client
        or (claims.client_id and claims.client_id ~= client)
        or claims.tenant_id ~= route.labels['ouf-update-tenant']
        or claims.iss ~= route.plugins['openid-connect'].claim_validator.issuer.valid_issuers[1]
        or type(claims.exp) ~= 'number' or claims.exp <= ngx.time()
        or type(claims.scope) ~= 'string' then return ngx.exit(403) end
    local allowed = false
    for scope in claims.scope:gmatch('%S+') do
        if scope == route.labels['ouf-capability'] then allowed = true
        elseif scope:match('^ouf%.updates%.') then return ngx.exit(403) end
    end
    if not allowed then return ngx.exit(403) end
    for name in pairs(ngx.req.get_headers(0)) do
        if name:lower():sub(1,6) == 'x-ouf-' or name:lower() == 'cookie' then ngx.req.clear_header(name) end
    end
end
