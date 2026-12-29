-- OIDC authenticates the unchanged bearer. Never accept a delegated dispatch.
return function(conf, ctx)
    local headers, err = ngx.req.get_headers(0)
    if err or type(headers.authorization) ~= 'string' then return ngx.exit(401) end
    for name in pairs(headers) do
        local lower = name:lower():gsub('_','-')
        if lower:sub(1,6) == 'x-ouf-' or lower == 'cookie' or lower == 'x-access-token'
            or lower == 'x-id-token' or lower == 'x-userinfo' or lower == 'x-tool-attempt-id' then
            ngx.req.clear_header(name)
        end
    end
    if headers['content-encoding'] then return ngx.exit(415) end
    local key = headers['idempotency-key']
    if key ~= nil or not ngx.var.uri:match('/read$') then
        if type(key) ~= 'string' or #key > 128 or not key:match('^[%w._:%-]+$') then return ngx.exit(400) end
    end
    local body = require('apisix.core').request.get_body(65536)
    if not body then return ngx.exit(413) end
    local json = require('cjson.safe')
    local command = json.decode(body)
    if type(command) ~= 'table' or not body:match('^%s*{') or command.Arguments ~= nil
        or command.CapabilityID ~= nil or command.Identity ~= nil then return ngx.exit(400) end
end
