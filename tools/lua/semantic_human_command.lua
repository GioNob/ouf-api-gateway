-- OIDC authenticates the unchanged bearer. Never accept a delegated dispatch.
-- BEGIN REFERENCES
--[[ LEGACY
return function(conf, ctx)
--]]
-- END REFERENCES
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
-- BEGIN REFERENCES
    if ngx.var.request_uri ~= ngx.var.uri or not unique_members(json, body) then return ngx.exit(400) end
    local command = json.decode(body)
    local def = type(command) == 'table' and command.definition
    if type(def) == 'table' and (def.contract == 'ReferenceDefinitionV1'
        or command.artifactType == 'RELATIONSHIP' and (def.profiles or def.inverseIri or def.definitionId
            or def.maxOut or def.maxIn)) then
        __PROFILES__
        __UNICODE__
        if not document(body) or not matches(defs.create, command) or not valid_profiles(def) then
            return ngx.exit(400)
        end
        for _, label in pairs(command.labels) do if not normal_key(label) then return ngx.exit(400) end end
    end
--[[ LEGACY
    local json = require('cjson.safe')
    local command = json.decode(body)
--]]
-- END REFERENCES
-- BEGIN DISCOVERY_V2
    if ngx.var.request_uri ~= ngx.var.uri or ngx.req.get_method() ~= 'POST'
        or type(headers['content-type']) ~= 'string'
        or headers['content-type']:match('^%s*([^;%s]+)') ~= 'application/json'
        or type(command) ~= 'table' then return ngx.exit(400) end
    ctx.ouf_adoption_body = body
--[[ LEGACY
    if type(command) ~= 'table' or not body:match('^%s*{') or command.Arguments ~= nil
        or command.CapabilityID ~= nil or command.Identity ~= nil then return ngx.exit(400) end
--]]
-- END DISCOVERY_V2
-- BEGIN REFERENCES
--[[ LEGACY
end
--]]
-- END REFERENCES
