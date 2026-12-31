local headers, err = ngx.req.get_headers(0)
if err then return reject(400, 'INVALID_TOOL_ARGUMENTS') end
if ngx.req.get_method() ~= 'POST' or ngx.var.request_uri ~= route.uri
    or headers['transfer-encoding'] or headers['content-encoding'] or headers.expect
    or type(headers['content-type']) ~= 'string'
    or headers['content-type']:match('^%s*([^;%s]+)') ~= 'application/json' then
    return reject(400, 'INVALID_TOOL_ARGUMENTS')
end
local ceiling = route.plugins['client-control'].max_body_size
local core = require('apisix.core')
local body = core.request.get_body(ceiling)
if not body or #body > ceiling then return reject(413, 'INVALID_TOOL_ARGUMENTS') end
local e = core.json.decode(body)
if type(e) ~= 'table' or type(e.Identity) ~= 'table' or type(e.Arguments) ~= 'table' then
    return reject(400, 'INVALID_TOOL_ARGUMENTS')
end
local sensitive = {authorization=true,authorizationheader=true,apikey=true,accesstoken=true,refreshtoken=true,
    clientsecret=true,credential=true,credentials=true,credentialref=true,headers=true,origin=true,
    endpoint=true,password=true,privatekey=true,secret=true,token=true,bearer=true,cookie=true,url=true}
local function secret_value(value)
    local lower = value:lower()
    return lower:find('^%s*bearer%s+') or lower:find('^%s*basic%s+') or lower:find('^%s*secret://')
        or value:find('-----BEGIN ',1,true) or value:match('^eyJ[%w_-]+%.eyJ[%w_-]+%.[%w_-]+$')
        or value:match('://[^/]*@') or lower:match('[?&][%w_-]*token=') or lower:match('[?&]api[_-]?key=')
end
-- BEGIN CSV
-- Only the keys of the two frozen column maps are data. Still inspect all values.
local columns = {}
-- BEGIN DELIVERY
local update = e.Arguments.discoveryUpdate
local offer = type(update) == 'table' and update.offer
if type(offer) == 'table' and (type(offer.semanticId) ~= 'string' or #offer.semanticId > 2048
    or type(offer.published) == 'table' and offer.published.semanticId ~= offer.semanticId) then
    return reject(400, 'INVALID_TOOL_ARGUMENTS')
end
if ctx.ouf_csv and e.Arguments.targetStop == nil and update == nil then
--[[ LEGACY
if ctx.ouf_csv and e.Arguments.targetStop == nil then
--]]
-- END DELIVERY
    local src = e.Arguments.basis.source
    for _, part in ipairs({'observed', 'projection'}) do
        local map = type(src[part]) == 'table' and src[part].columns
        if type(map) == 'table' then columns[map] = true end
    end
end
-- END CSV
local function plaintext(value, top, depth)
    if type(value) == 'string' then return secret_value(value) end
    if type(value) ~= 'table' then return false end
    if depth > 16 then return true end
    for key, child in pairs(value) do
-- BEGIN CSV
        if not columns[value] and type(key) == 'string' and sensitive[key:lower():gsub('[^a-z0-9]','')]
--[[ LEGACY
        if type(key) == 'string' and sensitive[key:lower():gsub('[^a-z0-9]','')]
--]]
-- END CSV
            and not (top and key == 'endpoint' and CAPABILITY == 'ouf.source.api.registration.prepare') then
            return true
        end
        if plaintext(child, false, depth + 1) then return true end
    end
end
local unsafe = plaintext(e.Arguments, true, 0)
if CAPABILITY == 'ouf.source.api.prepare' then
    -- The free-text metadata can also contain a bare source bearer credential.
    for _, name in ipairs({'name', 'owner'}) do
        local value = e.Arguments[name]
        if type(value) == 'string' then
            local opaque = value:match('^%s*([A-Za-z0-9._~+/-]+)=*%s*$')
            unsafe = unsafe or (opaque and #opaque >= 16)
        end
    end
end
if CAPABILITY == 'ouf.source.api.registration.prepare' and type(e.Arguments.endpoint) == 'string' then
    local endpoint = e.Arguments.endpoint
    unsafe = unsafe or endpoint:find('[%?%@%#%%]') or (#endpoint >= 16 and endpoint:match('^[%w._~+/-]+=*$')
        and not endpoint:lower():match('^https://'))
end
if unsafe then
    return stop(422, 'ONB_API_PLAINTEXT_FORBIDDEN', 'HUMAN_THS',
        'Inserisci la credenziale solo nel modulo THS della pratica. Non incollarla in chat.')
end
if not unique_members(cjson, body) then return reject(400, 'INVALID_TOOL_ARGUMENTS') end
-- Validate with the same schema before the stock plugin can log parser diagnostics.
local schema = route.plugins['request-validation'].body_schema
if not core.schema.check(schema, e) then return reject(400, 'INVALID_TOOL_ARGUMENTS') end

ctx.ouf_source_api_body = body
ctx.ouf_source_api_envelope = e
