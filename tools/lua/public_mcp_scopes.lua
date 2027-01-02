-- Access only, after bearer verification and before signing or forwarding.
local json = require('cjson.safe')
local auth = ngx.var.http_authorization
local payload = auth and auth:match('^[Bb]earer%s+[^.]+%.([^.]+)%.[^.]+$')
if not payload then return ngx.exit(401) end
payload = payload:gsub('-', '+'):gsub('_', '/')
local raw = ngx.decode_base64(payload .. string.rep('=', (4 - #payload % 4) % 4))
local claims = raw and json.decode(raw)
if type(claims) ~= 'table' then return ngx.exit(401) end
if not allowed[claims.ouf_actor_type] then return ngx.exit(403) end
local granted, missing = {}, {}
if claims.scope ~= nil and type(claims.scope) ~= 'string' then return ngx.exit(401) end
for s in (claims.scope or ''):gmatch('%S+') do granted[s] = true end
if not granted[connect] then missing[connect] = true end

local function check(call)
    if type(call) ~= 'table' or call.method ~= 'tools/call' or type(call.params) ~= 'table' then return end
    local required = tools[call.params.name]
    if not required then return end
    for s in required:gmatch('%S+') do
        if not granted[s] then missing[s] = true end
    end
end
local plugins = ctx.matched_route.value.plugins
-- A HUMAN with full consent still needs request-scoped mandate selection.
local complete = granted[connect]
for scope in plugins['openid-connect'].scope:gmatch('%S+') do
    if not granted[scope] then complete = false break end
end
if complete and claims.ouf_actor_type ~= 'HUMAN' then return end
local body = require('apisix.core').request.get_body(plugins['client-control'].max_body_size)
if not body then return ngx.exit(503) end
local rpc = json.decode(body)
if type(rpc) ~= 'table' then return ngx.exit(400) end
if rpc[1] then
    for _, call in ipairs(rpc) do check(call) end
else
    check(rpc)
end
if next(missing) then
    local names = {}
    for s in pairs(missing) do names[#names+1] = s end
    table.sort(names)
    local rewrite = plugins['response-rewrite']
    local challenge = rewrite.headers.set['WWW-Authenticate']
    local resource = challenge:match('^Bearer (resource_metadata="https://[^"]+"), scope="[^"]+"$')
    if not resource then return ngx.exit(503) end
    ngx.header['WWW-Authenticate'] = 'Bearer error="insufficient_scope", ' .. resource
        .. ', scope="' .. table.concat(names, ' ') .. '"'
    return ngx.exit(403)
end

-- A bearer applies to the whole HTTP request, never to a JSON-RPC batch.
if claims.ouf_actor_type ~= 'HUMAN' or rpc.method ~= 'tools/call' then return end
local params = rpc.params
if type(params) ~= 'table' or not tools[params.name] then return end
local args = params.arguments
if type(args) ~= 'table' then return end
if (params.name == 'source.analysis.read' and args.view == 'MINE')
    or (params.name == 'source.analysis.decide' and args.stopConfirmed == true) then
    ngx.req.set_header('X-OUF-Analysis-Mandate-Authorization', auth)
end
