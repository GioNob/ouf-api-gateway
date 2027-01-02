local claims = jwt_claims()
if type(claims) ~= 'table' or claims.iss ~= ISSUER or not audience_has(claims.aud, AUDIENCE)
    or claims.ouf_actor_type ~= 'SERVICE' or (claims.azp or claims.client_id) ~= MCP_WORKLOAD
    or type(claims.exp) ~= 'number' or claims.exp <= ngx.time() then return fail(403) end
local proof = ngx.req.get_headers()['x-ouf-delegation']
if type(proof) ~= 'string' or #proof > 16384 then return fail(403) end
local payload, signature = proof:match('^([%w_-]+)%.([%w_-]+)$')
if not payload or not signature then return fail(403) end
local expected = sign(payload)
if not expected then return fail(503) end
if not same(expected, signature and decode64(signature)) then return fail(403) end
local raw = decode64(payload)
local p = raw and cjson.decode(raw)
local now = ngx.time()
if type(p) ~= 'table' or p.v ~= 1 or p.purpose ~= 'mcp-execute' or p.iss ~= ISSUER
    or p.aud ~= AUDIENCE or p.workload ~= MCP_WORKLOAD or p.actor ~= 'HUMAN'
    or type(p.iat) ~= 'number' or type(p.exp) ~= 'number' or p.iat > now or p.exp <= now
    or p.exp-p.iat > 60 or p.tenant ~= claims.tenant_id
     then return fail(403) end
for _, key in ipairs({'principal','tenant','acr','client','scope'}) do
    if not text(p[key]) then return fail(403) end
end
local roles = role_header(p.roles)
if roles == nil then return fail(403) end
-- BEGIN CSV
local body = require('apisix.core').request.get_body(65536)
--[[ LEGACY
ngx.req.read_body()
local body = ngx.req.get_body_data()
--]]
-- END CSV
if not body or #body > 65536 then return fail(413) end
local e = cjson.decode(body)
-- BEGIN CSV
-- Validate the original envelope before extracting its exact Arguments bytes.
local core = require('apisix.core')
local schema = ctx.matched_route.value.plugins['request-validation'].body_schema
if type(e) ~= 'table' or not core.schema.check(schema, e) then return fail(400) end
--[[ LEGACY
-- request-validation enforces the closed permission envelope before this function.
--]]
-- END CSV
if type(e) ~= 'table' or type(e.Identity) ~= 'table' then return fail(400) end
local i = e.Identity
if i.PrincipalID ~= p.principal or i.TenantID ~= p.tenant or i.ActorType ~= p.actor
    or i.AuthenticationContextRef ~= p.acr or i.ServicePrincipalID ~= p.client then return fail(403) end
if e.CapabilityID ~= 'urban.object.search' or e.GatewayBindingRef ~= 'capability://urban.object.search'
    or e.Owner ~= 'udp' or e.OperationClass ~= 'SEARCH' or not scope_has(p.scope, 'urban.object.search') then return fail(403) end
local a = e.Arguments
-- BEGIN CSV
local original
if type(a) == 'table' and a.canonicalType ~= nil then
    local capture = {}
    if ngx.var.args ~= nil or not unique_members(cjson, body, {limit=true}, true, capture)
        or not capture.first or not capture.last or a.limit ~= 1 then return fail(400) end
    local allowed = {sourceId=true, canonicalType=true, publicationRef=true, practiceRef=true, limit=true}
    for key in pairs(a) do if not allowed[key] then return fail(400) end end
    for _, key in ipairs({'sourceId','canonicalType','publicationRef','practiceRef'}) do
        if not text(a[key]) or #a[key] > 128 or not a[key]:match('^[a-zA-Z0-9][a-zA-Z0-9_.:%-]*$')
            then return fail(400) end
    end
    if not ngx.re.find(a.publicationRef, [[^[A-Za-z0-9][A-Za-z0-9_.:-]*:[A-Za-z0-9][A-Za-z0-9_.-]*:sha256:[0-9a-f]{64}$]], 'jo')
        or not ngx.re.find(a.practiceRef, [[^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$]], 'jo')
        then return fail(400) end
    original = body:sub(capture.first, capture.last)
    ctx.var.ouf_csv_search = '1'
    ctx.ouf_csv_publication = a.publicationRef
    ctx.ouf_csv_max = math.min(4096, e.MaxResultBytes)
else
-- END CSV
if type(a) ~= 'table' or type(a.type) ~= 'string' or #a.type == 0 or #a.type > 128
    or a.type:find('[*%%%c]') or (a.pageSize ~= nil and (type(a.pageSize) ~= 'number' or a.pageSize % 1 ~= 0 or a.pageSize < 1 or a.pageSize > 100))
    or (a.cursor ~= nil and (type(a.cursor) ~= 'string' or #a.cursor == 0 or a.cursor:find('%c') or #a.cursor:gsub('[\128-\191]', '') > 128)) then return fail(400) end
for k,_ in pairs(a) do
    if k ~= 'type' and k ~= 'pageSize' and k ~= 'cursor' and k ~= 'publicationRef' and k ~= 'practiceRef' then return fail(400) end
end
if a.publicationRef ~= nil or a.practiceRef ~= nil then
    if type(a.publicationRef) ~= 'string' or #a.publicationRef > 128
        or type(a.practiceRef) ~= 'string' or #a.practiceRef > 128
        or not a.practiceRef:match('^[A-Za-z0-9][A-Za-z0-9_.:%-]*$')
        or not ngx.re.find(a.publicationRef, [[^[A-Za-z0-9][A-Za-z0-9_.:-]*:[A-Za-z0-9][A-Za-z0-9_.-]*:sha256:[0-9a-f]{64}(?![\s\S])]], 'jo')
        then return fail(400) end
end
-- BEGIN CSV
end
-- END CSV
local headers = ngx.req.get_headers()
if headers['x-correlation-id'] ~= e.CorrelationID or headers['idempotency-key'] ~= e.IdempotencyKey
    or headers['x-tool-attempt-id'] ~= e.AttemptID then return fail(409) end
-- Do not pass arbitrary headers, workload bearer, or delegation proof to owner.
local all, err = ngx.req.get_headers(0)
if err then return fail(400) end
for name, _ in pairs(all) do
-- BEGIN CSV
    if original then
        if type(all[name]) ~= 'string' or name == 'content-encoding' or name == 'transfer-encoding'
            or name == 'expect' then return fail(400) end
        if name ~= 'host' and name ~= 'content-length' and name ~= 'content-type'
            and name ~= 'accept' and name ~= 'x-correlation-id' then ngx.req.clear_header(name) end
    end
-- END CSV
    local lower = name:lower()
    if lower:sub(1,6) == 'x-ouf-' or lower == 'authorization' or lower == 'cookie'
        or lower == 'x-access-token' or lower == 'x-id-token' or lower == 'x-userinfo' then
        ngx.req.clear_header(name)
    end
end
local owner_key = os.getenv(OWNER_KEY_ENV)
if type(owner_key) ~= 'string' or #owner_key ~= 64 or owner_key:find('[^0-9a-fA-F]') then return fail(503) end
-- Preserve the validated original JSON, including empty arrays and objects.
-- BEGIN CSV
local args = original or cjson.encode(a)
--[[ LEGACY
local args = cjson.encode(a)
--]]
-- END CSV
if not args or #args > 65536 then return fail(413) end
local digest = require('resty.openssl.digest').new('sha256')
local body_hash = require('resty.string').to_hex(digest:final(args))
local receipt = {v=1,purpose='udp-object-search-owner',method='POST',
    path='/api/udp/v1/objects/search',bodyHash=body_hash,
    capability=e.CapabilityID,correlationId=e.CorrelationID,iat=now,exp=math.min(p.exp,now+30),issuer=p.iss,audience=p.aud,
    workload=MCP_WORKLOAD,subject=p.principal,tenant=p.tenant,client=p.client,acr=p.acr,roles=roles,scope=p.scope,requestHash=e.RequestHash}
local encoded = encode64(cjson.encode(receipt))
local hmac = require('resty.openssl.hmac').new(owner_key,'sha256')
local signed = hmac and hmac:final('ouf-udp-search-owner-v1.'..encoded)
if not signed then return fail(503) end
ngx.req.set_header('X-OUF-UDP-Search-Receipt',encoded..'.'..encode64(signed))
ngx.req.set_header('Content-Type','application/json')
ngx.req.set_body_data(args)
