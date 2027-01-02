-- BEGIN CSV
if OPERATION == 'GET' and ctx.ouf_technical_pin then return end
-- END CSV
if not ISSUER or not AUDIENCE or not MCP_WORKLOAD or not OWNER_KEY_ENV or not DELEGATION_KEY_ENV
    or OWNER_KEY_ENV == DELEGATION_KEY_ENV then return reject(503, 'SOURCE_UNAVAILABLE') end
local claims = jwt_claims()
local now = ngx.time()
local headers, err = ngx.req.get_headers(0)
if err or type(claims) ~= 'table' or claims.iss ~= ISSUER or not audience_has(claims.aud, AUDIENCE)
    or claims.ouf_actor_type ~= 'SERVICE' or (claims.azp or claims.client_id) ~= MCP_WORKLOAD
    or (claims.azp and claims.client_id and claims.azp ~= claims.client_id)
    or type(claims.exp) ~= 'number' or claims.exp <= now then
    return reject(403, 'SOURCE_ADMISSION_DENIED')
end
local proof = headers['x-ouf-delegation']
-- BEGIN CSV
if OPERATION == 'GET' then proof = ctx.ouf_get_delegation end
-- END CSV
local payload, signature
if type(proof) == 'string' and #proof <= 16384 then
    payload, signature = proof:match('^([%w_-]+)%.([%w_-]+)$')
end
local expected = payload and sign(payload)
-- BEGIN CSV
if not expected or not same(encode64(expected), signature) then return reject(403, 'SOURCE_ADMISSION_DENIED') end
--[[ LEGACY
if not expected or not same(expected, decode64(signature)) then return reject(403, 'SOURCE_ADMISSION_DENIED') end
--]]
-- END CSV
local p = cjson.decode(decode64(payload))
if type(p) ~= 'table' or p.v ~= 1 or p.purpose ~= 'mcp-execute' or p.iss ~= ISSUER
    or p.aud ~= AUDIENCE or p.workload ~= MCP_WORKLOAD or p.actor ~= 'HUMAN' or p.tenant ~= claims.tenant_id
    or type(p.iat) ~= 'number' or type(p.exp) ~= 'number' or p.iat > now or p.exp <= now or p.exp-p.iat > 60
    or not scope_has(p.scope, CAPABILITY) then return reject(403, 'SOURCE_ADMISSION_DENIED') end
-- BEGIN CSV_VERSION
if claims.source_id ~= nil or not scope_has(p.scope, 'ouf.managed-source.onboarding.review.prepare') then
    return reject(403, 'SOURCE_ADMISSION_DENIED')
end
-- END CSV_VERSION
for _, name in ipairs({'principal','tenant','acr','client'}) do
    if not text(p[name]) then return reject(403, 'SOURCE_ADMISSION_DENIED') end
end
local roles = role_header(p.roles)
if roles == nil then return reject(403, 'SOURCE_ADMISSION_DENIED') end

local e, body = ctx.ouf_source_api_envelope, ctx.ouf_source_api_body
-- BEGIN CSV
if OPERATION == 'GET' then
    -- Access already checked the exact raw path, canonical selectors and empty body.
    OWNER_PATH, body = ngx.var.request_uri, ''
else
if not e or not body then return reject(503, 'SOURCE_UNAVAILABLE') end
local original = not ctx.ouf_csv and route.labels['ouf-original-scope']
--[[ LEGACY
if not e or not body then return reject(503, 'SOURCE_UNAVAILABLE') end
local original = route.labels['ouf-original-scope']
--]]
-- END CSV
if original then
    if not scope_has(p.scope, original) then return reject(403, 'SOURCE_ADMISSION_DENIED') end
    if e.Arguments.operation == 'PROJECT' and e.Arguments.commandKey ~= e.Arguments.analysisId then
        return reject(400, 'INVALID_TOOL_ARGUMENTS')
    end
end
local i = e.Identity
if i.PrincipalID ~= p.principal or i.TenantID ~= p.tenant or i.ActorType ~= p.actor
    or i.AuthenticationContextRef ~= p.acr or i.ServicePrincipalID ~= p.client
    or e.CapabilityID ~= CAPABILITY or e.GatewayBindingRef ~= 'capability://' .. CAPABILITY
    or e.Owner ~= OWNER or e.OperationClass ~= OPERATION then return reject(403, 'SOURCE_ADMISSION_DENIED') end
if headers['x-correlation-id'] ~= e.CorrelationID or headers['idempotency-key'] ~= e.IdempotencyKey
    or headers['x-tool-attempt-id'] ~= e.AttemptID then
    return reject(409, 'SOURCE_RECEIPT_CONTEXT_INVALID')
end
-- BEGIN CSV
end
-- END CSV

if OWNER == 'gateway' and ngx.var.ouf_source_api_tls_verified ~= '1' then
    return reject(503, 'SOURCE_UNAVAILABLE')
end
local owner_key = os.getenv(OWNER_KEY_ENV)
if type(owner_key) ~= 'string' or #owner_key ~= 64 or owner_key:find('[^0-9a-fA-F]') then
    return reject(503, 'SOURCE_UNAVAILABLE')
end
if same(owner_key, os.getenv(DELEGATION_KEY_ENV)) then return reject(503, 'SOURCE_UNAVAILABLE') end
local forwarded = body
if OWNER == 'ingestion' then
    if not scope_has(p.scope, 'ingestion.operations.read') then return reject(403, 'SOURCE_ADMISSION_DENIED') end
    forwarded = cjson.encode(e.Arguments)
    if not forwarded then return reject(400, 'INVALID_TOOL_ARGUMENTS') end
end
local digest = require('resty.openssl.digest').new('sha256')
local hash = digest and digest:final(forwarded)
if not hash then return reject(503, 'SOURCE_UNAVAILABLE') end
local receipt = {v=1,purpose=PURPOSE,method='POST',path=OWNER_PATH,
    bodyHash=require('resty.string').to_hex(hash),capability=CAPABILITY,iat=now,exp=math.min(p.exp,now+30),
    issuer=p.iss,audience=p.aud,workload=MCP_WORKLOAD,subject=p.principal,tenant=p.tenant,acr=p.acr,
-- BEGIN CSV
    roles=roles,scope=p.scope,idempotencyKey=e and e.IdempotencyKey}
if OPERATION == 'GET' then
    receipt.method = 'GET'
    receipt.exp = math.min(receipt.exp, claims.exp)
    ctx.ouf_pin_identity = receipt
end
--[[ LEGACY
    roles=roles,scope=p.scope,idempotencyKey=e.IdempotencyKey}
--]]
-- END CSV
local header = 'X-OUF-Source-Api-Receipt'
if OWNER == 'gateway' then
    receipt.actor, receipt.installation = p.actor, route.labels['ouf-installation']
end
if OWNER == 'ingestion' then
    header = 'X-OUF-Ingestion-Read-Receipt'
    receipt.actor, receipt.correlationId, receipt.attemptId, receipt.decisionRef =
        p.actor, e.CorrelationID, e.AttemptID, e.AuthorizationDecisionRef
end
local encoded = encode64(cjson.encode(receipt))
local hmac = require('resty.openssl.hmac').new(owner_key,'sha256')
local signed = hmac and hmac:final('ouf-'..PURPOSE..'-v1.'..encoded)
if not signed then return reject(503, 'SOURCE_UNAVAILABLE') end
-- BEGIN CSV
if OPERATION == 'GET' then
    -- Keep the verified service bearer for Onboarding's current policy lookup.
    ngx.req.set_header(header,encoded..'.'..encode64(signed))
    return
end
-- END CSV
for name in pairs(headers) do
    if name ~= 'host' and name ~= 'content-length' and (OWNER ~= 'ingestion' or
        (name ~= 'x-correlation-id' and name ~= 'idempotency-key' and name ~= 'x-tool-attempt-id')) then
        ngx.req.clear_header(name)
    end
end
ngx.req.set_header(header,encoded..'.'..encode64(signed))
ngx.req.set_header('Content-Type','application/json')
ngx.req.set_body_data(forwarded)
