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
local payload, signature
if type(proof) == 'string' and #proof <= 16384 then
    payload, signature = proof:match('^([%w_-]+)%.([%w_-]+)$')
end
local expected = payload and sign(payload)
if not expected or not same(expected, decode64(signature)) then return reject(403, 'SOURCE_ADMISSION_DENIED') end
local p = cjson.decode(decode64(payload))
if type(p) ~= 'table' or p.v ~= 1 or p.purpose ~= 'mcp-execute' or p.iss ~= ISSUER
    or p.aud ~= AUDIENCE or p.workload ~= MCP_WORKLOAD or p.actor ~= 'HUMAN' or p.tenant ~= claims.tenant_id
    or type(p.iat) ~= 'number' or type(p.exp) ~= 'number' or p.iat > now or p.exp <= now or p.exp-p.iat > 60
    or not scope_has(p.scope, CAPABILITY) then return reject(403, 'SOURCE_ADMISSION_DENIED') end
for _, name in ipairs({'principal','tenant','acr','client'}) do
    if not text(p[name]) then return reject(403, 'SOURCE_ADMISSION_DENIED') end
end
local roles = role_header(p.roles)
if roles == nil then return reject(403, 'SOURCE_ADMISSION_DENIED') end

local e, body = ctx.ouf_source_api_envelope, ctx.ouf_source_api_body
if not e or not body then return reject(503, 'SOURCE_UNAVAILABLE') end
local original = route.labels['ouf-original-scope']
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
    roles=roles,scope=p.scope,idempotencyKey=e.IdempotencyKey}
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
for name in pairs(headers) do
    if name ~= 'host' and name ~= 'content-length' and (OWNER ~= 'ingestion' or
        (name ~= 'x-correlation-id' and name ~= 'idempotency-key' and name ~= 'x-tool-attempt-id')) then
        ngx.req.clear_header(name)
    end
end
ngx.req.set_header(header,encoded..'.'..encode64(signed))
ngx.req.set_header('Content-Type','application/json')
ngx.req.set_body_data(forwarded)
