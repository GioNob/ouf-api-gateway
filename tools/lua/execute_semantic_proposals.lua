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
if not same(expected, decode64(signature)) then return fail(403) end
local raw = decode64(payload)
local p = raw and cjson.decode(raw)
local now = ngx.time()
if type(p) ~= 'table' or p.v ~= 1 or p.purpose ~= 'mcp-execute' or p.iss ~= ISSUER
    or p.aud ~= AUDIENCE or p.workload ~= MCP_WORKLOAD
    or (p.actor ~= 'HUMAN' and p.actor ~= 'AI_AGENT' and p.actor ~= 'SERVICE')
    or type(p.iat) ~= 'number' or type(p.exp) ~= 'number' or p.iat > now or p.exp <= now
    or p.exp <= p.iat or p.exp-p.iat > 60 or p.tenant ~= claims.tenant_id
    or not scope_has(p.scope, REQUIRED_SCOPE) then return fail(403) end
if HUMAN_ONLY and p.actor ~= 'HUMAN' then return fail(403) end
for _, key in ipairs({'principal','tenant','acr','client','scope'}) do
    if not text(p[key]) then return fail(403) end
end
local roles = role_header(p.roles)
if roles == nil then return fail(403) end
-- MATERIALIZE SEMANTIC REQUEST BODY
if not body or #body > BODY_CEILING then return fail(413) end
local e = cjson.decode(body)
if type(e) ~= 'table' or type(e.Identity) ~= 'table' or type(e.Arguments) ~= 'table' then return fail(400) end
local is_value_map = CAPABILITY == 'ouf.semantic.propose' and e.Arguments.artifactType == 'VALUE_MAP'
if #body > LEGACY_CEILING and not is_value_map then return fail(413) end
local i = e.Identity
if i.PrincipalID ~= p.principal or i.TenantID ~= p.tenant or i.ActorType ~= p.actor
    or i.AuthenticationContextRef ~= p.acr
    or (i.ServicePrincipalID ~= p.client and i.ServicePrincipalID ~= MCP_WORKLOAD) then return fail(403) end
if e.CapabilityID ~= CAPABILITY or e.GatewayBindingRef ~= 'capability://'..CAPABILITY
    or e.Owner ~= 'semantic' or e.OperationClass ~= OPERATION then return fail(403) end
if OPERATION == 'COMMAND' and e.Arguments.commandKey ~= e.IdempotencyKey then return fail(409) end
local headers = ngx.req.get_headers()
if headers['x-correlation-id'] ~= e.CorrelationID or headers['idempotency-key'] ~= e.IdempotencyKey
    or headers['x-tool-attempt-id'] ~= e.AttemptID then return fail(409) end
if is_value_map then
    -- request-validation checks the entry shape. JSON Schema uniqueItems only
    -- compares entire entries, so enforce uniqueness of the code before signing.
    local seen = {}
    for _, entry in ipairs(e.Arguments.definition.entries) do
        if seen[entry.code] then
            return require('apisix.core').response.exit(400, {message='INVALID_TOOL_ARGUMENTS'})
        end
        seen[entry.code] = true
    end
end
__PROPOSAL_RECEIPT__
