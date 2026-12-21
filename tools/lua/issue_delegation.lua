local claims = jwt_claims()
if type(claims) ~= 'table' or claims.iss ~= ISSUER or not audience_has(claims.aud, AUDIENCE) then return fail(401) end
local now = ngx.time()
if type(claims.exp) ~= 'number' or claims.exp <= now then return fail(401) end
local client = claims.azp or claims.client_id
if not text(client) then return fail(401) end
local roles = role_refs(claims.externalRoleRefs)
if roles == nil then return fail(401) end
for _, key in ipairs({'sub','tenant_id','acr','scope','ouf_actor_type'}) do
    if not text(claims[key]) then return fail(401) end
end
-- Project the same reduced authority into both the proof and MCP headers.
local labels = ctx and ctx.matched_route and ctx.matched_route.value.labels or {}
local can_read = claims.ouf_actor_type == 'HUMAN' and claims.tenant_id == labels['ouf-update-tenant']
    and scope_has(roles, labels['ouf-update-reader'])
local scopes = {}
for scope in claims.scope:gmatch('%S+') do
    if not scope:match('^ouf%.updates%.') or (scope == 'ouf.updates.read' and can_read) then
        scopes[#scopes+1] = scope
    end
end
claims.scope = table.concat(scopes, ' ')
if not text(claims.scope) then return fail(403) end
if ctx then ctx.ouf_mcp_scopes = claims.scope end
local proof = cjson.encode({v=1, purpose='mcp-execute', aud=AUDIENCE, iss=ISSUER,
    workload=MCP_WORKLOAD, iat=now, exp=math.min(claims.exp, now+60),
    principal=claims.sub, tenant=claims.tenant_id, actor=claims.ouf_actor_type,
    acr=claims.acr, client=client, scope=claims.scope, roles=roles})
local payload = encode64(proof)
local mac = sign(payload)
if not mac then return fail(503) end
ngx.req.set_header('X-OUF-Delegation', payload .. '.' .. encode64(mac))
ngx.req.clear_header('X-OUF-External-Role-Refs')
if roles ~= '' then ngx.req.set_header('X-OUF-External-Role-Refs', roles) end
