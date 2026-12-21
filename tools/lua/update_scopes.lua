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
