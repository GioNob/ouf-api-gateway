-- The caller is the THS client checked by human_guard. Only IAM supplies the person.
local route = ctx.matched_route.value
local oidc = route.plugins['openid-connect']
local now = ngx.time()
local roles = role_refs(claims.externalRoleRefs)
if claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1] or not audience_has(claims.aud,oidc.client_id)
    or type(claims.exp) ~= 'number' or claims.exp % 1 ~= 0 or claims.exp <= now
    or not roles or roles == '' or not scope_has(claims.scope,oidc.required_scopes[1])
    or not text(claims.acr) or claims.acr:match('^%s*$') or not text(claims.scope)
    or not text(claims.tenant_id) or claims.tenant_id:find('%s') or #claims.tenant_id > 256
    or not text(claims.sub) or #claims.sub > 256 or claims.sub:match('^%s*$')
    or claims.source_id ~= nil then return fail(403) end
local e = document(ctx.ouf_adoption_body)
if not e or not matches(defs.adopt,e) then return fail(400) end
local key = ngx.req.get_headers()['idempotency-key']
if key ~= e.Arguments.commandKey then return fail(409) end
local CAPABILITY, OWNER_PATH = labels['ouf-capability'], route.uri
local OWNER_KEY_ENV = labels['ouf-owner-key-env']
-- This is the verifier's fixed proposal binding, never the incoming actor or bearer.
local MCP_WORKLOAD = labels['ouf-mcp-workload']
local p = {actor='HUMAN', principal=claims.sub, tenant=claims.tenant_id, acr=claims.acr,
    scope=claims.scope, iss=claims.iss, aud=oidc.client_id, exp=claims.exp}
e.Identity = {PrincipalID=p.principal, TenantID=p.tenant, ActorType=p.actor}
e.IdempotencyKey, e.Owner, e.OperationClass = key, 'semantic', 'COMMAND'
e.CapabilityID, e.GatewayBindingRef = CAPABILITY, 'capability://'..CAPABILITY
local body = canonical(e)
if #body > 65536 then return fail(413) end
__PROPOSAL_RECEIPT__
