-- The channel is Onboarding, the bearer belongs to the THS user.
local route = ctx.matched_route.value
local oidc = route.plugins['openid-connect']
local claims = jwt_claims()
if not claims or claims.ouf_actor_type ~= 'HUMAN' or not text(claims.sub) or not text(claims.tenant_id)
    or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1] or not audience_has(claims.aud,oidc.client_id)
    or (claims.azp or claims.client_id) ~= route.labels['ouf-ths-client-id']
    or claims.client_id and claims.azp and claims.client_id ~= claims.azp
    or type(claims.exp) ~= 'number' or claims.exp <= ngx.time()
    or ngx.var.ssl_client_verify ~= 'SUCCESS' or not ngx.var.ssl_client_raw_cert
    or tls_identity(ngx.var.ssl_client_raw_cert) ~= route.labels['ouf-onboarding-cert'] then return fail(403) end
-- This is only a necessary scope check. UDP resolves the group and enforces the resource-specific IAM grant.
for _, scope in ipairs(oidc.required_scopes) do
    if not scope_has(claims.scope,scope) then return fail(403) end
end
for name in pairs(ngx.req.get_headers(0)) do
    if name:lower():gsub('_','-'):sub(1,6) == 'x-ouf-' then ngx.req.clear_header(name) end
end
