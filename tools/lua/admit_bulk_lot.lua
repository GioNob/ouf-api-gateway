-- OIDC verified the bearer. Decide from the claims and the source in the headers: UDP compares it with the content.
local route = ctx.matched_route.value
local labels, oidc = route.labels, route.plugins['openid-connect']
local claims = jwt_claims()
local headers, err = ngx.req.get_headers(0)
local branch = source_branch(labels, claims)
local client = branch and (claims.azp or claims.client_id)
if err or not branch or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1]
    or not audience_has(claims.aud, oidc.client_id) or type(claims.exp) ~= 'number' or claims.exp <= ngx.time()
    or not text(claims.sub) or not text(claims.tenant_id) or claims.ouf_actor_type ~= 'SERVICE'
    or client ~= labels['ouf-ingestion-workload'] or (claims.client_id and claims.client_id ~= client)
    or claims.scope ~= labels['ouf-capability']
    or (branch == 'API' and claims.source_id ~= headers['x-ouf-source-id']) then return fail(403) end
for name in pairs(headers) do
    if not FORWARDED[name] then ngx.req.clear_header(name) end
end
-- No source in the token: UDP must find the approval of this source, or refuse.
if branch == 'OWNER' then ngx.req.set_header('X-OUF-Source-Binding', 'OWNER') end
