-- OIDC verified the bearer. Preserve it for the owner's current tenant and source checks.
local route = ctx.matched_route.value
local labels = route.labels
local oidc = route.plugins['openid-connect']
local caller = labels['ouf-' .. labels['ouf-caller'] .. '-workload']
if not text(caller) then return fail(503) end
local claims = jwt_claims()
if type(claims) ~= 'table' or claims.ouf_actor_type ~= 'SERVICE'
    or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1] or not audience_has(claims.aud, oidc.client_id)
    or (claims.azp or claims.client_id) ~= caller or (claims.client_id and claims.client_id ~= caller)
    or not text(claims.sub) or not text(claims.tenant_id) or not scope_has(claims.scope, labels['ouf-capability'])
    or type(claims.exp) ~= 'number' or claims.exp <= ngx.time() then return fail(403) end
local headers, err = ngx.req.get_headers(0)
local method = ngx.req.get_method()
if err or method ~= route.methods[1] or (method ~= 'GET' and method ~= 'POST')
    or ngx.var.request_uri ~= route.uri or headers['transfer-encoding'] or headers['content-encoding']
    or type(headers.authorization) ~= 'string' then return fail(400) end
if method == 'POST' then
    local limit = route.plugins['client-control'].max_body_size
    local body = require('apisix.core').request.get_body(limit)
    if not body or #body > limit then return fail(413) end
    local doc = cjson.decode(body)
    if type(headers['content-type']) ~= 'string'
        or headers['content-type']:match('^%s*([^;%s]+)') ~= 'application/json'
        or type(doc) ~= 'table' or not body:find('^%s*{') or not unique_members(cjson, body)
        or doc.Arguments ~= nil or doc.approval ~= nil then return fail(400) end
    local fields = {
        ['ouf.semantic.row-model.assess'] = {practiceRef=true, analysisId=true, expectedVersion=true, basis=true},
        ['ouf.onboarding.row-model.attest'] = {practiceRef=true, analysisId=true, expectedVersion=true,
                                              model=true, manifest=true, generation=true},
        ['ouf.onboarding.row-model.invalidate'] = {eventId=true, catalog=true, generation=true},
    }
    local expected = fields[labels['ouf-capability']]
    if expected then
        for key in pairs(expected) do
            if doc[key] == nil or doc[key] == cjson.null then return fail(400) end
        end
        for key in pairs(doc) do if not expected[key] then return fail(400) end end
    end
    if doc.basis ~= nil and (type(doc.basis) ~= 'table' or doc.basis.result ~= nil) then return fail(400) end
    if doc.model ~= nil and (type(doc.model) ~= 'table' or type(doc.model.result) ~= 'table'
        or type(doc.manifest) ~= 'table') then return fail(400) end
    local model = doc.model or doc.basis
    if model ~= nil and (type(model) ~= 'table' or model.tenant ~= claims.tenant_id
        or model.contract ~= 'ouf.row-model.v1' or model.analysisId ~= doc.analysisId
        or model.approval ~= nil or (type(model.result) == 'table' and model.result.approval ~= nil)) then
        return fail(403)
    end
elseif headers['content-length'] and headers['content-length'] ~= '0' then
    return fail(400)
end
for name in pairs(headers) do
    if name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' and name ~= 'authorization' then
        ngx.req.clear_header(name)
    end
end
