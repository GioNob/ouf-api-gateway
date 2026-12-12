-- OIDC verified the bearer. Preserve it for the owner's current tenant and source checks.
local route = ctx.matched_route.value
local labels = route.labels
local oidc = route.plugins['openid-connect']
local action, caller = labels['ouf-action'], labels['ouf-caller']
local human = caller == 'human'
local claims = jwt_claims()
if type(claims) ~= 'table'
    or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1] or not audience_has(claims.aud, oidc.client_id)
    or not text(claims.sub) or not text(claims.tenant_id) or not scope_has(claims.scope, labels['ouf-capability'])
    or type(claims.exp) ~= 'number' or claims.exp <= ngx.time() then return fail(403) end
local headers, err = ngx.req.get_headers(0)
local method = ngx.req.get_method()
if err or method ~= route.methods[1] or (method ~= 'GET' and method ~= 'POST')
    or headers.expect or headers['transfer-encoding'] or headers['content-encoding']
    or type(headers.authorization) ~= 'string' then return fail(400) end
if human then
    -- Semantic validates the token against the session and authorizes the same event.
    if claims.ouf_actor_type ~= 'HUMAN' or not text(headers.cookie)
        or not text(headers['x-csrf-token']) then return fail(403) end
else
    local client = claims.azp or claims.client_id
    if claims.ouf_actor_type ~= 'SERVICE' or not text(client)
        or (claims.client_id and claims.client_id ~= client) then return fail(403) end
    if caller == 'ingestion-or-udp' then
        if client ~= labels['ouf-ingestion-workload'] and client ~= labels['ouf-udp-workload'] then
            return fail(403)
        end
    elseif client ~= labels['ouf-' .. caller .. '-workload'] then return fail(403) end
end

if method == 'GET' and action ~= 'catalog' then
    if ngx.var.request_uri:match('^([^?]+)%?') ~= route.uri then return fail(400) end
    local args, truncated = ngx.req.get_uri_args(5)
    if truncated then return fail(400) end
    local feed = action == 'handoff-outcomes'
    local required = feed and {sourceId=true, ingestionRunId=true, after=true, limit=true} or {bundleRef=true}
    for key in pairs(required) do if not text(args[key]) then return fail(400) end end
    for key in pairs(args) do if not required[key] then return fail(400) end end
    if feed and not args.limit:match('^[1-9]%d*$') then return fail(400) end
elseif ngx.var.request_uri ~= route.uri then return fail(400) end

if method == 'POST' and action ~= 'catalog' then
    local limit = route.plugins['client-control'].max_body_size
    local body = require('apisix.core').request.get_body(limit)
    if not body or #body > limit then return fail(413) end
    local doc = cjson.decode(body)
    if type(headers['content-type']) ~= 'string'
        or headers['content-type']:match('^%s*([^;%s]+)') ~= 'application/json'
        or type(doc) ~= 'table' or not body:find('^%s*{') or not unique_members(cjson, body)
        or doc.Arguments ~= nil or doc.approval ~= nil then return fail(400) end
    local fields = {
        assess = {practiceRef=true, analysisId=true, expectedVersion=true, basis=true},
        attest = {practiceRef=true, analysisId=true, expectedVersion=true,
                  model=true, manifest=true, generation=true},
        ['catalog-changed'] = {eventId=true, catalog=true, generation=true},
    }
    local expected = fields[action]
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
        or (model.contract ~= 'ouf.row-model.v1' and
            (labels['ouf-mediation'] ~= 'row-model-v2' or model.contract ~= 'ouf.row-model.v2'))
        or model.analysisId ~= doc.analysisId
        or model.approval ~= nil or (type(model.result) == 'table' and model.result.approval ~= nil)) then
        return fail(403)
    end
    if action == 'lot-handoffs' and headers['idempotency-key'] ~= nil
        and not text(headers['idempotency-key']) then return fail(400) end
    if doc.lot ~= nil and (type(doc.lot) ~= 'table' or type(doc.lot.scope) ~= 'table'
        or doc.lot.scope.tenant ~= claims.tenant_id) then return fail(403) end
else
    if headers['content-length'] and headers['content-length'] ~= '0' then return fail(400) end
    ngx.req.read_body()
    if ngx.req.get_body_file() or #(ngx.req.get_body_data() or '') > 0 then return fail(400) end
end
for name in pairs(headers) do
    local session = human and (name == 'cookie' or name == 'x-csrf-token' or name == 'origin' or name == 'referer')
    if not session and name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' and name ~= 'authorization'
        and not (action == 'lot-handoffs' and name == 'idempotency-key') then
        ngx.req.clear_header(name)
    end
end
