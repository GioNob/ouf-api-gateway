-- OIDC and the private certificate gate precede this check. Keep R2B principal projection.
local route = ctx.matched_route.value
local oidc = route.plugins['openid-connect']
local claims = jwt_claims()
if type(claims) ~= 'table' or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1]
    or not audience_has(claims.aud, oidc.client_id) or type(claims.exp) ~= 'number' or claims.exp <= ngx.time()
    or (claims.azp or claims.client_id) ~= route.labels['ouf-ingestion-workload']
    or not scope_has(claims.scope, route.labels['ouf-capability']) then return fail(403) end
local headers, err = ngx.req.get_headers(0)
local key = headers['idempotency-key']
if err or ngx.req.get_method() ~= 'POST' or ngx.var.request_uri ~= route.uri
    or headers.expect or headers['transfer-encoding'] or headers['content-encoding']
    or not text(headers['content-type']) or headers['content-type']:match('^%s*([^;%s]+)') ~= 'application/json'
    or not text(key) or key:find('[%s,]') then return fail(400) end
local limit = route.plugins['client-control'].max_body_size
local body = require('apisix.core').request.get_body(limit)
if not body or #body > limit then return fail(413) end
local doc = cjson.decode(body)
if type(doc) ~= 'table' or not unique_members(cjson, body) or doc.idempotencyKey ~= key then return fail(400) end
if claims.source_id ~= doc.sourceId or (doc.tenant ~= nil and claims.tenant_id ~= doc.tenant) then return fail(403) end
for name in pairs(headers) do
    if name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' and name ~= 'authorization'
        and name ~= 'idempotency-key' and name ~= 'x-correlation-id' then ngx.req.clear_header(name) end
end
if ctx.ouf_raw_receipt then
    if doc.zone ~= 'RAW' then return fail(400) end
    ngx.req.set_header('X-OUF-Lake-Receipt', ctx.ouf_raw_receipt)
end
