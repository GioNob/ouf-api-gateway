-- OIDC and the private certificate gate precede this check. Keep R2B principal projection.
local route = ctx.matched_route.value
local oidc = route.plugins['openid-connect']
local claims = jwt_claims()
if type(claims) ~= 'table' or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1]
    or not audience_has(claims.aud, oidc.client_id) or type(claims.exp) ~= 'number' or claims.exp <= ngx.time()
    or (claims.azp or claims.client_id) ~= route.labels['ouf-ingestion-workload']
    or claims.scope ~= route.labels['ouf-capability'] then return fail(403) end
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
local branch = source_branch(route.labels, claims)
if not text(doc.sourceId) or doc.sourceId:find('%s')
    or (branch == 'OWNER' and not ctx.ouf_raw_receipt)
    or (branch ~= 'OWNER' and (branch ~= 'API' or claims.source_id ~= doc.sourceId))
    or (doc.tenant ~= nil and claims.tenant_id ~= doc.tenant) then return fail(403) end
-- API and CSV share the RAW key and receipt: the object ID stays opaque here.
-- The CSV identity is bound at handoff and by the owner.
if key:sub(1,4) == 'raw:' or ctx.ouf_raw_receipt then
    local fields = {runId=true, sourceId=true, typeCode=true, sourceObjectId=true, zone=true,
                    contentBase64=true, contentHash=true, idempotencyKey=true}
    for name in pairs(doc) do if not fields[name] then return fail(400) end end
    for name in pairs(fields) do if type(doc[name]) ~= 'string' or doc[name] == '' then return fail(400) end end
    if not ctx.ouf_raw_receipt or #key ~= 68 or not key:match('^raw:[0-9a-f]+$') then return fail(400) end
end
for name in pairs(headers) do
    if name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' and name ~= 'authorization'
        and name ~= 'idempotency-key' and name ~= 'accept' and name ~= 'x-correlation-id' then ngx.req.clear_header(name) end
end
if ctx.ouf_raw_receipt then
    if doc.zone ~= 'RAW' or #doc.contentHash ~= 71 or not doc.contentHash:match('^sha256:[0-9a-f]+$')
        or not ngx.re.find(doc.runId, [[^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$]], 'jo') then return fail(400) end
    ngx.req.set_header('X-OUF-Lake-Receipt', ctx.ouf_raw_receipt)
end
if branch == 'OWNER' then ngx.req.set_header('X-OUF-Source-Binding', 'OWNER') end
