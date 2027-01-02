local route = ctx.matched_route.value
local labels = route.labels
local headers, err = ngx.req.get_headers(0)
if err then return ngx.exit(400) end
for name, value in pairs(headers) do
    if type(value) ~= 'string' then return ngx.exit(400) end
end
if ngx.var.ouf_source_api_tls_verified ~= '1' then return ngx.exit(503) end
local v2 = labels['ouf-mediation'] == 'row-model-v2'
local raw = labels['ouf-action'] == 'raw'
local names = {'onboarding', 'semantic', 'mcp'}
if v2 then
    names = {'onboarding', 'semantic', 'mcp', 'ingestion', 'udp'}
    if raw or labels['ouf-authorization-workload'] then names[#names+1] = 'authorization' end
    if headers['x-ouf-file-hash'] and labels['ouf-action'] ~= 'lot-handoffs' then return ngx.exit(400) end
    if headers['x-ouf-lake-receipt'] then
        if not raw then return ngx.exit(400) end
        if headers['x-ouf-lake-receipt'] ~= 'ouf.raw-receipt.v2' then return ngx.exit(406) end
        -- The historical R2B guard strips all caller-supplied X-OUF headers next.
        ctx.ouf_raw_receipt = headers['x-ouf-lake-receipt']
    end
end
local seen, certs = {}, {}
for _, name in ipairs(names) do
    local client = labels['ouf-' .. name .. (raw and '-client' or '-workload')]
    if not text(client) or client:find('%s') or seen[client] then return ngx.exit(503) end
    seen[client] = true
    if v2 then
        local pin = labels['ouf-' .. name .. '-cert']
        if not text(pin) or #pin ~= 64 or pin:find('[^0-9a-f]') or certs[pin] then return ngx.exit(503) end
        certs[pin] = client
    end
end
if not v2 then return end
-- This is a rejection-only check. OIDC still authenticates the same bearer before access.
if headers['idempotency-key'] and labels['ouf-caller'] and not (raw or labels['ouf-exchange']
    or labels['ouf-action'] == 'lot-handoffs' or labels['ouf-action']:match('%-lot%-outcomes$')) then
    return ngx.exit(400)
end
local auth = headers.authorization
if type(auth) ~= 'string' or auth ~= ngx.var.http_authorization then return ngx.exit(401) end
local payload = decode64(auth:match('^[Bb]earer%s+[^.]+%.([^.]+)%.[^.%s]+$'))
local claims = payload and cjson.decode(payload)
if type(claims) ~= 'table' or not unique_members(cjson, payload)
    or not text(claims.tenant_id) or claims.tenant_id:find('%s') then return ngx.exit(403) end
if labels['ouf-caller'] == 'human' then return end
local client = claims.azp or claims.client_id
if ngx.var.ssl_client_verify ~= 'SUCCESS' or not ngx.var.ssl_client_raw_cert
    or claims.ouf_actor_type ~= 'SERVICE' or not text(client)
    or (claims.azp ~= nil and claims.azp ~= client) or (claims.client_id ~= nil and claims.client_id ~= client)
    or (raw and client ~= labels['ouf-ingestion-workload'])
    or (not labels['ouf-caller'] and client ~= labels['ouf-mcp-workload']) then return ngx.exit(403) end
local identity = tls_identity(ngx.var.ssl_client_raw_cert)
if not identity or certs[identity] ~= client then return ngx.exit(403) end
local action = labels['ouf-action']
-- BEGIN DISCOVERY_V2
-- BEGIN DISCOVERY_PROOF
if client ~= labels['ouf-onboarding-workload'] or claims.scope ~= labels['ouf-capability'] then return ngx.exit(403) end
--[[ LEGACY
if client ~= labels['ouf-semantic-workload'] or claims.scope ~= labels['ouf-capability'] then return ngx.exit(403) end
--]]
-- END DISCOVERY_PROOF
-- END DISCOVERY_V2
-- BEGIN CSV
if not text(claims.sub) or claims.sub:find('^%s*$') then return ngx.exit(403) end
-- BEGIN CSV_VERSION
-- Reject other workloads before allocating any comparison slot or inspecting a group.
if action and (client ~= labels['ouf-' .. labels['ouf-caller'] .. '-workload']
    or claims.scope ~= labels['ouf-capability']) then return ngx.exit(403) end
-- END CSV_VERSION
local scope = labels['ouf-table-scope']
if labels['ouf-csv-scope'] or scope then
    local body = require('apisix.core').request.get_body(route.plugins['client-control'].max_body_size)
    if not body then return ngx.exit(413) end
    local envelope = cjson.decode(body)
    if type(envelope) ~= 'table' or type(envelope.Arguments) ~= 'table' then return ngx.exit(400) end
    local args = envelope.Arguments
-- BEGIN CSV_VERSION
    if claims.source_id ~= nil and (type(args.destination) ~= 'table'
        or args.destination.sourceId ~= claims.source_id) then return ngx.exit(403) end
-- END CSV_VERSION
    if route.name == 'row-model-managed-review-prepare' and claims.source_id ~= nil
        and args.sourceId ~= claims.source_id then return ngx.exit(403) end
    if not scope and envelope.CapabilityID == labels['ouf-csv-scope'] then
-- BEGIN DELIVERY
        if route.name == 'row-model-propose' and (args.targetStop ~= nil or args.discoveryUpdate ~= nil) then
--[[ LEGACY
        if route.name == 'row-model-propose' and args.targetStop ~= nil then
--]]
-- END DELIVERY
            -- Only the owner can resolve the practice to a source. Never discard a narrower bearer.
            if claims.source_id ~= nil then return ngx.exit(403) end
            if #body > 65536 then return ngx.exit(413) end
        elseif route.name == 'row-model-propose' then
            local model = args.basis
            if type(model) ~= 'table' or type(model.source) ~= 'table'
                or type(model.source.unitProfileRef) ~= 'table' or model.source.mode ~= 'CSV'
                or model.source.unitProfileRef.unitRef ~= 'table:0' then return ngx.exit(400) end
            if model.tenant ~= claims.tenant_id
                or (claims.source_id ~= nil and model.source.sourceId ~= claims.source_id)
                or model.analysisId ~= args.analysisId then return ngx.exit(403) end
        end
        ctx.ouf_csv = true
    elseif #body > 65536 then return ngx.exit(413) end
    if (scope or ctx.ouf_csv) and not unique_members(cjson, body, nil, true) then return ngx.exit(400) end
    if (scope or ctx.ouf_csv) and envelope.OperationClass == 'COMMAND'
        and route.name ~= 'row-model-discovery-assess'
        and args.commandKey ~= envelope.IdempotencyKey then return ngx.exit(409) end
end
if not labels['ouf-caller'] then
    local required = scope or (ctx.ouf_csv and labels['ouf-csv-scope']) or labels['ouf-api-scope']
    if not text(required) or claims.scope ~= required then return ngx.exit(403) end
end
if not source_branch(labels, claims, ctx.ouf_csv) then return ngx.exit(403) end
--[[ LEGACY
if action ~= 'catalog' and action ~= 'catalog-changed' and
    (not text(claims.source_id) or claims.source_id:find('%s')) then return ngx.exit(403) end
if not action and route.name == 'row-model-managed-review-prepare' then
    local body = require('apisix.core').request.get_body(route.plugins['client-control'].max_body_size)
    if not body then return ngx.exit(413) end
    local envelope = cjson.decode(body)
    if type(envelope) ~= 'table' or type(envelope.Arguments) ~= 'table'
        or envelope.Arguments.sourceId ~= claims.source_id then return ngx.exit(403) end
end
--]]
-- END CSV
