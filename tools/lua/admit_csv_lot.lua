-- Executed after the common workload, scope, path and document gates.
local route = ctx.matched_route.value
local labels = route.labels
local action = labels['ouf-action']
local claims = jwt_claims()
local headers = ngx.req.get_headers(0)
local doc = ctx.ouf_row_document
if not doc or not ctx.ouf_row_body then return fail(503) end
if action == 'lot-candidate' and doc.contract
    and (claims.azp or claims.client_id) ~= labels['ouf-udp-workload'] then return fail(403) end
if not ngx.re.find(ctx.ouf_row_body, [[\A.*\z]], 'jsu') then return fail(400) end
local branch = source_branch(labels, claims)
if branch ~= 'OWNER' and branch ~= 'API' then return fail(403) end
local function bound(scope)
    local tenant = scope.tenant
    if tenant ~= claims.tenant_id or not ngx.re.find(tenant, [[(*UCP)\A\S+\z]], 'uo') then return false end
    -- Java String.length counts supplementary characters as two UTF-16 units.
    local _, characters = tenant:gsub('[^\128-\191]', '')
    local _, supplementary = tenant:gsub('[\240-\244]', '')
    return characters + supplementary <= 256 and valid_source_id(scope.sourceId)
        and (branch == 'OWNER' or scope.sourceId == claims.source_id)
end
if (doc.tenant and not bound(doc)) or (doc.scope and not bound(doc.scope))
    or (doc.lot and (not bound(doc.lot.scope) or not bound(doc.base.scope)))
    or (doc.onboardingClient and doc.onboardingClient ~= labels['ouf-onboarding-workload']) then
    return fail(403)
end
local key = headers['idempotency-key']
if labels['ouf-exchange'] == 'lot-write' then
    -- RowJson over these closed objects only. Keys are ASCII, no arrays or floats.
    -- Use required names so the four nulls at origin always participate in H.
    local escapes = {['"']='\\"', ['\\']='\\\\', ['\b']='\\b', ['\f']='\\f',
                     ['\n']='\\n', ['\r']='\\r', ['\t']='\\t'}
    local function quote(s)
        return '"' .. s:gsub('[%z\1-\31"\\]', function(c)
            return escapes[c] or string.format('\\u%04x', c:byte())
        end) .. '"'
    end
    local function canonical(value, schema)
        if value == nil or value == cjson.null then return 'null' end
        if type(value) == 'string' then return quote(value) end
        if type(value) == 'boolean' then return tostring(value) end
        if type(value) == 'number' then return value == 0 and '0' or string.format('%.0f', value) end
        local fields = {}
        for _, name in ipairs(schema.required) do
            fields[#fields+1] = quote(name) .. ':' .. canonical(value[name], schema.properties[name])
        end
        table.sort(fields)
        return '{' .. table.concat(fields, ',') .. '}'
    end
    local function hash(raw)
        local digest = require('resty.openssl.digest').new('sha256')
        local result = digest and digest:final(raw)
        if not result then return fail(503) end
        return 'sha256:' .. require('resty.string').to_hex(result)
    end
    local schema = route.plugins['request-validation'].body_schema
    if action == 'lot-grant' then
        if doc.snapshotGeneration and branch ~= 'API' then return fail(403) end
        schema = schema.oneOf[doc.snapshotGeneration and 2 or 1]
    end
-- BEGIN CODELIST
    if not same(key, ctx.ouf_preflight_hash or hash(canonical(doc, schema))) then return fail(400) end
--[[ LEGACY
    if not same(key, hash(canonical(doc, schema))) then return fail(400) end
--]]
-- END CODELIST
    if action == 'lot-preflight' then
        local version, checksum = doc.scope.bundleRef:match('^.+:([^:]+):(sha256:[a-f0-9]+)$')
        if doc.expiresAt ~= doc.attestationExpiresAt or version ~= doc.scope.bundleVersion or #checksum ~= 71
            then return fail(400) end
    elseif action == 'lot-grant' then
        local lot, base = doc.lot, doc.base
        for name, value in pairs(lot.scope) do
            if base.scope[name] ~= value then return fail(403) end
        end
        if lot.lotId == base.lotId or lot.ingestionRunId == base.ingestionRunId
            or (base.sequenceNo > 0 and base.lotId == base.ingestionRunId)
            or lot.partitionKey ~= base.partitionKey or lot.lotId == lot.ingestionRunId
            or lot.sequenceNo ~= base.sequenceNo + 1 or lot.baseVisibleHash ~= base.visibleHash
            or doc.commandHash ~= hash('{"lot":' .. canonical(lot, schema.properties.lot) .. '}') then
            return fail(400)
        end
        for _, name in ipairs({'lotId', 'ingestionRunId', 'visibleHash', 'outcomeHash'}) do
            if (base[name] == cjson.null) ~= (base.sequenceNo == 0) then return fail(400) end
        end
        if base.sequenceNo > 0 and base.visibleHash ~= hash('["visible",' .. quote(base.outcomeHash) .. ']')
            then return fail(400) end
    else return fail(503) end
elseif labels['ouf-source-profile'] == 'csv' then
    if key or branch ~= 'OWNER' then return fail(403) end
elseif action == 'ingestion-quarantines' then
    -- Unlike UDP, Ingestion has a single reader and no role segment.
    if key or labels['ouf-caller'] ~= 'onboarding'
        or route.uri ~= '/api/internal/v1/ingestion/operations/quarantines' then return fail(400) end
elseif key or labels['ouf-caller']:upper() ~= route.uri:match('/([^/]+)$') then return fail(400) end
