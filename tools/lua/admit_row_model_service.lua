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
    -- Only Semantic can verify the token against its authenticated session.
    local token, expected = headers['x-csrf-token'], labels['ouf-session-cookie']
    if not text(expected) or not expected:match('^__Host%-[%w_.%-]+$') then return fail(503) end
    if claims.ouf_actor_type ~= 'HUMAN' or not text(headers.cookie)
        or headers['x-xsrf-token'] or not text(token) or token:find('[%s,;]') then return fail(403) end
    local cookie
    for pair in headers.cookie:gmatch('[^;]+') do
        local name, value = pair:match('^%s*([^=%s]+)=(.*)$')
        if name == expected then
            if cookie then return fail(403) end
            cookie = value
        end
    end
    if not text(cookie) or cookie:find('[%s,;]') then return fail(403) end
    ngx.req.set_header('Cookie', expected .. '=' .. cookie)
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

if action == 'publication-active' or action == 'handoff-read' then
    -- Compare the raw target too. Reject aliases, extra segments and query overrides.
    if not ngx.re.find(ngx.var.request_uri, route.vars[1][3], 'j')
        or ngx.var.request_uri:find('/%.%.?/') then return fail(400) end
    if action == 'publication-active' and claims.source_id ~= nil
        and claims.source_id ~= ngx.var.request_uri:match('/([^/]+)/active$') then return fail(403) end
elseif method == 'GET' and action ~= 'catalog' then
    if ngx.var.request_uri:match('^([^?]+)%?') ~= route.uri then return fail(400) end
    local args, truncated = ngx.req.get_uri_args(5)
    if truncated then return fail(400) end
    local feed = action == 'handoff-outcomes'
    local raw_query = ngx.var.request_uri:match('%?(.+)$')
    if not raw_query or raw_query:find('[;#?]') or raw_query:find('&&')
        or raw_query:find('^&') or raw_query:find('&$') then return fail(400) end
    for pair in raw_query:gmatch('[^&]+') do
        if not pair:match('^%a+=.+$') then return fail(400) end
    end
    local required = feed and {sourceId=true, ingestionRunId=true, after=true, limit=true} or {bundleRef=true}
    for key in pairs(required) do if not text(args[key]) or args[key]:find('[%s&;#?]') then return fail(400) end end
    for key in pairs(args) do if not required[key] then return fail(400) end end
    if feed and claims.source_id ~= nil and args.sourceId ~= claims.source_id then return fail(403) end
    if feed and (not args.limit:match('^[1-9]%d*$') or tonumber(args.limit) > 200
        or not args.after:match('^%d+$') or args.after:match('^0%d')
        or #args.after > 19 or (#args.after == 19 and args.after > '9223372036854775807')
        or not ngx.re.find(args.ingestionRunId, [[^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$]], 'jo'))
        then return fail(400) end
elseif ngx.var.request_uri ~= route.uri then return fail(400) end

if method == 'POST' and action ~= 'catalog' then
    local limit = route.plugins['client-control'].max_body_size
    local body = ctx.ouf_row_body or require('apisix.core').request.get_body(limit)
    if not body or #body > limit then return fail(413) end
    local doc = ctx.ouf_row_document or cjson.decode(body)
    if type(headers['content-type']) ~= 'string'
        or headers['content-type']:match('^%s*([^;%s]+)') ~= 'application/json'
        or type(doc) ~= 'table' or not body:find('^%s*{') or (not ctx.ouf_row_body and not unique_members(cjson, body))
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
    if action == 'assess' and (type(doc.basis) ~= 'table' or doc.basis.result ~= nil) then return fail(400) end
    if action == 'attest' and (type(doc.model) ~= 'table' or type(doc.model.result) ~= 'table'
        or type(doc.manifest) ~= 'table' or (doc.model.contract == 'ouf.row-model.v2'
            and (not text(doc.generation) or not doc.generation:find('%S')))) then return fail(400) end
    local model = expected and (doc.model or doc.basis)
    if model ~= nil and (type(model) ~= 'table' or model.tenant ~= claims.tenant_id
        or (model.contract ~= 'ouf.row-model.v1' and
            (labels['ouf-mediation'] ~= 'row-model-v2' or model.contract ~= 'ouf.row-model.v2'))
        or model.analysisId ~= doc.analysisId
        or model.approval ~= nil or (type(model.result) == 'table' and model.result.approval ~= nil)) then
        return fail(403)
    end
    if model then
        local allowed = {contract=true, tenant=true, analysisId=true, revision=true, source=true,
                         evidence=true, plan=true, catalog=true, result=true}
        for key in pairs(model) do if not allowed[key] then return fail(400) end end
        local src = model.source
        if type(src) ~= 'table' or not text(src.sourceId) or type(src.projection) ~= 'table'
            or (src.mode ~= 'SCHEMA' and src.mode ~= 'CSV') then return fail(400) end
        local source_fields = {sourceId=true, mode=true, unitProfileRef=true, schemaVersion=true,
                               projection=true, schemaHash=true, observed=src.mode == 'CSV'}
        for key in pairs(src) do if not source_fields[key] then return fail(400) end end
        if src.mode == 'SCHEMA' then
            local metadata = {operation=true, typeName=true, version=true, key=true, document=true}
            for key in pairs(src.projection) do if not metadata[key] then return fail(400) end end
            if type(model.evidence) ~= 'table' then return fail(400) end
            for _, item in pairs(model.evidence) do
                if type(item) ~= 'table' or item.kind == 'OBSERVED' then return fail(400) end
            end
        end
    end
    if claims.source_id ~= nil then
        local source = doc.sourceId or (model and model.source.sourceId)
        if type(doc.lot) == 'table' and type(doc.lot.scope) == 'table' then source = doc.lot.scope.sourceId end
        if source and source ~= claims.source_id then return fail(403) end
    end
    if labels['ouf-exchange'] then
        if claims.source_id ~= doc.sourceId or claims.tenant_id ~= doc.tenant then return fail(403) end
        if labels['ouf-exchange'] == 'decisions' and doc.authority ~= caller then return fail(403) end
        if headers['idempotency-key'] ~= doc.eventId then return fail(400) end
        if not unique_members(cjson, body, {sequence=true, authoritySequence=true, authorityVersion=true})
            then return fail(400) end
    end
    if action == 'lot-handoffs' then
        local key = headers['idempotency-key']
        if not text(key) or key:find('[%s,]') then return fail(400) end
    end
    if action == 'codelist' then
        local counted = doc.values[1].count ~= nil
        for _, value in ipairs(doc.values) do
            if (doc.criterion == 'PAIR' and value.description == nil)
                or (value.count ~= nil) ~= counted then return fail(400) end
        end
    end
    if action == 'ingestion-mapping-compatibility' or action == 'udp-mapping-compatibility' then
        -- Native candidate documents and their digests remain the consumers' responsibility.
        if doc.mapping.contract ~= 'ouf.mapping-bundle.v1' or type(doc.mapping.model) ~= 'table'
            or doc.mapping.model.contract ~= 'ouf.row-model.v2'
            or doc.evidence.model.contract ~= 'ouf.row-model.v2' then return fail(400) end
        local source = claims.source_id
        local function check_scope(part)
            if type(part) ~= 'table' then return true end
            if part.tenant ~= nil and part.tenant ~= claims.tenant_id then return false end
            if part.sourceId ~= nil then
                if not text(part.sourceId) or (source and source ~= part.sourceId) then return false end
                source = part.sourceId
            end
            return true
        end
        for _, part in pairs({doc, doc.publication, doc.mapping, doc.evidence}) do
            if type(part) == 'table' and (not check_scope(part) or not check_scope(part.scope)) then
                return fail(403)
            end
        end
    end
    if doc.lot ~= nil and (type(doc.lot) ~= 'table' or type(doc.lot.scope) ~= 'table'
        or doc.lot.scope.tenant ~= claims.tenant_id) then return fail(403) end
    if ctx.ouf_row_body then ngx.req.set_body_data(body) end
else
    if headers['content-length'] and headers['content-length'] ~= '0' then return fail(400) end
    ngx.req.read_body()
    if ngx.req.get_body_file() or #(ngx.req.get_body_data() or '') > 0 then return fail(400) end
end
for name in pairs(headers) do
    local session = human and (name == 'cookie' or name == 'x-csrf-token' or name == 'origin' or name == 'referer')
    if not session and name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' and name ~= 'authorization'
        and not ((action == 'lot-handoffs' or labels['ouf-exchange']) and name == 'idempotency-key') then
        ngx.req.clear_header(name)
    end
end
