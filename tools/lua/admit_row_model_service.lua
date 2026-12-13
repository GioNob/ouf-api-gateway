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
    local token, expected = headers['x-xsrf-token'], labels['ouf-xsrf-cookie']
    if expected ~= '__Host-OUF-SEM-XSRF' or not text(route.desc)
        or not route.desc:match('^https://[%w%.%-]+:?%d*$') then return fail(503) end
    if claims.ouf_actor_type ~= 'HUMAN' or headers.origin ~= route.desc or not text(headers.cookie)
        or headers['x-csrf-token'] or not text(token) or token:find('[%s,;]') then return fail(403) end
    local cookie
    for pair in headers.cookie:gmatch('[^;]+') do
        local name, value = pair:match('^%s*([^=%s]+)=(.*)$')
        if not name then return fail(403) end
        if name == expected then
            if cookie then return fail(403) end
            cookie = value
        end
    end
    if not same(cookie, token) then return fail(403) end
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

-- BEGIN PERIODIC
-- This section is packaged only on the C1 POSTs and their two decision GETs.
local fetch = labels['ouf-fetch-scope']
if labels['ouf-mediation'] ~= 'row-model-v2' or not text(labels['ouf-authorization-workload'])
    or not text(fetch) or fetch:find('%s') or fetch == labels['ouf-capability'] then return fail(503) end
if claims.scope ~= labels['ouf-capability'] then return fail(403) end
if method == 'POST' then
    local uri = ngx.var.request_uri
    if action == 'run-receipt' then
        if not ngx.re.find(uri, route.vars[1][3], 'j') or uri:find('/%.%.?$') then return fail(400) end
        if uri:match('([^/]+)$') ~= claims.source_id then return fail(403) end
    elseif uri ~= route.uri then return fail(400) end

    -- Require the original bytes and closed document saved before request-validation.
    local doc, body = ctx.ouf_row_document, ctx.ouf_row_body
    if not doc or not body then return fail(503) end
    if type(headers['content-type']) ~= 'string'
        or headers['content-type']:match('^%s*([^;%s]+)') ~= 'application/json'
        or not ngx.re.find(body, [[\A.*\z]], 'jsu') then return fail(400) end
    local function bound(scope)
        return scope.tenant == claims.tenant_id and scope.sourceId == claims.source_id
    end
    if (doc.tenant and not bound(doc)) or (doc.scope and not bound(doc.scope))
        or (doc.lot and (not bound(doc.lot.scope) or not bound(doc.base.scope)))
        or (doc.onboardingClient and doc.onboardingClient ~= labels['ouf-onboarding-workload']) then
        return fail(403)
    end
    local key = headers['idempotency-key']
    if labels['ouf-exchange'] == 'periodic-write' then
        -- Reject numeric aliases before hashing. Escaped quotes must not end a string.
        local tokens = body:gsub('\\.', ''):gsub('"[^"]*"', '')
        for token in tokens:gmatch('[^%s{}:,]+') do
            if token ~= 'true' and token ~= 'null' and token ~= '0' and token ~= '-0'
                and not token:match('^[1-9]%d*$') then return fail(400) end
        end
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
        if not same(key, hash(canonical(doc, schema))) then return fail(400) end
        if action == 'lot-preflight' then
            if doc.expiresAt ~= doc.attestationExpiresAt then return fail(400) end
        elseif action == 'lot-grant' then
            local lot, base = doc.lot, doc.base
            for name, value in pairs(lot.scope) do
                if base.scope[name] ~= value then return fail(403) end
            end
            if lot.partitionKey ~= base.partitionKey or lot.lotId == lot.ingestionRunId
                or lot.sequenceNo ~= base.sequenceNo + 1 or lot.baseVisibleHash ~= base.visibleHash
                or doc.commandHash ~= hash('{"lot":' .. canonical(lot, schema.properties.lot) .. '}') then
                return fail(400)
            end
            for _, name in ipairs({'lotId', 'ingestionRunId', 'visibleHash', 'outcomeHash'}) do
                if (base[name] == cjson.null) ~= (base.sequenceNo == 0) then return fail(400) end
            end
            if base.sequenceNo > 0 and base.visibleHash ~= hash('["visible",' .. quote(base.outcomeHash) .. ']')
                then return fail(400) end
        elseif action ~= 'run-receipt' then return fail(503) end
    elseif key or caller:upper() ~= uri:match('/([^/]+)$') then return fail(400) end
    -- request-validation may have reset Content-Length to its own encoding.
    -- Restore the saved body and let NGINX compute the original length.
    ngx.req.set_body_data(body)
    for name in pairs(headers) do
        if name ~= 'host' and name ~= 'content-length' and name ~= 'content-type'
            and name ~= 'authorization' and name ~= 'idempotency-key' then ngx.req.clear_header(name) end
    end
    return
end
-- END PERIODIC
if action == 'publication-active' or action == 'handoff-read' then
    -- Compare the raw target too. Reject aliases, extra segments and query overrides.
    if not ngx.re.find(ngx.var.request_uri, route.vars[1][3], 'j')
        or ngx.var.request_uri:find('/%.%.?/') then return fail(400) end
    if action == 'publication-active'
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
    local decision = action:match('%-ingestion%-decision$')
    if decision and (#raw_query ~= 74 or not raw_query:match('^scopeHash=[0-9a-f]+$')) then return fail(400) end
    local required = {bundleRef=true}
    if decision then required = {scopeHash=true} end
    if feed then required = {sourceId=true, ingestionRunId=true, after=true, limit=true} end
    for key in pairs(required) do if not text(args[key]) or args[key]:find('[%s&;#?]') then return fail(400) end end
    for key in pairs(args) do if not required[key] then return fail(400) end end
    if feed and args.sourceId ~= claims.source_id then return fail(403) end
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
    -- Inspect identity-bearing positions only. Business data may contain homonymous fields.
    local function matches(part)
        if part == nil then return true end
        return type(part) == 'table' and (part.tenant == nil or part.tenant == claims.tenant_id)
            and (part.sourceId == nil or part.sourceId == claims.source_id)
    end
    if not matches(doc) or (model and claims.source_id ~= nil and not matches(model.source))
        or (doc.lot and not matches(doc.lot.scope)) then return fail(403) end
    local kind = labels['ouf-exchange']
    local key = headers['idempotency-key']
    if kind then
        if key ~= doc.eventId then return fail(400) end
        if kind == 'decisions' then
            if doc.producer ~= caller:upper() then return fail(403) end
            if caller == 'onboarding' then
                if doc.operation ~= 'PUBLISH' or doc.scope ~= 'PUBLISH:' .. doc.bundleRef then return fail(400) end
            else
                if doc.operation ~= 'MAPPING_READ' or not doc.scope:match('^%s*%[') then return fail(400) end
                local stream = cjson.decode(doc.scope)
                if type(stream) ~= 'table' or #stream ~= 3 or stream[1] ~= doc.operation
                    or stream[2] ~= doc.bundleRef or not text(stream[3]) then return fail(400) end
            end
        end
    elseif action == 'lot-handoffs' then
        local payload, item = doc.payload, doc.item
        if not text(key) or key:find('[%s,]') or (payload.handoffId and payload.handoffId ~= item.handoffId)
            or (payload.ingestionRunId and payload.ingestionRunId ~= doc.lot.ingestionRunId)
            or (payload.publicationRef and payload.publicationRef ~= doc.lot.scope.bundleRef)
            or not matches(payload) or not matches(payload.sourceIdentity) then return fail(400) end
        local refs = payload.contractRefs
        if refs ~= nil and (not matches(refs) or refs.bundleRef ~= doc.lot.scope.bundleRef) then return fail(400) end
        local file = headers['x-ouf-file-hash']
        if key:sub(1,8) == 'handoff:' then
            if #key ~= 72 or not key:match('^handoff:[0-9a-f]+$') or item.handoffId:match('^api:')
                or payload.apiObservation or not text(file) or #file ~= 71
                or not file:match('^sha256:[0-9a-f]+$') then return fail(400) end
        elseif file or key ~= item.handoffId then return fail(400) end
    elseif action == 'udp-lot-outcomes' or action == 'onboarding-lot-outcomes' then
        if key ~= doc.outcomeHash then return fail(400) end
    end
    if action == 'codelist' then
        local counted = doc.values[1].count ~= nil
        for _, value in ipairs(doc.values) do
            if (doc.criterion == 'PAIR' and value.description == nil)
                or (value.count ~= nil) ~= counted then return fail(400) end
        end
    end
    if kind == 'install' or action == 'ingestion-mapping-compatibility' or action == 'udp-mapping-compatibility' then
        local candidate = doc.candidate or doc
        local pub, mapping, evidence = candidate.publication, candidate.mapping, candidate.evidence
        local native, approval = evidence.nativeDecision, evidence.thsApproval
        local scope, mode = mapping.scope, type(mapping.source) == 'table' and mapping.source.mode
        if mapping.contract ~= 'ouf.mapping-bundle.v1' or type(mapping.model) ~= 'table'
            or mapping.model.contract ~= 'ouf.row-model.v2' or evidence.model.contract ~= 'ouf.row-model.v2'
            or type(scope) ~= 'table' or type(evidence.model.source) ~= 'table'
            or (mode ~= 'CSV' and mode ~= 'SCHEMA') or evidence.model.source.mode ~= mode
            or (mode == 'SCHEMA') ~= (approval.version ~= nil)
            or native.configurationHash ~= evidence.configurationHash or native.configRevision ~= evidence.configRevision
            or native.onboardingVersionId ~= evidence.onboardingVersionId or approval.receiptRef ~= evidence.receiptRef
            or (mode == 'CSV' and (approval.configurationHash ~= native.configurationHash
                                  or approval.decisionId ~= native.decisionId)) then return fail(400) end
        for _, part in ipairs({pub, mapping, evidence, evidence.model, native}) do
            if not matches(part) or not matches(part.scope) or not matches(part.source) then return fail(403) end
        end
        if not matches(pub.extractionProfile) or not text(scope.bundleRef)
            or scope.tenant ~= claims.tenant_id or scope.sourceId ~= claims.source_id
            or evidence.model.tenant ~= claims.tenant_id or evidence.model.source.sourceId ~= claims.source_id
            or evidence.scope.tenant ~= claims.tenant_id or evidence.scope.sourceId ~= claims.source_id
            or evidence.scope.bundleRef ~= scope.bundleRef then return fail(403) end
        for _, name in ipairs({'bundleHash', 'configurationHash', 'configRevision', 'onboardingVersionId'}) do
            if mapping[name] ~= evidence[name] then return fail(400) end
        end
        if kind == 'install' then
            local proofs = evidence.attestations
            if scope.bundleRef ~= doc.bundleRef or (mode == 'CSV') ~= (doc.asset ~= nil)
                or proofs[1].consumer == proofs[2].consumer then return fail(400) end
            for _, proof in ipairs(proofs) do
                if proof.bundleHash ~= mapping.bundleHash or proof.configurationHash ~= mapping.configurationHash
                    or proof.configRevision ~= mapping.configRevision then return fail(400) end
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
    local session = human and (name == 'cookie' or name == 'x-xsrf-token' or name == 'origin')
    if not session and name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' and name ~= 'authorization'
        and not (name == 'idempotency-key' and labels['ouf-mediation'] == 'row-model-v2')
        and not (action == 'lot-handoffs' and name == 'x-ouf-file-hash') then
        ngx.req.clear_header(name)
    end
end
