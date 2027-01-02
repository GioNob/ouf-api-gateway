-- OIDC verified the bearer. Preserve it for the owner's current tenant and source checks.
local route = ctx.matched_route.value
local labels = route.labels
local oidc = route.plugins['openid-connect']
local action, caller = labels['ouf-action'], labels['ouf-caller']
local human = caller == 'human'
local claims = jwt_claims()
-- BEGIN CSV
local branch = source_branch(labels, claims)
if not branch then return fail(403) end
local owner = branch == 'OWNER'
local scope_required = action == 'file' and oidc.required_scopes[1] or labels['ouf-capability']
-- END CSV
if type(claims) ~= 'table'
    or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1] or not audience_has(claims.aud, oidc.client_id)
-- BEGIN CSV
    or not text(claims.sub) or not text(claims.tenant_id) or not scope_has(claims.scope, scope_required)
--[[ LEGACY
    or not text(claims.sub) or not text(claims.tenant_id) or not scope_has(claims.scope, labels['ouf-capability'])
--]]
-- END CSV
    or type(claims.exp) ~= 'number' or claims.exp <= ngx.time() then return fail(403) end
local headers, err = ngx.req.get_headers(0)
local method = ngx.req.get_method()
-- BEGIN READER_PROOFS
if err or method ~= route.methods[1] or (method ~= 'GET' and method ~= 'HEAD')
--[[ LEGACY
if err or method ~= route.methods[1] or (method ~= 'GET' and method ~= 'POST')
--]]
-- END READER_PROOFS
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
-- BEGIN CSV
    if claims.scope ~= scope_required then
        return fail(403)
    end
    if action == 'file' and branch == 'API' then
        if client ~= labels['ouf-onboarding-workload'] and client ~= labels['ouf-ingestion-workload'] then
            return fail(403)
        end
-- BEGIN REFERENCES
    elseif caller == 'onboarding-or-udp' then
        if ctx.ouf_row_document.contract == 'ReferenceCandidatesV1'
            and (client ~= labels['ouf-onboarding-workload'] or branch ~= 'UNBOUND') then return fail(403) end
        if client ~= labels['ouf-onboarding-workload'] and client ~= labels['ouf-udp-workload'] then return fail(403) end
-- END REFERENCES
    elseif caller == 'mcp-or-semantic' then
        if client ~= labels['ouf-mcp-workload'] and client ~= labels['ouf-semantic-workload'] then
            return fail(403)
        end
    elseif caller == 'ingestion-or-udp' then
--[[ LEGACY
    if caller == 'ingestion-or-udp' then
--]]
-- END CSV
        if client ~= labels['ouf-ingestion-workload'] and client ~= labels['ouf-udp-workload'] then
            return fail(403)
        end
    elseif client ~= labels['ouf-' .. caller .. '-workload'] then return fail(403) end
end

-- BEGIN READER_PROOFS
if method == 'HEAD' then
    local scope, cause = headers['ouf-ready-scope'], headers['ouf-ready-cause']
    local causes = {pin='PIN', ['csv-evidence']='EVIDENCE', attest='ATTEST',
                    catalog='CATALOG_UNAVAILABLE', assess='SOURCE_UNAVAILABLE'}
    if headers['idempotency-key']
        or not text(scope) or #scope ~= 71 or not scope:match('^sha256:[0-9a-f]+$')
        or not text(cause) or (cause ~= causes[action]
            and not (action == 'catalog' and cause == 'SOURCE_UNAVAILABLE')) then return fail(400) end
end
-- END READER_PROOFS
if action == 'publication-active' or action == 'handoff-read' then
    -- Compare the raw target too. Reject aliases, extra segments and query overrides.
    if not ngx.re.find(ngx.var.request_uri, route.vars[1][3], 'j')
        or ngx.var.request_uri:find('/%.%.?/') then return fail(400) end
-- BEGIN CSV
    if action == 'publication-active' and not owner
--[[ LEGACY
    if action == 'publication-active'
--]]
-- END CSV
        and claims.source_id ~= ngx.var.request_uri:match('/([^/]+)/active$') then return fail(403) end
-- BEGIN READER_PROOFS
elseif action == 'pin' then
--[[ LEGACY
elseif method == 'GET' and action ~= 'catalog' then
--]]
-- END READER_PROOFS
    if ngx.var.request_uri:match('^([^?]+)%?') ~= route.uri then return fail(400) end
-- BEGIN READER_PROOFS
    local args, truncated = ngx.req.get_uri_args(6)
--[[ LEGACY
    local args, truncated = ngx.req.get_uri_args(5)
--]]
-- END READER_PROOFS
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
-- BEGIN CSV
    if action == 'file' then
        required = {ref=true}
        if not text(args.ref) or not args.ref:match('^object://[a-z0-9._/%-]+$') then return fail(400) end
    end
    if action == 'pin' or action == 'source' then
-- BEGIN READER_PROOFS
        local function uuid(value)
            return text(value) and #value == 36
                and ngx.re.find(value, [[^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$]], 'jo')
        end
        if not uuid(args.profileId) or not text(args.profileVersion)
            or not args.profileVersion:match('^[1-9]%d*$')
            or tonumber(args.profileVersion) > 2147483647 then return fail(400) end
        local target = 'profileId=' .. args.profileId .. '&profileVersion=' .. args.profileVersion
        required = {profileId=true, profileVersion=true}
        if raw_query == target then
            -- MCP reads the frozen source by profile. Semantic alone searches for a technical pin.
            if method ~= 'GET' or (action == 'pin'
                and (claims.azp or claims.client_id) ~= labels['ouf-semantic-workload']) then return fail(400) end
        else
            local revision = args.expectedRevision
            if not uuid(args.practiceRef) or not uuid(args.analysisId)
                or not text(args.batchId) or #args.batchId ~= 64 or args.batchId:find('[^0-9a-f]')
                or not text(revision) or (revision ~= '0' and not revision:match('^[1-9]%d*$'))
                or tonumber(revision) > 2147483647 then return fail(400) end
            required.practiceRef, required.batchId, required.analysisId, required.expectedRevision = true,true,true,true
            target = target .. '&practiceRef=' .. args.practiceRef .. '&batchId=' .. args.batchId
                .. '&analysisId=' .. args.analysisId .. '&expectedRevision=' .. revision
            if raw_query ~= target then return fail(400) end
        end
--[[ LEGACY
        required = {profileId=true, profileVersion=true}
        if not text(args.profileId) or not text(args.profileVersion)
            or not ngx.re.find(args.profileId, [[^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$]], 'jo')
            or not args.profileVersion:match('^[1-9]%d*$') or tonumber(args.profileVersion) > 2147483647
            or raw_query ~= 'profileId=' .. args.profileId .. '&profileVersion=' .. args.profileVersion
            then return fail(400) end
--]]
-- END READER_PROOFS
        ctx.ouf_pin_selectors = args
        ctx.ouf_profile_tenant = claims.tenant_id
        -- The header allowlist below removes both caller-supplied proofs and receipts.
        if (claims.azp or claims.client_id) == labels['ouf-mcp-workload'] then
            ctx.ouf_get_delegation = headers['x-ouf-delegation']
        elseif action == 'pin' then
            ctx.ouf_technical_pin = true
        else return fail(403) end
    end
-- END CSV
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
-- BEGIN CODELIST
    if expected and ctx.ouf_codes then
        expected.extensions = true
        if doc.batchId ~= nil then expected.batchId, expected.expectedRevision = true, true end
    end
    -- Typed columns bind the batch and its revision even when no column uses a vocabulary.
    if (action == 'assess' or action == 'attest') and not ctx.ouf_codes then
        local value = doc.basis or doc.model
        for _, item in ipairs(type(value) == 'table' and type(value.evidence) == 'table' and value.evidence or {}) do
            if type(item) == 'table' and item.id == 'csv-typed-v1' then
                expected.batchId, expected.expectedRevision = true, true
                if type(value.source) ~= 'table' or value.source.mode ~= 'CSV'
                    or not text(doc.batchId) or #doc.batchId ~= 64 or not doc.batchId:match('^[0-9a-f]+$')
                    or type(doc.expectedRevision) ~= 'number' or doc.expectedRevision < 0
                    or doc.expectedRevision > 2147483647 or doc.expectedRevision % 1 ~= 0 then return fail(400) end
            end
        end
    end
-- END CODELIST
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
-- BEGIN CSV
        if claims.source_id == nil and (model.contract ~= 'ouf.row-model.v2' or src.mode ~= 'CSV'
            or type(src.unitProfileRef) ~= 'table' or src.unitProfileRef.unitRef ~= 'table:0') then
            return fail(403)
        end
-- END CSV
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
-- BEGIN CSV
    local source = claims.source_id
-- BEGIN CSV_VERSION
    if action == 'csv-version-differences' then
        ctx.ouf_onboarding_delegation = headers['x-ouf-onboarding-delegation']
    end
    -- All follow-ups carry only an opaque reference. UDP rebinds tenant,
    -- source and practice on each call, including each differences page.
    if owner and (not action:match('^csv%-version%-') or action == 'csv-version-start') then
--[[ LEGACY
    if owner then
--]]
-- END CSV_VERSION
        local candidate = doc.candidate or doc
        if candidate.mapping then
            local scope = candidate.mapping.scope
            if type(scope) ~= 'table' then return fail(400) end
            source = scope.sourceId
-- BEGIN REFERENCES
        elseif doc.binding then
            if doc.binding.tenant ~= claims.tenant_id then return fail(403) end
            source = doc.binding.sourceId
-- END REFERENCES
        elseif doc.lot then source = doc.lot.scope.sourceId
        elseif type(doc.scope) == 'table' then source = doc.scope.sourceId
        else source = doc.sourceId end
        if not valid_source_id(source) then return fail(403) end
    end
-- END CSV
    local function matches(part)
        if part == nil then return true end
        return type(part) == 'table' and (part.tenant == nil or part.tenant == claims.tenant_id)
-- BEGIN CSV
            -- Only Semantic can resolve the codelist (sourceId, profileHash)
            -- to a current CSV pin. A supplied claim must still match.
            and (part.sourceId == nil or part.sourceId == source
                or (action == 'codelist' and claims.source_id == nil))
            and (part.tenantId == nil or part.tenantId == claims.tenant_id)
--[[ LEGACY
            and (part.sourceId == nil or part.sourceId == claims.source_id)
--]]
-- END CSV
    end
    if not matches(doc) or (model and claims.source_id ~= nil and not matches(model.source))
        or (doc.lot and not matches(doc.lot.scope)) then return fail(403) end
    local kind = labels['ouf-exchange']
    local key = headers['idempotency-key']
-- BEGIN CSV
    if kind and kind ~= 'lot-write' then
--[[ LEGACY
    if kind then
--]]
-- END CSV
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
-- BEGIN CSV
        if owner and (key:sub(1,8) ~= 'handoff:' or payload.apiObservation ~= nil
            or type(payload.sourceIdentity) ~= 'table' or payload.sourceIdentity.sourceId ~= source
            or payload.ingestionRunId ~= doc.lot.ingestionRunId
            or payload.publicationRef ~= doc.lot.scope.bundleRef) then return fail(403) end
        local function same_lot(part)
            if part == nil then return true end
            if part.lot ~= nil or part.scope ~= nil then return false end
            for _, name in ipairs({'lotId', 'ingestionRunId', 'partitionKey', 'sequenceNo', 'revision', 'bundleHash'}) do
                if part[name] ~= nil and part[name] ~= doc.lot[name] then return false end
            end
            return (part.bundleRef == nil or part.bundleRef == doc.lot.scope.bundleRef)
                and (part.publicationRef == nil or part.publicationRef == doc.lot.scope.bundleRef)
        end
        if not same_lot(payload) or not same_lot(payload.sourceIdentity) or not same_lot(refs)
            or (payload.sourceIdentity and payload.sourceIdentity.typeCode ~= nil
                and payload.sourceIdentity.typeCode ~= item.typeCode)
            or (payload.lineageId ~= nil and payload.lineageId ~= item.lineageId) then return fail(403) end
-- END CSV
        if key:sub(1,8) == 'handoff:' then
-- BEGIN CSV
            if item.sourceObjectId ~= 'sha256:' .. key:sub(9) or type(payload.sourceIdentity) ~= 'table'
                or payload.sourceIdentity.sourceObjectId ~= item.sourceObjectId then return fail(400) end
-- END CSV
            if #key ~= 72 or not key:match('^handoff:[0-9a-f]+$') or item.handoffId:match('^api:')
                or payload.apiObservation or not text(file) or #file ~= 71
                or not file:match('^sha256:[0-9a-f]+$') then return fail(400) end
-- BEGIN CSV
        elseif file or key ~= item.handoffId or (payload.sourceIdentity and not item.handoffId:match('^api:'))
            then return fail(400) end
--[[ LEGACY
        elseif file or key ~= item.handoffId then return fail(400) end
--]]
-- END CSV
    elseif action == 'udp-lot-outcomes' or action == 'onboarding-lot-outcomes' then
        if key ~= doc.outcomeHash then return fail(400) end
    end
-- BEGIN CSV
-- BEGIN FAMILIES
    for _, list in ipairs({doc.terms, doc.roots}) do
        local previous
        for _, iri in ipairs(list) do
--[[ LEGACY
    if action == 'terms' then
        local previous
        for _, iri in ipairs(doc.terms) do
--]]
-- END FAMILIES
            -- Semantic uses Java String.length/compareTo (unsigned UTF-16).
            -- Count supplementary characters twice and move U+E000..FFFF
            -- after them for comparison. UTF-8 already orders the other ranges.
            local _, continuation = iri:gsub('[\128-\191]', '')
            local _, supplementary = iri:gsub('[\240-\244]', '')
            local ordered = iri:gsub('\238', '\254'):gsub('\239', '\255')
            if #iri - continuation + supplementary > 2048 or (previous and previous >= ordered) then
                return fail(400)
            end
            previous = ordered
        end
    end
-- END CSV
    if action == 'codelist' then
        local counted = doc.values[1].count ~= nil
-- BEGIN CSV
        -- Draft CSV evidence always carries frequencies. API enums do not.
        if not counted and claims.source_id == nil then return fail(403) end
-- END CSV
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
-- BEGIN CSV
        local function child(part, field)
            if type(part) == 'table' then return part[field] end
        end
        local extraction = pub.extractionProfile
        local runtime = child(extraction, 'runtime')
        local execution = child(runtime, 'execution')
        local source_type, object_type = pub.semanticMapping.sourceType, pub.objectTypes[1]
        local udp = child(runtime, 'udp')
        local materialization = child(udp, 'materialization')
        local schema, policy = mapping.source.sourceSchemaRef, mapping.authorityPolicyRef
        local function same_pins(part)
            return matches(part) and (not part or (
                (part.schemaRef == nil or part.schemaRef == schema)
                and (part.authorityPolicyRef == nil or part.authorityPolicyRef == policy)))
        end
        if source_type.typeCode ~= scope.typeCode or object_type.typeCode ~= scope.typeCode
            or schema ~= evidence.sourceSchemaRef or policy ~= evidence.authorityPolicyRef
            or not same_pins(object_type) or not same_pins(pub.authorityProfile)
            or not same_pins(extraction) or not same_pins(execution)
            or (execution and execution.sourceSchemaRef ~= schema)
            or not matches(udp) or not matches(materialization)
            or (materialization and materialization.policyRef ~= policy)
            then return fail(403) end
        for _, rule in ipairs(child(pub.authorityProfile, 'rules') or {}) do
            if not same_pins(rule) then return fail(403) end
        end
        local projection = child(extraction, 'projection')
        if projection then
            for code in pairs(projection) do
                if code ~= scope.typeCode then return fail(403) end
            end
        end
        -- Authority can include multiple sources in priority order.
        -- Never descend into projected columns or their values.
        for _, rule in ipairs(child(materialization, 'properties') or {}) do
            local found = false
            for _, id in ipairs(rule.authorityOrder) do
                if not valid_source_id(id) then return fail(403) end
                if id == source then found = true end
            end
            if not found or not matches(rule) then return fail(403) end
        end
        if not matches(source_type) or not matches(runtime)
            or not matches(pub.semanticMapping) or not matches(evidence.manifest)
            or not matches(mapping.model) or not matches(mapping.model.source) or not matches(mapping.model.scope)
            or (execution and execution.sourceSchemaId ~= nil and execution.sourceSchemaId ~= source)
            or not text(scope.bundleRef) or scope.tenant ~= claims.tenant_id or scope.sourceId ~= source
            or evidence.model.tenant ~= claims.tenant_id or evidence.model.source.sourceId ~= source
            or (pub.bundleVersion ~= nil and pub.bundleVersion ~= scope.bundleVersion) then return fail(403) end
        if owner and (mode ~= 'CSV' or type(pub.source) ~= 'table' or pub.source.sourceId ~= source
            or pub.source.sourceKind ~= 'INTERNAL_MANAGED' or pub.source.acquisitionMode ~= 'MANAGED'
            or not execution or execution.acquisitionMode ~= 'INTERNAL_MANAGED_CSV'
            or execution.sourceSchemaId ~= source) then return fail(403) end
        for _, name in ipairs({'tenant', 'sourceId', 'typeCode', 'bundleRef', 'bundleVersion'}) do
            if not text(scope[name]) or evidence.scope[name] ~= scope[name] then return fail(403) end
            for _, part in ipairs({pub, mapping.model, evidence.model, native}) do
                if part.scope and part.scope[name] ~= scope[name] then return fail(403) end
                if part[name] ~= nil and part[name] ~= scope[name] then return fail(403) end
            end
        end
--[[ LEGACY
        if not matches(pub.extractionProfile) or not text(scope.bundleRef)
            or scope.tenant ~= claims.tenant_id or scope.sourceId ~= claims.source_id
            or evidence.model.tenant ~= claims.tenant_id or evidence.model.source.sourceId ~= claims.source_id
            or evidence.scope.tenant ~= claims.tenant_id or evidence.scope.sourceId ~= claims.source_id
            or evidence.scope.bundleRef ~= scope.bundleRef then return fail(403) end
--]]
-- END CSV
        for _, name in ipairs({'bundleHash', 'configurationHash', 'configRevision', 'onboardingVersionId'}) do
            if mapping[name] ~= evidence[name] then return fail(400) end
        end
-- BEGIN CSV
        local asset = candidate.asset
        if (mode == 'CSV') ~= (asset ~= nil) then return fail(400) end
        if asset then
-- BEGIN CSV_LOCAL_KEY
            -- A technical column stays in the ordered INCLUDE projection.
            -- Leave open, pre-extension candidates to their existing owners.
            local plan = evidence.model.plan
            local function has_local(leaves)
                if type(leaves) ~= 'table' then return false end
                for _, leaf in ipairs(leaves) do
                    if child(child(leaf, 'target'), 'role') == 'LOCAL_KEY' then return true end
                end
                return false
            end
            if has_local(mapping.include) or has_local(child(plan, 'leaves')) then
                if type(child(plan, 'leaves')) ~= 'table' or type(plan.groups) ~= 'table'
                    or evidence.changeRepresentationProfile ~= 'FULL_SNAPSHOT' then return fail(400) end
                local function equal(expected, actual)
                    if type(expected) ~= 'table' then return expected == actual end
                    if type(actual) ~= 'table' then return false end
                    for key, value in pairs(expected) do
                        if not equal(value, actual[key]) then return false end
                    end
                    for key in pairs(actual) do
                        if expected[key] == nil then return false end
                    end
                    return true
                end
                local expected = {groups = plan.groups, include = {}}
                for _, leaf in ipairs(plan.leaves) do
                    if leaf.action == 'INCLUDE' then
                        local entry = {}
                        for key, value in pairs(leaf) do entry[key] = value end
                        entry.alternatives = {}
-- BEGIN CODELIST
                        -- MappingBundleCompiler publishes the THS approval instead of evidenceRef.
                        if ctx.ouf_codes and child(entry.codelist, 'rule') then
                            local approval = evidence.model.result.approval
                            if not approval then return fail(400) end
                            local code, published = {}, {}
                            for k,v in pairs(entry.codelist) do code[k] = v end
                            for k,v in pairs(approval) do published[k] = v end
                            published.decisionId = approval.receiptRef:match('^ths:row%-model:(.+)$')
                            published.decision, published.delegateAdditiveUpdates = 'APPROVE', false
                            code.evidenceRef, code.approval = nil, published
                            entry.codelist = code
                        end
-- END CODELIST
                        expected.include[#expected.include + 1] = entry
                    end
                end
                if not equal(expected, {groups = mapping.groups, include = mapping.include}) then return fail(400) end
            end
-- END CSV_LOCAL_KEY
            local source = evidence.model.source
            if type(source.observed) ~= 'table' or asset.fileHash ~= source.observed.fileHash
-- BEGIN CSV_VERSION
                or asset.rows ~= source.observed.rowCount
--[[ LEGACY
                or #asset.rowGroups ~= #asset.rowHashes or #asset.rowHashes ~= source.observed.rowCount
--]]
-- END CSV_VERSION
                then return fail(400) end
            for name, value in pairs(asset.unitProfileRef) do
                if type(source.unitProfileRef) ~= 'table' or source.unitProfileRef[name] ~= value
                    or type(mapping.source.unitProfileRef) ~= 'table' or mapping.source.unitProfileRef[name] ~= value
                    then return fail(400) end
            end
-- BEGIN CSV_VERSION
            -- csv_version.lua checked both complete assets on the original wire.
--[[ LEGACY
            if kind == 'install' then
                local copy = doc.asset
                if not copy or copy.fileHash ~= asset.fileHash or #copy.rowHashes ~= #asset.rowHashes
                    or #copy.rowGroups ~= #asset.rowGroups then return fail(400) end
                for name, value in pairs(asset.unitProfileRef) do
                    if copy.unitProfileRef[name] ~= value then return fail(400) end
                end
                for i, hash in ipairs(asset.rowHashes) do
                    if copy.rowHashes[i] ~= hash or copy.rowGroups[i] ~= asset.rowGroups[i] then return fail(400) end
                end
            end
--]]
-- END CSV_VERSION
        end
-- END CSV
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
-- BEGIN CSV
    local common = name == 'accept' or name == 'x-correlation-id'
-- BEGIN READER_PROOFS
    if method == 'HEAD' and (name == 'ouf-ready-scope' or name == 'ouf-ready-cause') then common = true end
-- END READER_PROOFS
-- BEGIN LOT_STATE
    -- What Ingestion tells about its lot. An unusable value is removed: it never stops the decision.
    if name == 'x-ouf-lot-state' and text(headers[name]) and #headers[name] <= 1024
        and headers[name]:find('^[ -~]+$') then common = true end
-- END LOT_STATE
    local json_header = name == 'content-type' and method == 'POST' and action ~= 'catalog'
    if not session and not common and name ~= 'host' and name ~= 'content-length' and not json_header and name ~= 'authorization'
--[[ LEGACY
    if not session and name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' and name ~= 'authorization'
--]]
-- END CSV
        and not (name == 'idempotency-key' and labels['ouf-mediation'] == 'row-model-v2')
        and not (action == 'lot-handoffs' and name == 'x-ouf-file-hash') then
        ngx.req.clear_header(name)
    end
end
-- BEGIN CSV
if owner then ngx.req.set_header('X-OUF-Source-Binding', 'OWNER') end
-- END CSV
