return function(conf, ctx)
    local function deny(status, code)
        return status, {code=code}
    end
    local route = ctx.matched_route.value
    local path = ngx.var.request_uri
    local source = type(path) == 'string' and path:match('^/api/onboarding/v1/sources/([a-z0-9][a-z0-9-]*)/schema%-surveillance$')
    local headers, err = ngx.req.get_headers(0)
    if err or not source or #source > 160 or ngx.req.get_method() ~= 'POST'
        or headers['content-encoding'] or headers['transfer-encoding'] or headers.expect
        or type(headers['content-type']) ~= 'string'
        or headers['content-type']:match('^%s*([^;%s]+)') ~= 'application/json' then
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    -- The OIDC plugin verifies the token before this access hook.
    local cjson = require('cjson.safe')
    local auth = ngx.var.http_authorization
    local token = type(auth) == 'string' and auth:match('^[Bb]earer%s+([^%s]+)$')
    local raw = token and require('resty.jwt'):load_jwt(token)
    local claims = raw and raw.valid and raw.payload
    local oidc = route.plugins['openid-connect']
    local function text(value)
        return type(value) == 'string' and #value > 0 and #value <= 512 and not value:find('[^!-~]')
    end
    if type(claims) ~= 'table' or claims.ouf_actor_type ~= 'SERVICE'
        or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1]
        or (claims.azp or claims.client_id) ~= route.labels['ouf-ingestion-workload']
        or (claims.azp and claims.client_id and claims.azp ~= claims.client_id)
        or not text(claims.sub) or not text(claims.acr)
        or type(claims.tenant_id) ~= 'string' or #claims.tenant_id > 128
        or not claims.tenant_id:match('^[A-Za-z0-9][A-Za-z0-9._:-]*$')
        or type(claims.exp) ~= 'number' or claims.exp <= ngx.time()
        or type(claims.scope) ~= 'string' or #claims.scope > 4096 or claims.scope:find('[%c]') then
        return deny(403, 'SOURCE_ADMISSION_DENIED')
    end
    local scope_ok = false
    for scope in claims.scope:gmatch('%S+') do
        if scope == oidc.required_scopes[1] then scope_ok = true end
    end
    local audience = claims.aud
    local audience_ok = audience == oidc.client_id
    if type(audience) == 'table' then
        for _, value in ipairs(audience) do
            if not text(value) then return deny(403, 'SOURCE_ADMISSION_DENIED') end
            if value == oidc.client_id then audience_ok = true end
        end
        audience = table.concat(audience, ' ')
    end
    if not scope_ok or not audience_ok then return deny(403, 'SOURCE_ADMISSION_DENIED') end

    local body = require('apisix.core').request.get_body(65536)
    if not body or #body > 65536 or not unique_members(cjson, body) then
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    local report = cjson.decode(body)
    local notice = type(report) == 'table' and (report.detail or report)
    local states = {OPEN=true,UPDATE=true,RESOLVED=true}
    local prefix = 'ingestion:' .. claims.tenant_id .. ':' .. source .. ':'
    if type(notice) ~= 'table' or not states[notice.state] or type(notice.incidentKey) ~= 'string'
        or notice.incidentKey:sub(1, #prefix) ~= prefix
        or #notice.incidentKey > #prefix + 128 or not notice.incidentKey:sub(#prefix+1):match('^[A-Za-z0-9_-]+$') then
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    local schema = notice.observedSchema
    if notice.state == 'OPEN' and type(schema) ~= 'table' then
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    local schema_ref, fingerprint, classification = report.observedSchemaRef, report.observedFingerprint,
        report.classification
    if report == notice and schema_ref == nil and fingerprint == nil and classification == nil then
        if type(schema) ~= 'table' then return deny(400, 'SOURCE_REQUEST_INVALID') end
        local version, fields_hash = schema.schemaVersion, schema.fieldsSha256
        local checkpoint = notice.frozenCheckpointRef
        local scope = type(checkpoint) == 'string' and checkpoint:match('^api%-position:([A-Za-z0-9_-]+)/[0-9]+$')
        if type(version) ~= 'string' or #version > 128 or not version:match('^[A-Za-z0-9._:-]+$')
            or not scope or #scope > 128 or (fields_hash ~= nil and fields_hash ~= cjson.null
            and (type(fields_hash) ~= 'string' or #fields_hash ~= 64 or not fields_hash:match('^[0-9a-f]+$'))) then
            return deny(400, 'SOURCE_REQUEST_INVALID')
        end
        local evidence = cjson.encode({version, fields_hash or cjson.null})
        local digest = require('resty.openssl.digest').new('sha256')
        local hash = evidence and digest and digest:final(evidence)
        if not hash then return deny(503, 'SOURCE_UNAVAILABLE') end
        local evidence_hash = require('resty.string').to_hex(hash)
        schema_ref = 'api-schema:' .. scope .. '/' .. evidence_hash
        fingerprint = type(fields_hash) == 'string' and fields_hash or 'unverified:' .. evidence_hash
        classification = 'UNKNOWN'
    end
    local classifications = {UNCHANGED=true,ADDITIVE=true,BREAKING=true,UNKNOWN=true}
    if not text(schema_ref) or not text(fingerprint) or not classifications[classification] then
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    if report ~= notice then
        for _, name in ipairs({'observedSchemaRef','previousFingerprint','observedFingerprint','classification'}) do
            if notice[name] ~= nil and report[name] ~= notice[name] then return deny(400, 'SOURCE_REQUEST_INVALID') end
        end
    else
        -- Onboarding's existing API receives the schema report with V4 evidence in detail.
        local metadata = cjson.encode({observedSchemaRef=schema_ref,
            previousFingerprint=notice.previousFingerprint, observedFingerprint=fingerprint,
            classification=classification})
        if not metadata then return deny(400, 'SOURCE_REQUEST_INVALID') end
        -- Keep the original JSON inside detail, including empty arrays.
        body = metadata:sub(1, -2) .. ',"detail":' .. body .. '}'
        if #body > 65536 then return deny(400, 'SOURCE_REQUEST_INVALID') end
        ngx.req.set_body_data(body)
    end
    -- The response hook translates the owner's creation status for the producer.
    ctx.ouf_source_api_notice_admitted = true
    for name in pairs(headers) do
        if name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' then
            ngx.req.clear_header(name)
        end
    end
    ngx.req.set_header('X-OUF-Gateway-Verified', 'true')
    ngx.req.set_header('X-OUF-Service-Principal', claims.azp or claims.client_id)
    ngx.req.set_header('X-OUF-Principal-ID', claims.sub)
    ngx.req.set_header('X-OUF-Tenant-ID', claims.tenant_id)
    ngx.req.set_header('X-OUF-Actor-Type', 'SERVICE')
    ngx.req.set_header('X-OUF-Authentication-Context-Ref', claims.acr)
    ngx.req.set_header('X-OUF-Token-Issuer', claims.iss)
    ngx.req.set_header('X-OUF-Token-Audience', audience)
    ngx.req.set_header('X-OUF-Granted-Scopes', claims.scope)
end
