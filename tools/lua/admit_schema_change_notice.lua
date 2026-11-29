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
    local workload = route.labels['ouf-ingestion-workload']
    local function text(value)
        return type(value) == 'string' and #value > 0 and #value <= 512 and not value:find('[^!-~]')
    end
    if type(claims) ~= 'table' or claims.ouf_actor_type ~= 'SERVICE'
        or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1]
        or not text(workload) or (claims.azp or claims.client_id) ~= workload
        or (claims.azp and claims.client_id and claims.azp ~= claims.client_id)
        or not text(claims.sub) or not text(claims.acr)
        or type(claims.tenant_id) ~= 'string' or #claims.tenant_id > 128
        or not claims.tenant_id:match('^[A-Za-z0-9][A-Za-z0-9._:-]*$')
        or type(claims.exp) ~= 'number' or claims.exp <= ngx.time()
        or type(claims.scope) ~= 'string' or #claims.scope > 4096 or claims.scope:find('[%c]') then
        return deny(403, 'SOURCE_ADMISSION_DENIED')
    end
    -- The issuer grants the resource scope separately from the route scope.
    local notice_scope = oidc.required_scopes[1]
    local source_scope = notice_scope .. ':' .. claims.tenant_id .. ':' .. source
    local scope_ok, source_ok = false, false
    for scope in claims.scope:gmatch('%S+') do
        if scope == notice_scope then scope_ok = true end
        if scope == source_scope then source_ok = true end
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
    if not scope_ok or not source_ok or not audience_ok then return deny(403, 'SOURCE_ADMISSION_DENIED') end

    local core = require('apisix.core')
    local body = core.request.get_body(65536)
    if not body or #body > 65536 or not unique_members(cjson, body) then
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    -- Recover the predecessor's flat notice without changing JSON array types.
    local wire = cjson.new()
    wire.decode_array_with_array_mt(true)
    local function is_array(value)
        return getmetatable(value) == wire.array_mt
    end
    local report = wire.decode(body)
    if type(report) ~= 'table' then return deny(400, 'SOURCE_REQUEST_INVALID') end
    local notice = report
    if report.detail ~= nil then
        local detail = report.detail
        if type(detail) ~= 'table' then return deny(400, 'SOURCE_REQUEST_INVALID') end
        for name in pairs(report) do
            if name ~= 'detail' and name ~= 'observedSchemaRef' and name ~= 'previousFingerprint'
                and name ~= 'observedFingerprint' and name ~= 'classification' then
                return deny(400, 'SOURCE_REQUEST_INVALID')
            end
        end
        for _, name in ipairs({'observedSchemaRef', 'previousFingerprint', 'observedFingerprint', 'classification'}) do
            if detail[name] ~= nil and detail[name] ~= report[name] then
                return deny(400, 'SOURCE_REQUEST_INVALID')
            end
        end
        notice = {}
        for name in pairs(NOTICE_SCHEMA.properties) do notice[name] = detail[name] end
        for _, name in ipairs({'observedSchemaRef', 'previousFingerprint', 'observedFingerprint', 'classification'}) do
            notice[name] = report[name]
        end
        if detail.positionState == 'SOURCE_EPOCH_CHANGED' then
            notice.positionState = 'EPOCH_CHANGED'
        end
        -- The predecessor used this default before D-110 made the reason explicit.
        if notice.state == 'RESOLVED' and notice.reason == nil then notice.reason = 'SCHEMA_RETURNED' end
    end
    -- The APISIX schema validator accepts an empty Lua table as either JSON type.
    local observed_schema = notice.observedSchema
    if (notice.differences ~= nil and not is_array(notice.differences))
        or (type(observed_schema) == 'table' and observed_schema.fields ~= nil
            and not is_array(observed_schema.fields))
        or not core.schema.check(NOTICE_SCHEMA, notice) then
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    local prefix = 'ingestion:' .. claims.tenant_id .. ':' .. source .. ':'
    if notice.incidentKey:sub(1, #prefix) ~= prefix
        or #notice.incidentKey > #prefix + 128
        or not notice.incidentKey:sub(#prefix+1):match('^[A-Za-z0-9_-]+$') then
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    if report ~= notice then
        body = wire.encode(notice)
        if not body or #body > 65536 then return deny(400, 'SOURCE_REQUEST_INVALID') end
        ngx.req.set_body_data(body)
        ctx.ouf_legacy_notice_key = notice.incidentKey
    end
    for name in pairs(headers) do
        if name ~= 'host' and name ~= 'content-length' and name ~= 'content-type' then
            ngx.req.clear_header(name)
        end
    end
    local correlation = headers['x-correlation-id']
    if type(correlation) == 'string' and #correlation <= 128 and correlation:match('^[A-Za-z0-9._:-]+$') then
        ngx.req.set_header('X-Correlation-ID', correlation)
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
