return function(conf, ctx)
    -- This is set in the NGINX proxy location that enforces the adapter TLS profile.
    if ngx.var.ouf_source_api_tls_verified ~= '1' then
        return 503, {code = 'SOURCE_UNAVAILABLE'}
    end
    -- The access phase runs after openid-connect verifies the bearer against the configured JWKS.
    local cjson = require('cjson.safe')
    local function deny(status, code)
        return status, {code = code}
    end
    local function forbidden()
        return deny(403, 'SOURCE_ADMISSION_DENIED')
    end
    local function invalid()
        return deny(400, 'SOURCE_REQUEST_INVALID')
    end
    local function printable(value)
        return type(value) == 'string' and #value > 0 and #value <= 512
            and not value:find('[^!-~]')
    end
    local function base64url(value)
        return (ngx.encode_base64(value, true):gsub('%+', '-'):gsub('/', '_'))
    end

    local route = ctx.matched_route.value
    local oidc = route.plugins['openid-connect']
    local installation = route.labels['ouf-installation']
    local issuer = oidc.claim_validator.issuer.valid_issuers[1]
    local audience = oidc.client_id
    local scope = oidc.required_scopes[1]
    local ingestion = route.labels['ouf-ingestion-workload']
    local onboarding = route.labels['ouf-onboarding-workload']
    local auth = ngx.var.http_authorization
    local token = type(auth) == 'string' and auth:match('^[Bb]earer%s+([^%s]+)$')
    local payload = token and token:match('^[^.]+%.([A-Za-z0-9_-]+)%.[^.]+$')
    local raw = payload and ngx.decode_base64(payload:gsub('-', '+'):gsub('_', '/')
        .. string.rep('=', (4 - #payload % 4) % 4))
    local claims = raw and cjson.decode(raw)
    if type(claims) ~= 'table' then return forbidden() end

    local workload = claims.azp or claims.client_id
    local audience_ok = claims.aud == audience
    if type(claims.aud) == 'table' then
        for _, value in ipairs(claims.aud) do
            if value == audience then audience_ok = true end
        end
    end
    local scope_ok = false
    if type(claims.scope) == 'string' then
        for value in claims.scope:gmatch('%S+') do
            if value == scope then scope_ok = true end
        end
    end
    local now = ngx.time()
    local tenant = claims.tenant_id
    if claims.iss ~= issuer or not audience_ok or not scope_ok or claims.ouf_actor_type ~= 'SERVICE'
        or not printable(ingestion) or not printable(onboarding) or ingestion == onboarding
        or (workload ~= ingestion and workload ~= onboarding)
        or (claims.azp ~= nil and claims.client_id ~= nil and claims.azp ~= claims.client_id)
        or type(tenant) ~= 'string' or #tenant > 128 or not tenant:match('^[A-Za-z0-9][A-Za-z0-9._:-]*$')
        or not printable(claims.sub) or type(claims.exp) ~= 'number' or claims.exp % 1 ~= 0 or claims.exp <= now
        or type(claims.iat) ~= 'number' or claims.iat % 1 ~= 0 or claims.iat > now
        or (claims.nbf ~= nil and (type(claims.nbf) ~= 'number' or claims.nbf > now)) then
        return forbidden()
    end

    local method, target = ngx.req.get_method(), ngx.var.request_uri
    local headers = ngx.req.get_headers(0)
    local length = headers['content-length']
    local maximum = route.plugins['client-control'].max_body_size
    if method ~= 'POST' or target ~= route.uri or headers['transfer-encoding'] or headers['content-encoding']
        or headers.expect or type(length) ~= 'string' or not length:match('^[0-9]+$')
        or #length > 6 or tonumber(length) > maximum then
        return invalid()
    end
    ngx.req.read_body()
    local body = ngx.req.get_body_data()
    local buffered = ngx.req.get_body_file()
    if buffered then
        local file = io.open(buffered, 'rb')
        if not file then return deny(503, 'SOURCE_UNAVAILABLE') end
        body = file:read(maximum + 1)
        file:close()
    end
    if not body or #body ~= tonumber(length) then return invalid() end

    local key_env = route.labels['ouf-source-fetch-key-env']
    local key = type(key_env) == 'string' and key_env:match('^[A-Z][A-Z0-9_]+$') and os.getenv(key_env)
    if type(key) ~= 'string' or #key ~= 64 or key:find('[^0-9a-fA-F]') then
        return deny(503, 'SOURCE_UNAVAILABLE')
    end
    local hex = require('resty.string').to_hex
    local digest = require('resty.openssl.digest').new('sha256')
    local hash = digest and digest:final(method .. '\n' .. target .. '\n' .. body)
    if not hash then return deny(503, 'SOURCE_UNAVAILABLE') end
    local purpose = 'ouf-source-api-fetch-v1'
    local values = {actor='SERVICE', audience=audience, exp=math.min(claims.exp, now+30), iat=now,
        installation=installation, issuer=issuer, purpose=purpose, requestHash=hex(hash),
        scope=scope, subject=claims.sub, tenant=tenant, workload=workload}
    local fields = {}
    -- Match the Python reference serialization, including field order and unescaped slashes.
    for _, name in ipairs({'actor', 'audience', 'exp', 'iat', 'installation', 'issuer', 'purpose',
            'requestHash', 'scope', 'subject', 'tenant', 'workload'}) do
        local value = cjson.encode(values[name])
        if not value then return deny(503, 'SOURCE_UNAVAILABLE') end
        fields[#fields+1] = '"' .. name .. '":' .. value:gsub('\\/', '/')
    end
    local encoded = base64url('{' .. table.concat(fields, ',') .. '}')
    if #encoded > 4031 then return forbidden() end
    local hmac = require('resty.openssl.hmac').new(key, 'sha256')
    local signed = hmac and hmac:final(purpose .. '.' .. encoded)
    if not signed then return deny(503, 'SOURCE_UNAVAILABLE') end

    for name in pairs(headers) do
        if name ~= 'content-type' and name ~= 'content-length' and name ~= 'host' then
            ngx.req.clear_header(name)
        end
    end
    ngx.req.set_header('X-OUF-Source-Fetch-Receipt', encoded .. '.' .. hex(signed))
end
