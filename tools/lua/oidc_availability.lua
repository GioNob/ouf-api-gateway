return function(conf, ctx)
    __OWNER_EXIT__
    __RETRY_AFTER__
    local oidc = ctx.matched_route.value.plugins['openid-connect']
    local wait_status, delay = 503, '5'
    local function unavailable()
        ngx.header['WWW-Authenticate'] = nil
        ngx.header['Retry-After'] = delay
        return ngx.exit(owner_exit_status(wait_status))
    end
    -- Same challenge as the standard plugin: without it a client cannot sign in again.
    local function refused()
        ngx.header['WWW-Authenticate'] = 'Bearer realm="' .. (oidc.realm or 'apisix') .. '", error="invalid_token"'
        return ngx.exit(401)
    end

    -- Unverified input may only reject or select a key. The standard plugin
    -- still verifies the signature, claims and scopes in rewrite.
    local auth = ngx.req.get_headers().Authorization
    if not auth then return end -- native bearer_only challenge
    if type(auth) ~= 'string' then return refused() end
    local scheme, token = auth:match('^(%S+) +(%S+)%s*$')
    if not token or scheme:lower() ~= 'bearer' then return refused() end
    local ok, jwt = pcall(function() return require('resty.jwt'):load_jwt(token) end)
    if not ok or not jwt or not jwt.valid or type(jwt.header) ~= 'table'
        or type(jwt.payload) ~= 'table' then return refused() end
    local kid = jwt.header.kid
    if kid ~= nil and type(kid) ~= 'string' then return refused() end

    local json = require('cjson.safe')
    local keys, discovery = ngx.shared.jwks, ngx.shared.discovery
    if not keys or not discovery then return unavailable() end
    local url, ttl = oidc.discovery, oidc.jwk_expires_in
    local validators = (oidc.claim_validator or {}).issuer
    local issuer = validators and validators.valid_issuers[1]
    local prefix = 'ouf:oidc:1:' .. url
    -- One deadline per configured discovery endpoint, independent of kid and
    -- snapshot TTL. Consult disk only on a miss during refresh or handoff.
    local pause = prefix .. ':pause'
    local function checkpoint()
        local dir = os.getenv('OUF_OIDC_WAIT_DIR') or '/usr/local/apisix/logs'
        return dir .. '/ouf-oidc-' .. ngx.md5(url) .. '.wait'
    end
    local function blocked(raw)
        if not raw then return false end
        local code, deadline = raw:match('^(%d%d%d) (%d+)$')
        code, deadline = tonumber(code), tonumber(deadline)
        if not deadline or deadline > 9999999999999 or not (code == 408 or code == 425 or code == 429
            or code >= 500 and code <= 599) then
            ngx.log(ngx.ERR, 'invalid OIDC wait checkpoint')
            return true
        end
        local left = deadline - math.floor(ngx.now()*1000)
        if left <= 0 then return false end
        wait_status, delay = code, tostring(math.ceil(left/1000))
        return true
    end
    local function paused()
        local raw = keys:get(pause)
        if raw then return blocked(raw) end
        local file, _, err = io.open(checkpoint(), 'rb')
        if not file then
            if err == 2 then return false end -- ENOENT on the first refresh
            ngx.log(ngx.ERR, 'cannot read OIDC wait checkpoint')
            return true
        end
        raw = file:read(32)
        file:close()
        if not blocked(raw or '') then return false end
        if raw then keys:safe_set(pause, raw, tonumber(delay)) end
        return true
    end
    local function save(raw)
        local path = checkpoint()
        local file = io.open(path .. '.next', 'wb')
        if not file then return false end
        local written = file:write(raw)
        return file:close() and written and os.rename(path .. '.next', path)
    end
    local pending
    local function get(uri)
        local http = require('resty.http').new()
        http:set_timeout(2000)
        -- request_uri buffers the body and loses the headers on a short read.
        local parts = http:parse_uri(uri, false)
        if not parts or not http:connect({scheme=parts[1], host=parts[2], port=parts[3],
            ssl_server_name=parts[2], ssl_verify=oidc.ssl_verify ~= false}) then return end
        local res = http:request({method='GET', path=parts[4], query=parts[5]})
        if not res then http:close() return end
        if res.status ~= 200 then
            local hint = res.headers and res.headers['Retry-After']
            if res.status == 408 or res.status == 425 or res.status == 429 or res.status >= 500 and res.status <= 599 then
                wait_status = res.status
                local seconds = retry_after(hint)
                if seconds then
                    delay = seconds
                    pending = string.format('%d %.0f', wait_status, math.ceil(ngx.now()*1000) + seconds*1000)
                end
            end
            http:close()
            return nil
        end
        local body, err = res:read_body()
        http:close()
        if err or not body then return end
        local data = json.decode(body)
        if type(data) == 'table' then return data end
    end
    local function fetch()
        local doc = get(url)
        if not doc or type(doc.issuer) ~= 'string' or doc.issuer == ''
            or type(doc.jwks_uri) ~= 'string' or doc.jwks_uri:find('#')
            or (url:match('^https:') and doc.jwks_uri:match('^(%a+)://') ~= 'https')
            or (issuer and issuer ~= doc.issuer) then return nil end
        local set = get(doc.jwks_uri)
        if not set or type(set.keys) ~= 'table' then return nil end
        local rsa = {}
        for _, k in ipairs(set.keys) do
            if type(k) ~= 'table' then return nil end
            if k.kty == 'RSA' and (not k.use or k.use == 'sig') then
                if not ((type(k.n) == 'string' and type(k.e) == 'string')
                    or (type(k.x5c) == 'table' and type(k.x5c[1]) == 'string')) then return nil end
                rsa[#rsa+1] = k
            end
        end
        return {doc=doc, keys=rsa, at=ngx.now()}
    end
    local function known(snapshot)
        if kid == nil then return #snapshot.keys == 1 end
        for _, k in ipairs(snapshot.keys) do if k.kid == kid then return true end end
        return false
    end

    -- One coherent snapshot, independent of lazy PEM creation. The refresh
    -- gate is shared across workers/routes and never indexed by attacker data.
    local function current()
        local raw = keys:get(prefix)
        local s = raw and json.decode(raw)
        if s and (not issuer or issuer == s.doc.issuer) and ngx.now() < s.at + ttl then return s end
    end
    local s = current()
    local early = s and ((kid ~= nil and not known(s)) or ngx.now() >= s.at + ttl - math.min(30, ttl / 5))
    if not s or early then
        local gate = prefix .. ':refresh'
        local start = ngx.now()
        local cooldown = prefix .. ':early'
        local held = blocked(keys:get(pause))
        if not held and (not s or not keys:get(cooldown)) and keys:safe_add(gate, start, 15) then
            -- Recheck after acquisition: a concurrent refresh may just have published a wait.
            held = paused()
            local success, fresh
            if not held then success, fresh = pcall(fetch) end
            if keys:get(gate) ~= start then return unavailable() end
            if pending then
                local shared = keys:safe_set(pause, pending, tonumber(delay))
                local saved = save(pending)
                if not shared or not saved then ngx.log(ngx.ERR, 'cannot publish OIDC wait checkpoint') end
                held = true
            elseif success and fresh then
                if not keys:safe_set(prefix, json.encode(fresh), ttl) then return unavailable() end
                keys:delete(cooldown)
            end
            if early and not held then
                if not keys:safe_set(cooldown, success and fresh and 'ok' or 'wait', 30) then
                    return unavailable()
                end
            end
            keys:delete(gate)
        elseif not held and not s then
            -- Another request is asking: wait for its answer instead of refusing this one.
            for _ = 1, 100 do
                ngx.sleep(0.05)
                s = current()
                if s or not keys:get(gate) then break end
            end
            -- safe_set can fail under pressure. The leader publishes the
            -- checkpoint before releasing the gate, so waiters can recover it.
            if not s and not keys:get(gate) then held = paused() end
        end
        s = current()
        if (held or blocked(keys:get(pause))) and (not s or not known(s)) then return unavailable() end
    end
    if not s then return unavailable() end
    if not known(s) then
        if kid ~= nil and (keys:get(prefix .. ':early') == 'wait' or keys:get(prefix .. ':refresh')) then
            return unavailable()
        end
        return refused()
    end

    -- resty.openidc 3.18 image: discovery[url], jwks[uri], jwks[uri#kid].
    -- Never let an independently cached PEM survive a same-kid rotation.
    local remaining = s.at + ttl - ngx.now()
    local uri = s.doc.jwks_uri
    if remaining <= 0 or not discovery:safe_set(url, json.encode(s.doc), remaining)
        or not keys:safe_set(uri, json.encode({keys=s.keys}), remaining) then return unavailable() end
    keys:delete(uri .. '#' .. (kid or ''))
end
