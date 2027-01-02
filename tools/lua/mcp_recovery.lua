local route = ctx.matched_route.value
local oidc = route.plugins['openid-connect']
local claims = jwt_claims()
local client = route.labels['ouf-mcp-workload']
if type(claims) ~= 'table' or claims.ouf_actor_type ~= 'SERVICE'
    or (claims.azp or claims.client_id) ~= client or (claims.client_id and claims.client_id ~= client)
    or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1] or not audience_has(claims.aud, oidc.client_id)
    or type(claims.exp) ~= 'number' or claims.exp <= ngx.time()
    or not scope_has(claims.scope, oidc.required_scopes[1]) then return ngx.exit(403) end

local core = require('apisix.core')
local limit = route.plugins['client-control'].max_body_size
local body = core.request.get_body(limit)
if not body or #body > limit then return ngx.exit(413) end
local query = cjson.decode(body)
if ngx.var.request_uri ~= route.uri or type(query) ~= 'table' or not unique_members(cjson, body)
    or not core.schema.check(route.plugins['request-validation'].body_schema, query) then return ngx.exit(400) end
local id = query.BackendRequestID
if id == '.' or id == '..' or id:find('[^A-Za-z0-9._:-]') then return ngx.exit(400) end
if query.CapabilityID ~= 'urban.object.related_search' then
    ngx.status = 404
    ngx.header.content_type = 'application/json'
    ngx.say('{"code":"RECOVERY_BINDING_NOT_FOUND"}')
    return ngx.exit(404)
end
local headers, err = ngx.req.get_headers(0)
if err or query.Owner ~= 'udp' or headers['x-correlation-id'] ~= query.CorrelationID
    or query.CorrelationID:find('[%c]') then return ngx.exit(409) end

-- One read from the installed UDP node. Never forward the bearer, execute
-- arguments or owner response headers. Do not follow redirects or retry.
local upstream = route.upstream
local node, timeout = upstream.nodes[1], upstream.timeout
local client = require('resty.http').new()
__OWNER_EXIT__
local function reply(status, payload)
    if client then client:close() end
    ngx.status = owner_exit_status(status)
    ngx.header.content_type = 'application/json'
    ngx.print(payload)
    return ngx.exit(ngx.status)
end
local function unavailable()
    return reply(503, '{"code":"OWNER_RECOVERY_UNAVAILABLE"}')
end
local function invalid()
    return reply(502, '{"code":"INVALID_OWNER_EVIDENCE"}')
end
if not client or not node or #upstream.nodes ~= 1 then return unavailable() end
client:set_timeouts(timeout.connect * 1000, timeout.send * 1000, timeout.read * 1000)
local options = {scheme=upstream.scheme, host=node.host, port=node.port, ssl_verify=true, ssl_server_name=node.host}
if options.scheme == 'https' then
    local reply = unavailable
    __GATEWAY_CLIENT__
    options.ssl_cert, options.ssl_key = pem, key
end
if not client:connect(options) then
    return unavailable()
end
local response = client:request({
    method='GET', path='/internal/v1/attempt-outcomes/' .. id:gsub(':', '%%3A'),
    headers={Accept='application/json', ['X-Correlation-ID']=query.CorrelationID,
             ['X-OUF-Capability-ID']=query.CapabilityID, ['X-OUF-Recovery-For']=id}
})
if not response then return unavailable() end
local status = response.status
if status == 408 or status == 425 or status == 429 or status >= 500 and status <= 599 then
    __RETRY_AFTER__
    local after = response.headers['Retry-After']
    ngx.header['Retry-After'] = retry_after(after, '5')
    return reply(status, '{"code":"OWNER_RECOVERY_UNAVAILABLE"}')
end
if status ~= 200 then return unavailable() end
if not response.body_reader then return invalid() end
local chunks, size = {}, 0
while true do
    local chunk, read_err = response.body_reader(65537 - size)
    if read_err then return unavailable() end
    if not chunk or #chunk == 0 then break end
    size = size + #chunk
    if size > 65536 then return invalid() end
    chunks[#chunks+1] = chunk
end
local evidence = table.concat(chunks)
if not valid_evidence(evidence, id) then return invalid() end
return reply(200, evidence)
