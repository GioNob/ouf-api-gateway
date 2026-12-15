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

-- Only an outcome read. Neither the bearer nor any execute arguments reach the owner.
for name in pairs(headers) do
    if name:lower() ~= 'host' then ngx.req.clear_header(name) end
end
ngx.req.set_body_data('')
ngx.req.set_method(ngx.HTTP_GET)
ctx.var.upstream_uri = '/internal/v1/attempt-outcomes/' .. id:gsub(':', '%%3A')
ctx.ouf_recovery_id = id
ngx.req.set_header('Accept', 'application/json')
ngx.req.set_header('X-Correlation-ID', query.CorrelationID)
ngx.req.set_header('X-OUF-Capability-ID', query.CapabilityID)
ngx.req.set_header('X-OUF-Recovery-For', id)
