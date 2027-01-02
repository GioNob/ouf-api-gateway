-- The stock validator is off here: keep the refusal that MCP reads.
local function invalid()
    ngx.status = 400
    ngx.header['Content-Type'] = 'application/problem+json'
    ngx.say('{"type":"urn:ouf:problem:invalid_tool_arguments","code":"INVALID_TOOL_ARGUMENTS","status":400}')
    return ngx.exit(400)
end
local route = ctx.matched_route.value
local headers, err = ngx.req.get_headers(0)
if err or ngx.var.request_uri ~= route.uri or headers.expect or headers['transfer-encoding']
    or headers['content-encoding'] or type(headers['content-type']) ~= 'string'
    or headers['content-type']:match('^([^;%s]+)') ~= 'application/json' then return invalid() end
local raw = require('apisix.core').request.get_body(65536)
if not raw then return ngx.exit(413) end
local e = document(raw)
if not e or not matches(defs.wire,e) then return invalid() end
local a = e.Arguments
if headers['x-ouf-continuation'] and headers['x-ouf-continuation'] ~= a.continuation then return invalid() end
ctx.ouf_related = e
