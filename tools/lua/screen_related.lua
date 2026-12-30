local route = ctx.matched_route.value
local headers, err = ngx.req.get_headers(0)
if err or ngx.var.request_uri ~= route.uri or headers.expect or headers['transfer-encoding']
    or headers['content-encoding'] or type(headers['content-type']) ~= 'string'
    or headers['content-type']:match('^([^;%s]+)') ~= 'application/json' then return ngx.exit(400) end
local raw = require('apisix.core').request.get_body(65536)
if not raw then return ngx.exit(413) end
local e = document(raw)
if not e or not matches(defs.wire,e) then return ngx.exit(400) end
local a = e.Arguments
if headers['x-ouf-continuation'] and headers['x-ouf-continuation'] ~= a.continuation then return ngx.exit(400) end
ctx.ouf_related = e
