local route = ctx.matched_route.value
local headers, err = ngx.req.get_headers(0)
if err or ngx.var.request_uri ~= route.uri or headers.expect or headers['content-encoding']
    or headers['transfer-encoding'] or type(headers['content-type']) ~= 'string'
    or headers['content-type']:match('^([^;%s]+)') ~= 'application/json' then return ngx.exit(400) end
for name, value in pairs(headers) do
    local key = name:lower():gsub('[-_]', '')
    if key:find('termsorigin', 1, true) or key == 'xoufsemanticdiscoveryreceipt'
        or type(value) ~= 'string' then return ngx.exit(403) end
end
local raw = require('apisix.core').request.get_body(65536)
if not raw then return ngx.exit(413) end
local capture = {}
local e = document(raw,capture)
if not e or not matches(defs.wire,e) then
    ngx.status = 400
    ngx.header['Content-Type'] = 'application/json'
-- BEGIN DISCOVERY_V2
    ngx.say('{"status":"REJECTED","code":"SEM_DISCOVERY_ARGUMENTS_INVALID","retryable":false}')
--[[ LEGACY
    ngx.say('{"status":"REJECTED","code":"SEM_DISCOVERY_ARGUMENTS_INVALID"}')
--]]
-- END DISCOVERY_V2
    return ngx.exit(400)
end
if not capture.last then return ngx.exit(400) end
ctx.ouf_meaning_request_hash = digest(raw:sub(capture.first,capture.last))
ctx.ouf_meaning_envelope = e
ctx.ouf_meaning_raw = raw
