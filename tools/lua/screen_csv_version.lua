-- Keep the original bytes and the session intact for Onboarding.
local function reject(status, code)
    ngx.status = status
    ngx.header.content_type = 'application/json'
    ngx.header['Cache-Control'] = 'no-store'
    ngx.say('{"status":"REJECTED","code":"' .. code .. '"}')
    return ngx.exit(status)
end
local headers, err = ngx.req.get_headers(0)
if err or headers['content-encoding'] or type(headers['content-type']) ~= 'string'
    or headers['content-type']:match('^([^;%s]+)') ~= 'application/json' then
    return reject(400, 'ROW_ARGUMENTS')
end
-- BEGIN DISCOVERY_V2
local body = require('apisix.core').request.get_body(4096)
if not body or #body > 4096 then return reject(413, 'ROW_SIZE') end
local challenge, action = ngx.var.uri:match('/api/([^/]+)/discovery%-(%a+)$')
--[[ LEGACY
local body = require('apisix.core').request.get_body(65536)
if not body or #body > 65536 then return reject(413, 'ROW_SIZE') end
local action = ngx.var.uri:match('/(%a+)$')
--]]
-- END DISCOVERY_V2
local doc = document(body)
if not doc or not defs[action] or not matches(defs[action], doc) then return reject(400, 'ROW_ARGUMENTS') end
-- BEGIN DISCOVERY_V2
if doc.challengeId ~= challenge then return reject(400, 'ROW_ARGUMENTS') end
--[[ LEGACY
if action == 'renew' and not matches(defs.budget, {
    reason=doc.reason, attempts=doc.attempts, seconds=doc.seconds
}) then return reject(422, 'CSV_RENEWAL_INVALID') end
if action == 'rename' then
    local sources, targets = {}, {}
    for _, pair in ipairs(doc.pairs) do
        if sources[pair.fromOrdinal] or targets[pair.toOrdinal] then return reject(422, 'CSV_RENAME') end
        sources[pair.fromOrdinal], targets[pair.toOrdinal] = true, true
    end
end
--]]
-- END DISCOVERY_V2
