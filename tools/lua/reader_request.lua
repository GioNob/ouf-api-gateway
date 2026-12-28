-- Use the incoming framing before request-validation can re-encode the body.
local raw = require('apisix.core').request.get_body(65536)
if not raw or #raw > 65536 then return ngx.exit(413) end
local _, _, err = ngx.re.find(raw, '.', 'su')
if err then return ngx.exit(400) end
local e = require('cjson.safe').decode(raw)
local args = type(e) == 'table' and e.Arguments
if type(args) ~= 'table' then return ngx.exit(400) end
local transform = type(args.target) == 'table' and args.target.transform
if not args.readerProofsContract and
    (type(transform) ~= 'table' or transform.id == 'IDENTITY') then return end
local headers, truncated = ngx.req.get_headers(0)
if truncated or headers['content-length'] ~= tostring(#raw) then return ngx.exit(400) end

local function clean(value, depth)
    if type(value) == 'string' then
        local control, _, invalid = ngx.re.find(value, [=[[\x00-\x1f\x7f-\x9f]]=], 'u')
        return not invalid and not control
    end
    if type(value) == 'table' then
        if depth > 12 then return false end
        for _, child in pairs(value) do
            if not clean(child, depth + 1) then return false end
        end
    end
    return true
end
if not clean(args, 0) or not clean(e.TableContext, 0) then return ngx.exit(400) end
if type(transform) == 'table' then
    local function reference(s)
        return type(s) == 'string' and ngx.re.find(s, [[(*UCP)\S]], 'u')
            and not ngx.re.find(s, [[\A.{2049}]], 'su')
    end
    local c = e.TableContext
    if type(c) ~= 'table' or not reference(c.rowClassRef) or not reference(args.target.subjectRef)
        or type(args.target.path) ~= 'table' then return ngx.exit(400) end
    for _, part in ipairs(args.target.path) do
        if not reference(part) then return ngx.exit(400) end
    end
end
