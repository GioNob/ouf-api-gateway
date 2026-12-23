if not ctx.ouf_csv then return end
local offers = ctx.ouf_source_api_envelope.Arguments.meaningOffers
local body = ctx.ouf_source_api_body
if offers == nil then
    if #body > 2097152 then return ngx.exit(413) end
    return
end
-- Measure the actual object, including internal whitespace and escaped keys.
local json = require('cjson.safe')
local args, span = {}, {key='meaningOffers'}
if not unique_members(json, body, nil, false, args) or not args.first or not args.last
    or not unique_members(json, body:sub(args.first, args.last), nil, false, span)
    or not span.first or not span.last then return ngx.exit(422) end
local size = span.last - span.first + 1
if size > 1048576 or #body - size > 2097152 then return ngx.exit(413) end
for i, column in ipairs(offers.columns) do
    if column.ordinal ~= i - 1 or (column.use == 'KEY' and #column.options ~= 1)
        or (column.state == 'READY') ~= (#column.options > 0) then return ngx.exit(422) end
    local seen = {}
    for _, option in ipairs(column.options) do
        if seen[option.optionId] then return ngx.exit(422) end
        seen[option.optionId] = true
    end
end
