-- Validate before the stock plugin can rewrite bytes or emit parser diagnostics.
local core = require('apisix.core')
local validation = ctx.matched_route.value.plugins['request-validation']
local limit = validation.max_req_body_size
local body = core.request.get_body(limit)
if not body or #body > limit then return ngx.exit(413) end
local cjson = require('cjson.safe')
local labels = ctx.matched_route.value.labels
local kind = labels['ouf-exchange']
local action = labels['ouf-action']
local safe_numbers = action == 'assess' or action == 'attest' or action == 'catalog-changed'
    or kind == 'lot-write' or action == 'csv-evidence' or action == 'codelist'
local integers = (kind == 'withdrawals' or kind == 'decisions') and
    {sequence=true, authorityVersion=true, configRevision=true}
-- BEGIN EXCHANGE
if action == 'lot-candidate' then integers = {configRevision=true} end
-- END EXCHANGE
-- BEGIN VISIBILITY
if kind == 'visibility' then
    integers = {number=true, baseNumber=true}
    safe_numbers = true
end
-- END VISIBILITY
-- BEGIN OPEN_DATA
integers = {number=true, baseNumber=true}
safe_numbers = true
-- END OPEN_DATA
local doc = core.json.decode(body)
-- BEGIN OPEN_DATA
-- Tax identifiers cannot be accepted for a whole column, even by a HUMAN.
if type(doc) == 'table' and type(doc.rule) == 'table' and type(doc.rule.accepted) == 'table' then
    for _, item in ipairs(doc.rule.accepted) do
        if type(item) == 'table' and item.signal == 'TAX_CODE' then return ngx.exit(422) end
    end
end
-- END OPEN_DATA
if type(doc) ~= 'table' or not body:find('^%s*{') or not unique_members(cjson, body, integers, safe_numbers)
    or not core.schema.check(validation.body_schema, doc) then return ngx.exit(400) end
-- BEGIN VISIBILITY
-- Check wire order without sorting or changing the bytes sent to UDP.
for _, state in ipairs({doc.open, doc.opened}) do
    for _, list in ipairs({state.columns, state.links}) do
        for i = 2, #list do
            if list[i-1] >= list[i] then return ngx.exit(400) end
        end
    end
end
if doc.action == 'CLOSE' and (#doc.opened.columns > 0 or #doc.opened.links > 0) then return ngx.exit(400) end
-- END VISIBILITY
-- BEGIN OPEN_DATA
if doc.action == 'PREPARE' then
    local headers = {id=true}
    for _, column in ipairs(doc.rule.columns) do
        if headers[column.header] then return ngx.exit(400) end
        headers[column.header] = true
    end
    local rows = {}
    for _, row in ipairs(doc.rule.rows) do
        if rows[row.id] then return ngx.exit(400) end
        rows[row.id] = true
    end
end
-- END OPEN_DATA
ctx.ouf_row_body, ctx.ouf_row_document = body, doc
