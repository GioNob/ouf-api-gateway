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
local doc = core.json.decode(body)
if type(doc) ~= 'table' or not body:find('^%s*{') or not unique_members(cjson, body, integers, safe_numbers)
    or not core.schema.check(validation.body_schema, doc) then return ngx.exit(400) end
ctx.ouf_row_body, ctx.ouf_row_document = body, doc
