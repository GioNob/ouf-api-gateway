-- Validate before the stock plugin can rewrite bytes or emit parser diagnostics.
local core = require('apisix.core')
local validation = ctx.matched_route.value.plugins['request-validation']
local limit = validation.max_req_body_size
local body = core.request.get_body(limit)
if not body or #body > limit then return ngx.exit(413) end
local cjson = require('cjson.safe')
local kind = ctx.matched_route.value.labels['ouf-exchange']
local integers = (kind == 'withdrawals' or kind == 'decisions') and
    {sequence=true, authorityVersion=true, configRevision=true}
local doc = core.json.decode(body)
if type(doc) ~= 'table' or not body:find('^%s*{') or not unique_members(cjson, body, integers)
    or not core.schema.check(validation.body_schema, doc) then return ngx.exit(400) end
ctx.ouf_row_body, ctx.ouf_row_document = body, doc
