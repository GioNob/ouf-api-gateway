if ctx.ouf_row_document.extensions == nil then return end
local doc = document(ctx.ouf_row_body)
if not doc or not matches(defs.preflight, doc) then return ngx.exit(400) end
ctx.ouf_preflight_hash = hash(doc)
