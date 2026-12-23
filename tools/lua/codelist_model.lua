if ctx.ouf_row_document.extensions == nil then return end
local doc = document(ctx.ouf_row_body)
if not doc or not matches(defs['#/$defs/proof/properties/extensions'], doc.extensions) then return ngx.exit(400) end
local model = defs['#/$defs/model/oneOf/1']
if doc.basis then
    -- Semantic validates the pending plan before computing its result.
    model.properties.result = nil
    table.remove(model.required)
elseif not matches(defs['#/$defs/proof/properties/manifest'], doc.manifest) then
    return ngx.exit(400)
end
local value = doc.basis or doc.model
if not matches(model, value) then return ngx.exit(400) end
local indexed, readers = false, false
for _,leaf in ipairs(value.plan.leaves) do
    if leaf.codelist and leaf.codelist.rule then indexed = true end
end
for _,item in ipairs(value.evidence) do
    if item.id == 'csv-typed-v1' then readers = true end
end
if not indexed or readers ~= (doc.batchId ~= nil) or readers and value.source.mode ~= 'CSV' then
    return ngx.exit(400)
end
ctx.ouf_codes = true
