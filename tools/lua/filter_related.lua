local e = ctx.ouf_related
if not e then return end
local chunk, eof = ngx.arg[1] or '', ngx.arg[2]
ngx.arg[1] = nil
if ctx.ouf_related_overflow then return end
local size = (ctx.ouf_related_size or 0) + #chunk
if size > e.MaxResultBytes then
    ctx.ouf_related_chunks, ctx.ouf_related_overflow = nil, true
    return
end
local chunks = ctx.ouf_related_chunks or {}
if #chunk > 0 then chunks[#chunks+1] = chunk end
ctx.ouf_related_chunks, ctx.ouf_related_size = chunks, size
if not eof then return end
ctx.ouf_related_chunks = nil
local raw = table.concat(chunks)
local doc = document(raw)
if type(doc) ~= 'table' then return end
local a = e.Arguments
if ngx.status ~= 200 then
    if ngx.status == 409 and a.continuation and doc.code == 'REFERENCE_CURSOR_STALE' then
        ngx.arg[1] = '{"code":"REFERENCE_CURSOR_STALE","status":"REJECTED"}'
    end
    return
end
if a.canonicalType then
    if matches(defs.count,doc) then ngx.arg[1] = raw end
    return
end
if not matches(defs.page,doc) or #doc.hits > a.limit
    or (doc.truncated or doc.partial) ~= (doc.nextCursor ~= nil) then return end
local plan = doc.plan
if plan.anchorObjectId ~= a.anchorObjectId or plan.anchorType ~= a.anchorTypeCode
    or plan.relationIri ~= a.relationIri or plan.direction ~= a.direction
    or plan.maxResults ~= a.limit or #plan.targetTypes ~= #a.targetTypeCodes then return end
for _, code in ipairs(plan.targetTypes) do if not includes(a.targetTypeCodes,code) then return end end
for _, hit in ipairs(doc.hits) do if not includes(a.targetTypeCodes,hit.canonicalType) then return end end
ngx.arg[1] = raw
