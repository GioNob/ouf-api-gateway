local route = ctx.matched_route.value
local headers, err = ngx.req.get_headers(0)
if err or ngx.var.request_uri ~= ngx.var.uri or headers.expect or headers['transfer-encoding']
    or headers['content-encoding'] or type(headers['content-type']) ~= 'string'
    or headers['content-type']:match('^([^;%s]+)') ~= 'application/json' then return ngx.exit(400) end
local practice, action = ngx.var.uri:match('^/trusted%-human/onboarding/api/([^/]+)/references/(%a+)$')
local limit = practice and 1048576 or route.plugins['client-control'].max_body_size
local body = require('apisix.core').request.get_body(limit)
if not body or #body > limit then return ngx.exit(413) end
local doc = document(body)
if body:sub(1,3) == '\239\187\191' or not doc or not matches(defs.wire,doc) then return ngx.exit(400) end
local binding = doc.binding
if practice then
    if action == 'preview' and doc.spec then
        if doc.practiceRef ~= practice then return ngx.exit(403) end
        binding = doc
    elseif not (action == 'preview' and doc.contract == 'ReferenceLocalPreviewV1'
        or action == 'prepare' and doc.contract == 'ReferencePrepareV1'
        or action == 'decide' and doc.decision) then return ngx.exit(400) end
end
if binding then ctx.ouf_onboarding_delegation = headers['x-ouf-onboarding-delegation'] end
local spec = binding and binding.spec or (doc.contract == 'ReferenceLocalPreviewV1' and doc)
if spec then
    __UNICODE__
    for _, word in ipairs(spec.placeholders) do
        if not normal_key(word) then return ngx.exit(422) end
    end
    if spec.separator ~= json.null then
        local _, chars = spec.separator:gsub('[^\128-\191]', '')
        local _, more = spec.separator:gsub('[\240-\244]', '')
        if chars + more > 8 or spec.components and #spec.components ~= 1 then return ngx.exit(422) end
    end
end
ctx.ouf_row_body, ctx.ouf_row_document = body, doc
