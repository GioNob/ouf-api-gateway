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
if not doc or not matches(defs.wire,doc) then return ngx.exit(400) end
local binding = doc.binding
if practice then
    if action == 'preview' and doc.spec then
        if doc.practiceRef ~= practice then return ngx.exit(403) end
        binding = doc
    elseif action ~= 'decide' or not doc.decision then return ngx.exit(400) end
end
if binding then
    __UNICODE__
    local spec = binding.spec
    for _, word in ipairs(spec.placeholders) do
        if not normal_key(word) then return ngx.exit(422) end
    end
    if spec.separator ~= json.null then
        local _, chars = spec.separator:gsub('[^\128-\191]', '')
        local _, more = spec.separator:gsub('[\240-\244]', '')
        if chars + more > 8 or #spec.components ~= 1 then return ngx.exit(422) end
    end
    local seen = {}
    for _, sample in ipairs(doc.samples or {}) do
        if seen[sample.row] or #sample.values ~= #spec.components then return ngx.exit(400) end
        seen[sample.row] = true
    end
    ctx.ouf_onboarding_delegation = headers['x-ouf-onboarding-delegation']
end
ctx.ouf_row_body, ctx.ouf_row_document = body, doc
