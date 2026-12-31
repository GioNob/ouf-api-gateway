-- Install only for the practice API. Leave the session and recovery hooks on the
-- shared route intact. No yielding in header_filter/body_filter.
local practice, suffix = ngx.var.uri:match('^/trusted%-human/onboarding/api/([^/]+)/references(.*)$')
if not practice then return end
local function fresh(expiry, bounded)
    local year, month, day = tonumber(expiry:sub(1,4)), tonumber(expiry:sub(6,7)), tonumber(expiry:sub(9,10))
    local leap = year % 4 == 0 and (year % 100 ~= 0 or year % 400 == 0)
    local days = {31, leap and 29 or 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
    if not days[month] or day < 1 or day > days[month] or expiry:sub(12,13) > '23'
        or expiry:sub(15,16) > '59' or expiry:sub(18,19) > '59' then return false end
    local now = ngx.now and ngx.now() or ngx.time()
    local value = expiry:sub(1,19)
    local fraction = tonumber('0' .. (expiry:match('(%..+)Z$') or ''))
    local function after(instant)
        local at = os.date('!%Y-%m-%dT%H:%M:%S', math.floor(instant))
        return value > at or value == at and fraction > instant - math.floor(instant)
    end
    return after(now) and (not bounded or not after(now + 900))
end
local function valid(doc, status)
    -- client-control may run before the command guard in rewrite.
    local input = ctx.ouf_row_document
    __UNICODE__
    if suffix == '' then
        if status ~= 200 or doc.practiceRef ~= practice then return false end
        if not doc.contract then return matches(defs.previous, doc) end
        if not matches(defs.questions, doc) then return false end
        local rules, choices = {}, {}
        for _, item in ipairs(doc.items) do
            if rules[item.ruleId] or item.ordinal ~= item.ordinals[1] or not normal_key(item.question) then return false end
            rules[item.ruleId] = true
            for _, option in ipairs(item.options) do
                if choices[option.optionId] or not normal_key(option.label) then return false end
                choices[option.optionId] = true
            end
        end
        return true
    end
    if suffix == '/preview' and input and input.spec then
        if status ~= 200 or not matches(defs.legacy, doc) or not equal(input, doc.binding)
            or not fresh(doc.expiresAt, true) then return false end
        return doc.previewHash == hash({binding=input, snapshotHash=doc.snapshotHash, examples=doc.examples})
    end
    if not input or doc.ruleId ~= input.ruleId or input.optionId and doc.optionId ~= input.optionId then return false end
    if suffix == '/prepare' then
        return status == 200 and matches(defs.ready, doc) and fresh(doc.expiresAt)
            or status == 202 and matches(defs.pending, doc) and doc.state == 'PREPARING'
    end
    if suffix == '/decide' then
        if status == 202 then
            return input.decision == 'CONFIRM' and matches(defs.pending, doc) and doc.state ~= 'PREPARING'
        end
        local states = {CONFIRM='APPROVED', REVOKE='REVOKED', NOT_A_REFERENCE='NOT_A_REFERENCE'}
        return status == 200 and matches(defs.confirmed, doc) and states[input.decision] == doc.state
    end
    if suffix ~= '/preview' or status ~= 200 or not matches(defs.preview, doc)
        or not fresh(doc.expiresAt, true)
        or doc.expectedVersion ~= input.expectedVersion or doc.revision ~= input.revision then return false end
    if doc.publication ~= json.null and (not normal_key(doc.publication.label)
        or not normal_key(doc.publication.description)) then return false end
    local rows, width = {}, nil
    for _, example in ipairs(doc.examples) do
        width = width or #example.values
        if rows[example.row] or #example.values ~= width or width > 1 and input.separator ~= json.null then return false end
        rows[example.row] = true
        for _, citation in ipairs(example.citations) do
            if #citation.parts ~= width then return false end
        end
    end
    return true
end
local plugins = {}
for i, item in ipairs(ctx.plugins) do plugins[i] = item end
plugins[#plugins+1] = {name='ouf-reference-practice', header_filter=function(_, request)
    local h = ngx.header
    h['Cache-Control'], h['Content-Length'], h['ETag'], h['Last-Modified'] = 'no-store', nil, nil, nil
    local media = h['Content-Type']
    if h['Content-Encoding'] or type(media) ~= 'string' or media:match('^([^;%s]+)') ~= 'application/json' then
        request.ouf_reference_blocked = true
    end
end, body_filter=function(_, request)
    local chunk, eof = ngx.arg[1] or '', ngx.arg[2]
    ngx.arg[1] = nil
    if request.ouf_reference_blocked then return end
    local size = (request.ouf_reference_size or 0) + #chunk
    if size > 1048576 then
        request.ouf_reference_chunks, request.ouf_reference_blocked = nil, true
        return
    end
    local chunks = request.ouf_reference_chunks or {}
    request.ouf_reference_chunks, request.ouf_reference_size = chunks, size
    if #chunk > 0 then chunks[#chunks+1] = chunk end
    if not eof then return end
    request.ouf_reference_chunks = nil
    local raw = table.concat(chunks)
    local doc = document(raw, {exampleNumbers=suffix == '/preview'})
    if not doc then return end
    local status = ngx.status
    if status >= 400 then
        if matches(defs.error, doc) and includes(defs.failures[doc.code], status) then ngx.arg[1] = raw end
    elseif valid(doc, status) then
        ngx.arg[1] = raw
    end
end}
plugins[#plugins+1] = {}
ctx.plugins = plugins
