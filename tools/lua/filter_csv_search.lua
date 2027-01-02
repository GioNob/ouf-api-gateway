return function(conf, ctx)
    if not ctx.ouf_csv_publication then return end
    local chunk, eof = ngx.arg[1] or '', ngx.arg[2]
    ngx.arg[1] = nil
    -- Keep the owner's status (including 404 and 503), never its diagnostics.
    if (ngx.status ~= 200 and ngx.status ~= 403) or ctx.ouf_csv_overflow then return end
    local body = ctx.ouf_csv_response or ''
    if #body + #chunk > ctx.ouf_csv_max then
        ctx.ouf_csv_overflow = true
        ctx.ouf_csv_response = nil
        return
    end
    body = body .. chunk
    if not eof then ctx.ouf_csv_response = body return end
    local cjson = require('cjson.safe')
    local receipt = cjson.decode(body)
    if type(receipt) ~= 'table' or not unique_members(cjson, body, nil, true) then return end
    if ngx.status == 403 then
        if receipt.code == 'UDP_READ_NOT_AUTHORIZED' then
            ngx.arg[1] = '{"code":"UDP_READ_NOT_AUTHORIZED"}'
        end
        return
    end
    if receipt.publicationRef ~= ctx.ouf_csv_publication or receipt.state ~= 'VISIBLE'
        or type(receipt.count) ~= 'number' or receipt.count < 1 or receipt.count > 10000
        or type(receipt.heldRows) ~= 'number' or receipt.heldRows < 0 or receipt.heldRows % 1 ~= 0
        or type(receipt.sequenceNo) ~= 'number' or receipt.sequenceNo < 1
        or type(receipt.visibleHash) ~= 'string' or #receipt.visibleHash ~= 71
        or not receipt.visibleHash:match('^sha256:[a-f0-9]+$')
        or type(receipt.lotId) ~= 'string' or #receipt.lotId ~= 36
        or not ngx.re.find(receipt.lotId, [[^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$]], 'jo')
        then return end
    local allowed = {publicationRef=true, lotId=true, sequenceNo=true, visibleHash=true, count=true,
                     heldRows=true, state=true}
    for name in pairs(receipt) do if not allowed[name] then return end end
    ngx.arg[1] = body
end
