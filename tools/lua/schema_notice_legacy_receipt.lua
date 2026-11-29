return function(conf, ctx)
    local incident = ctx.ouf_legacy_notice_key
    if not incident or ngx.status ~= 200 then return end
    local chunk, eof = ngx.arg[1], ngx.arg[2]
    ngx.arg[1] = nil
    if ctx.ouf_notice_receipt_overflow then return end
    local buffered = ctx.ouf_notice_receipt or ''
    if #buffered + #(chunk or '') > 4096 then
        ctx.ouf_notice_receipt = nil
        ctx.ouf_notice_receipt_overflow = true
        return
    end
    buffered = buffered .. (chunk or '')
    if not eof then
        ctx.ouf_notice_receipt = buffered
        return
    end
    local cjson = require('cjson.safe')
    local receipt = unique_members(cjson, buffered) and cjson.decode(buffered)
    if type(receipt) ~= 'table' or not require('apisix.core').schema.check(RECEIPT_SCHEMA, receipt) then return end
    -- 75a checks incidentKey in the successful response. Keep the owner's ID.
    receipt.incidentKey = incident
    ngx.arg[1] = cjson.encode(receipt)
end
