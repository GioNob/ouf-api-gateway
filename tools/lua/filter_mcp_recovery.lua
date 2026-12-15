return function(conf, ctx)
    if not ctx.ouf_recovery_id then return end
    local chunk, eof = ngx.arg[1] or '', ngx.arg[2]
    ngx.arg[1] = nil
    if ngx.status ~= 200 or ctx.ouf_recovery_overflow then return end
    local body = ctx.ouf_recovery_body or ''
    if #body + #chunk > 65536 then
        ctx.ouf_recovery_overflow = true
        ctx.ouf_recovery_body = nil
        return
    end
    body = body .. chunk
    if not eof then ctx.ouf_recovery_body = body return end
    local cjson = require('cjson.safe')
    local result = cjson.decode(body)
    if type(result) ~= 'table' or not unique_members(cjson, body, nil, true)
        or result.BackendRequestID ~= ctx.ouf_recovery_id then return end
    local outcomes = {SUCCEEDED=true, FAILED=true, NOT_DISPATCHED=true, UNKNOWN=true}
    if not outcomes[result.Outcome] then return end
    for key, value in pairs(result) do
        if key == 'OutcomeCode' or key == 'ResultRef' then
            if type(value) ~= 'string' or #value > 512 then return end
        elseif key == 'ActualToolCalls' or key == 'ActualResultBytes' then
            if type(value) ~= 'number' or value < 0 then return end
            if (result.Outcome == 'UNKNOWN' or result.Outcome == 'NOT_DISPATCHED') and value ~= 0 then return end
        elseif key ~= 'BackendRequestID' and key ~= 'Outcome' then return end
    end
    if result.Outcome == 'NOT_DISPATCHED' and result.OutcomeCode ~= 'OWNER_PROVES_NO_DISPATCH' then return end
    ngx.arg[1] = body
end
