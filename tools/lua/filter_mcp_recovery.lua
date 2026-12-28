local function valid_evidence(body, id)
    if not ngx.re.find(body, [[\A.*\z]], 'jsu') then return false end
    local result = cjson.decode(body)
    if type(result) ~= 'table' or not unique_members(cjson, body, nil, true)
        or result.BackendRequestID ~= id then return false end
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
    return true
end
