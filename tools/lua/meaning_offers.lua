-- The card lists every column once, in file order. A key has exactly one reading.
local function coherent_offers(offers)
    for i, column in ipairs(offers.columns) do
        if column.ordinal ~= i - 1 or (column.use == 'KEY' and #column.options ~= 1)
            or (column.state == 'READY') ~= (#column.options > 0) then return false end
        local seen = {}
        for _, option in ipairs(column.options) do
            if seen[option.optionId] then return false end
            seen[option.optionId] = true
        end
    end
    return true
end
