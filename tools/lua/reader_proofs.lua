-- Proof contract -> reader -> type and counters, generated from READER_PROOFS in tools/mcp_dispatch_contract.py.
local READER_PROOFS = __READER_PROOFS__
-- The contracts whose columns declare `partial`, from PARTIAL_PROOFS beside it.
local PARTIAL_PROOFS = __PARTIAL_PROOFS__
-- A search names no contract: its fields do, and they must be exactly those of one contract.
local function reader_contract(readers)
    if not readers then return __READER_PROOFS_DEFAULT__ end
    for contract, known in pairs(READER_PROOFS) do
        local same = (PARTIAL_PROOFS[contract] == true) == (readers.partial ~= nil)
        for name in pairs(known) do same = same and readers[name] ~= nil end
        for name, value in pairs(readers) do same = same and (type(value) ~= 'table' or known[name] ~= nil) end
        if same then return contract end
    end
end
local function column_counts(contract, column)
    local n, valid = column.nonNullCount, 0
    for name, reader in pairs(READER_PROOFS[contract]) do
        local counts = column[name]
        if counts.validCount + counts.invalidCount ~= n then return false end
        for _, counter in ipairs(reader.counters) do
            if counts[counter] > counts.validCount then return false end
        end
        valid = valid + counts.validCount
    end
    -- The forms are disjoint: at most one reader reads each value.
    return valid <= n
end
