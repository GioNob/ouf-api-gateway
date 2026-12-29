-- After closed-schema validation. The separate pin read commits to hash(proof).
-- Only MCP sees both replies in one binding and compares that commitment.
local function chat_pin(pin)
    if pin.verification ~= 'PROFILE_VERIFIED' or #pin.keyDecisions ~= pin.columnCount then return false end
    for i, decision in ipairs(pin.keyDecisions) do
        if decision.ordinal ~= i-1 then return false end
    end
    return true
end
local function chat_source(doc)
    local src, proof = doc.source or doc, doc.readerProofs
    local p, seen = src.projection, {}
    for _, name in ipairs(p.header) do
        if seen[name] or not p.columns[name] then return false end
        seen[name] = true
    end
    for name in pairs(p.columns) do if not seen[name] then return false end end
    local unit = setmetatable({'TABLE',p.delimiter,p.header},json.array_mt)
    if src.unitProfileRef.schemaHash ~= hash(unit)
        or src.schemaHash ~= hash({schemaVersion=src.schemaVersion,projection=p}) then return false end
    if not proof then return true end
    if proof.contract ~= doc.contract or proof.profileHash ~= hash(src)
        or proof.columnCount ~= #p.header or #proof.columns ~= proof.columnCount
        or #canonical(proof) > 262144 then return false end
    for i, column in ipairs(proof.columns) do
        if column.ordinal ~= i-1 then return false end
    end
    return true
end
