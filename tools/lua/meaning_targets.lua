local function valid_targets(doc)
    local targets = doc.meaningTargets
    if not targets then return true end
    if doc.revision ~= targets.originRevision or doc.basisHash ~= 'sha256:'..targets.originBasisHash then
        return false
    end
    local seen = {}
    for _, column in ipairs(targets.columns) do
        if seen[column.ordinal] then return false end
        seen[column.ordinal] = true
    end
    return true
end
