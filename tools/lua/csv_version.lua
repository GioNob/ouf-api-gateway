-- Inspect original bytes, including array/object distinctions and exact integers.
local op = '__OP__'
local doc = document(ctx.ouf_row_body or ctx.ouf_source_api_body)
if not doc then return ngx.exit(400) end
if op == 'close' then
    if doc.action == 'CLOSE' and (not matches(defs.wire,doc) or doc.number ~= doc.baseNumber + 1) then
        return ngx.exit(400)
    end
    return
end
if op == 'asset' then
    local candidate = doc.candidate or doc
    if candidate.asset == nil then return end -- the service guard requires it exactly for CSV
    if not matches(defs.wire,candidate.asset) or type(candidate.mapping.scope) ~= 'table'
        or type(candidate.mapping.source) ~= 'table' then return ngx.exit(400) end
    __VALID_ASSET__
    if not valid_asset(candidate) then return ngx.exit(400) end
    if doc.candidate then
        if not equal(candidate.asset,doc.asset) then return ngx.exit(400) end
        local proofs = candidate.evidence.attestations
        candidate.evidence.attestations = nil
        for _, proof in ipairs(proofs) do
            if proof.consumer == 'INGESTION_RUNTIME'
                and proof.attestationRef ~= 'ingestion:'..digest(canonical(candidate)) then return ngx.exit(409) end
        end
    end
    return
end
if op == 'create' then
    if not matches(defs.wire,doc.Arguments) or doc.RequestHash ~= digest(canonical(doc.Arguments)) then
        return ngx.exit(400)
    end
    return
end
if not matches(defs.wire,doc) then return ngx.exit(400) end
if op == 'start' then
    local d, proof = doc.destination, doc.continuity
    if doc.identityPlanHash ~= hash(doc.identityPlan) then return ngx.exit(400) end
    if proof and (doc.tenant ~= proof.tenant or doc.sourceId ~= proof.sourceId or doc.sourceId ~= d.sourceId
        or d.basePublicationRef ~= proof.basePublicationRef or d.basePracticeRef ~= proof.basePracticeRef
        or doc.baseOutcomeHash ~= proof.baseOutcomeHash or doc.practiceRef == d.basePracticeRef) then
        return ngx.exit(403)
    end
elseif op == 'group' then
    if doc.lastRow ~= doc.firstRow + #doc.items - 1 or doc.itemsHash ~= hash(doc.items) then return ngx.exit(400) end
    for i, item in ipairs(doc.items) do
        if item.ordinal ~= doc.firstRow + i - 1 then return ngx.exit(400) end
    end
end
