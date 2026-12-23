-- Only compare the evidence carried by this call. Semantic owns the page
-- sequence and Onboarding owns the set of schemes admitted by the pin.
local function proposed(p)
    local offered = {}
    if not p.fields or not p.fields[1] or p.fields[1].field ~= p.field then return end
    for _,f in ipairs(p.fields) do
        if offered[f.field] then return end
        offered[f.field] = f.placeholders
    end
    for _,k in ipairs(p.ignoreEmpty) do
        if k == p.field or not offered[k] then return end
    end
    return offered
end
local function descendant(p,r)
    local fields, used = proposed(p), {}
    if not fields or not same_fields(p,r,{'field','validity'})
        or canonical(p.target,'schemeIri') ~= canonical(r.target,'schemeIri') then return false end
    for _,route in ipairs(r.routes) do
        if not equal(fields[route.field],route.placeholders)
            or route.criterion == 'LABEL' and not equal(route.labelPolicy,p.labelPolicy) then return false end
        used[route.field] = true
    end
    if not used[p.field] then return false end
    used[p.field] = nil
    for _,k in ipairs(r.combination.ignoreEmpty) do
        if not used[k] or not includes(p.ignoreEmpty,k) then return false end
    end
    if p.validity.clock == 'FIELD_DATE' then
        local date = p.validity.field
        if date == p.field or used[date] then return false end
        used[date] = true
    end
    for _,k in ipairs(r.dependsOn) do
        if not used[k] then return false end
        used[k] = nil
    end
    return next(used) == nil
end
local function verified_v2(b)
    local s,r,c = b.summary,b.receipt,b.published
    if not counts(s) or s.field ~= a.proposal.field then return false end
    if a.evidence then
        local rows = 0
        for _,obs in ipairs(a.evidence.observations) do rows = rows+obs.frequency end
        if rows ~= s.rows.total or #a.evidence.observations ~= s.distinct.total then return false end
    elseif a.observationCount ~= s.distinct.total then return false end
-- BEGIN CODELIST_V3
    local positive = rule.version == 3 and 'positive' or 'matched'
    if not c and (s.rows[positive] ~= 0 or s.distinct[positive] ~= 0) then return false end
--[[ LEGACY
    if not c and (s.rows.matched ~= 0 or s.distinct.matched ~= 0) then return false end
--]]
-- END CODELIST_V3
    if not r then return not c end
    if r.evidenceHash ~= (a.evidenceHash or hash(a.evidence))
        or not same_fields(s,r,{'field','rows','distinct'}) then return false end
    for key,value in pairs(subject) do
        if not equal(r[key],value) then return false end
    end
    if not c then return r.status == 'INCOMPATIBLE' end
    return r.status == s.status and r.ruleHash == c.ruleHash and hash(c.rule) == c.ruleHash
        and r.indexHash == c.rule.indexHash and c.rule.generation == subject.generation
        and c.verification.assessmentRef == r.assessmentRef and c.verification.receiptHash == hash(r)
        and descendant(a.proposal,c.rule)
end
