-- Shared by the two CHECK transports and by installation. The frozen comparison
-- and configurationHash=H(review) remain obligations of UDP and Ingestion.
local function valid_asset(candidate)
    local a, m, e, p = candidate.asset, candidate.mapping, candidate.evidence, candidate.publication
    local v, s = a.version, m.scope
    local c = v.confirmedCounts
    local represented = c.new + c.recognized
    if represented == 0 or represented + c.heldRows > a.rows or c.returned > c.recognized
        or a.groupCount > a.rows or a.groupCount * 1000 < a.rows
        or v.identityPlanHash ~= hash(v.identityPlan) then return false end
    if v.mode == 'NEW' then
        if c.recognized + c.kept + c.ceased ~= 0 then return false end
    elseif v.sourceId ~= s.sourceId or v.basePracticeRef == e.onboardingVersionId
        or v.basePublicationRef == s.bundleRef
        or v.confirmReplacement ~= (c.recognized == 0 and c.ceased > 0) then return false end
    local src = e.model.source
    local execution = p.extractionProfile and p.extractionProfile.runtime and p.extractionProfile.runtime.execution
    if type(execution) ~= 'table' or type(execution.maxRows) ~= 'number' or execution.maxRows < a.rows
        or execution.maxRows > __ROW_LIMIT__ then return false end
    return type(s.sourceId) == 'string' and regex(s.sourceId, [[^csv-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$]])
        and type(src) == 'table' and type(src.observed) == 'table' and src.mode == 'CSV'
        and a.rows == src.observed.rowCount and a.fileHash == src.observed.fileHash
        and equal(a.unitProfileRef,src.unitProfileRef) and equal(a.unitProfileRef,m.source.unitProfileRef)
        and m.bundleHash == hash(m,'bundleHash') and p.checksum == hash(p,'checksum')
        and p.bundleId == e.onboardingVersionId and p.bundleVersion == s.bundleVersion
        and s.bundleRef == p.bundleId..':'..p.bundleVersion..':'..p.checksum
        and p.configurationHash == e.configurationHash and m.generation == e.generation
        and equal(e.scope,s)
end
