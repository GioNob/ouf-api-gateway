-- CHECK and INSTALL share the same candidate before the two attestations are attached.
local request = ctx.ouf_row_document
local candidate = request.candidate or request
local e = candidate.evidence
local proofs = e.attestations
-- BEGIN CODELIST_V3
-- D-183: the consent to public links is in the mapping and in the approval, or in neither.
local links, consent = candidate.mapping.openLinksV1, e.thsApproval.openLinksV1
if links ~= consent or links ~= nil and (links ~= true or candidate.mapping.source.mode ~= 'CSV') then return ngx.exit(400) end
-- END CODELIST_V3
local function indexed(leaves)
    if type(leaves) ~= 'table' then return false end
    for _,leaf in pairs(leaves) do
        if type(leaf) == 'table' and type(leaf.codelist) == 'table'
-- BEGIN CODELIST_V2
            and (leaf.codelist.contract == 'ouf.codelist.rule.v1' or leaf.codelist.contract == 'ouf.codelist.rule.v2'
-- BEGIN CODELIST_V3
                or leaf.codelist.contract == 'ouf.codelist.rule.v3'
-- END CODELIST_V3
                or leaf.codelist.rule ~= nil) then return true end
--[[ LEGACY
            and (leaf.codelist.contract == 'ouf.codelist.rule.v1' or leaf.codelist.rule ~= nil) then return true end
--]]
-- END CODELIST_V2
    end
    return false
end
local plan = e.model.plan
local mapped = indexed(candidate.mapping.include)
local modeled = type(plan) == 'table' and indexed(plan.leaves)
if candidate.publication.extensions == nil and e.extensions == nil
    and (not proofs or proofs[1].extensions == nil and proofs[2].extensions == nil) then
    if mapped or modeled then return ngx.exit(400) end
    return
end
local doc = document(ctx.ouf_row_body)
if not doc or not mapped or not modeled then return ngx.exit(400) end
local bare = doc.candidate or doc
local attestations = bare.evidence.attestations
bare.evidence.attestations = nil
-- BEGIN CODELIST_V3
-- The exchange package describes the documents without this extension. The hashes below cover it.
bare.mapping.openLinksV1, bare.evidence.thsApproval.openLinksV1 = nil, nil
-- END CODELIST_V3
if not matches(defs.check,bare) then return ngx.exit(400) end
-- BEGIN CODELIST_V3
bare.mapping.openLinksV1, bare.evidence.thsApproval.openLinksV1 = links, links
-- END CODELIST_V3
if doc.candidate then
    if not matches(defs.checkINGESTION_RUNTIME,attestations[1])
        or not matches(defs.checkUDP,attestations[2]) then return ngx.exit(400) end
    if attestations[1].attestationRef ~= 'ingestion:'..digest(canonical(bare))
        or doc.bundleRef ~= bare.mapping.scope.bundleRef then return ngx.exit(409) end
end
local m,p = bare.mapping,bare.publication
if p.checksum ~= hash(p,'checksum') or m.bundleHash ~= hash(m,'bundleHash')
    or m.generation ~= bare.evidence.generation or not equal(m.scope,bare.evidence.scope)
    or m.scope.bundleRef ~= p.bundleId..':'..p.bundleVersion..':'..p.checksum then return ngx.exit(409) end
ctx.ouf_codes = true
