-- Preserve historical INSTALL. Any profile mark requires the entire negotiated candidate.
local candidate = ctx.ouf_row_document.candidate
local e = candidate.evidence
local proofs = e.attestations
local negotiated = candidate.publication.extensions or e.extensions or proofs[1].extensions or proofs[2].extensions
if not negotiated then
    if type(candidate.mapping.include) == 'table' then
        for _,leaf in ipairs(candidate.mapping.include) do
            if type(leaf) == 'table' and type(leaf.codelist) == 'table'
                and leaf.codelist.contract == 'ouf.codelist.rule.v1' then return ngx.exit(400) end
        end
    end
    return
end
local doc = document(ctx.ouf_row_body)
if not doc then return ngx.exit(400) end
local bare = doc.candidate
local attestations = bare.evidence.attestations
bare.evidence.attestations = nil
if not matches(defs.check,bare) or not matches(defs.checkINGESTION_RUNTIME,attestations[1])
    or not matches(defs.checkUDP,attestations[2]) then return ngx.exit(400) end
local m,p = bare.mapping,bare.publication
if attestations[1].attestationRef ~= 'ingestion:'..digest(canonical(bare))
    or p.checksum ~= hash(p,'checksum') or m.bundleHash ~= hash(m,'bundleHash')
    or m.generation ~= bare.evidence.generation or not equal(m.scope,bare.evidence.scope)
    or doc.bundleRef ~= p.bundleId..':'..p.bundleVersion..':'..p.checksum then return ngx.exit(409) end
