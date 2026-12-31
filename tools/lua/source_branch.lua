-- Match RowAuthorityApi's Unicode whitespace and control exclusions. Lowercase
-- 'u' checks UTF-8 before matching. Keep the existing 4096-byte text ceiling.
local function valid_source_id(value)
    return type(value) == 'string' and #value > 0 and #value <= 4096
        and ngx.re.find(value, [[(*UCP)\A[^\s\x00-\x1f\x7f-\x9f]+\z]], 'uo') ~= nil
end

-- Rewrite screens the original bearer. Access repeats the same decision after OIDC.
-- OWNER is an obligation on the recipient, never evidence of approval or CSV mode.
local function source_branch(labels, claims, csv_draft)
    if type(claims) ~= 'table' then return nil end
    local profile = labels['ouf-source-profile']
-- BEGIN DISCOVERY_V2
    -- Onboarding alone resolves the source. Never discard a narrower bearer.
-- BEGIN DISCOVERY_PROOF
    if labels['ouf-action'] == 'discovery-proof' then
--[[ LEGACY
    if labels['ouf-action'] == 'meaning-current' then
--]]
-- END DISCOVERY_PROOF
        if claims.source_id ~= nil then return nil end
        return 'UNBOUND'
    end
-- END DISCOVERY_V2
    if claims.source_id ~= nil then
        if profile == 'csv' or not valid_source_id(claims.source_id) then return nil end
        return 'API'
    end
    if profile == 'dual' or profile == 'csv' then return 'OWNER' end
    -- D-147 and tenant-wide operations never acquire an execution binding.
    local action = labels['ouf-action']
    if labels['ouf-table-scope'] or csv_draft or action == 'pin' or action == 'source'
        or action == 'csv-evidence' or action == 'codelist' or action == 'assess' or action == 'attest'
-- BEGIN REFERENCES
        or (action == 'catalog-read-definition' and labels['ouf-reference'] == 'definition')
-- END REFERENCES
        or action == 'catalog' or action == 'terms' or action == 'catalog-changed'
-- BEGIN FAMILIES
        or action == 'families'
-- END FAMILIES
        or labels['ouf-caller'] == 'human' then return 'UNBOUND' end
    return nil
end
