-- Rewrite screens the original bearer. Access repeats the same decision after OIDC.
-- OWNER is an obligation on the recipient, never evidence of approval or CSV mode.
local function source_branch(labels, claims, csv_draft)
    if type(claims) ~= 'table' then return nil end
    local profile = labels['ouf-source-profile']
    if claims.source_id ~= nil then
        if profile == 'csv' or not text(claims.source_id) or claims.source_id:find('%s') then return nil end
        return 'API'
    end
    if profile == 'dual' or profile == 'csv' then return 'OWNER' end
    -- D-147 and tenant-wide operations never acquire an execution binding.
    local action = labels['ouf-action']
    if labels['ouf-table-scope'] or csv_draft or action == 'pin' or action == 'source'
        or action == 'csv-evidence' or action == 'codelist' or action == 'assess' or action == 'attest'
        or action == 'catalog' or action == 'terms' or action == 'catalog-changed'
        or labels['ouf-caller'] == 'human' then return 'UNBOUND' end
    return nil
end
