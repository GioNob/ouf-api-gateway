__UNICODE__
local function valid_terms(args)
    local cost = 0
    for _, list in ipairs({args.meaningTerms, args.classTerms}) do
        local words, seen = 0, {}
        for _, term in ipairs(list) do
            local _, chars = term:gsub('[^\128-\191]', '')
            local _, pairs16 = term:gsub('[\240-\244]', '')
            local _, separators = term:gsub('_', '')
            cost = cost + chars + pairs16
            words = words + separators + 1
            local key = normal_key(term)
            if not key or chars + pairs16 < 2 or chars + pairs16 > 32 or words > 3 or cost > 48 or seen[key]
                or not regex(term, [[^\p{L}+(?:_\p{L}+)*$]]) then return false end
            seen[key] = true
        end
    end
    return true
end
-- BEGIN DISCOVERY_V2
local function valid_version(text)
    local year, month, day = text:match('^(%d+)%-(%d+)%-(%d+)$')
    year, month, day = tonumber(year), tonumber(month), tonumber(day)
    local leap = year % 4 == 0 and (year % 100 ~= 0 or year % 400 == 0)
    local days = {31, leap and 29 or 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
    return year > 0 and days[month] and day > 0 and day <= days[month]
end
-- END DISCOVERY_V2
local function verified_metadata(doc, selector, tenant)
    return doc and matches(defs.metadata,doc) and doc.tenant == tenant
        and doc.practiceRef == selector.practiceRef and doc.revision == selector.revision
        and doc.ordinal == selector.ordinal and doc.evidenceHash == hash(doc,'evidenceHash')
-- BEGIN DISCOVERY_V2
        and valid_version(doc.lexiconVersion) and valid_terms(doc)
        and (selector.view == 'MEANING_METADATA_V2' or doc.operationId == selector.operationId
             and doc.classificationGeneration == selector.classificationGeneration)
--[[ LEGACY
        and (doc.classField == json.null) == (#doc.classTerms == 0) and valid_terms(doc)
--]]
-- END DISCOVERY_V2
end
