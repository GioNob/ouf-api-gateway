do
    local proposal = e.Arguments.executionProposal
    local udp = type(proposal) == 'table' and proposal.udp
    local spatial = type(udp) == 'table' and udp.spatial
    -- APISIX schema equality treats empty objects and arrays as equal Lua tables.
    if type(spatial) == 'table' then
        if not cjson.array_mt or getmetatable(spatial.relationships) ~= cjson.array_mt
            or next(spatial.relationships) ~= nil then return fail(400) end
        local geometry = spatial.geometry
        local policy = type(geometry) == 'table' and geometry.crsPolicy
        if type(policy) == 'table' then
            for _, field in ipairs({'sourceOperation', 'servingOperation'}) do
                local operation = policy[field]
                if type(operation) == 'table' and getmetatable(operation.requiredGrids) == cjson.array_mt then
                    return fail(400)
                end
            end
        end
    end
end
