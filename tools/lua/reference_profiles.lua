local function valid_profiles(def, allowed, width)
    local names = {}
    for _, profile in ipairs(def.profiles) do
        if names[profile.id] then return false end
        names[profile.id] = #profile.modes
        local prev = -1
        for _, index in ipairs(profile.context) do
            if index <= prev or index >= #profile.modes then return false end
            prev = index
        end
        for _, alias in ipairs(profile.aliases) do
            if alias.component >= #profile.modes then return false end
        end
    end
    for _, id in ipairs(allowed or {}) do if names[id] ~= width then return false end end
    return true
end
