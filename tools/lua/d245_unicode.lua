-- Reject a non-normal form. Never rewrite a value before checking its evidence hash.
local ucd
local function normal_key(value)
    if not value:find('[\128-\255]') then return value:lower() end
    ucd = ucd or json.decode(__UCD__)
    local starter, previous, folded = nil, 0, {}
    for c in value:gmatch('[^\128-\191][\128-\191]*') do
        local cc = ucd.combining[c] or 0
        if ucd.invalid[c] or cc > 0 and previous > cc then return end
        if starter and (previous == 0 or previous < cc) then
            if ucd.pairs[starter..c] then return end
            -- Algorithmic Hangul compositions (not in the decomposition table).
            if starter:match('^\225\132[\128-\146]$') and c:match('^\225\133[\161-\181]$') then return end
            if c:match('^\225\134[\168-\191]$') or c:match('^\225\135[\128-\130]$') then
                if #starter == 3 then
                    local a,b,d = starter:byte(1,3)
                    local code = (a-224)*4096 + (b-128)*64 + d-128
                    if code >= 44032 and code < 55204 and (code-44032)%28 == 0 then return end
                end
            end
        end
        if cc == 0 then starter = c end
        previous = cc
        folded[#folded+1] = ucd.fold[c] or c
    end
    return table.concat(folded)
end
