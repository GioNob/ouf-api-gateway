-- The APISIX request plugin re-encodes JSON and lacks dependentRequired.
-- Check the pinned vocabulary on both original messages, including [] versus {}.
local json = cjson.new()
json.decode_array_with_array_mt(true)
json.decode_invalid_numbers(false)
local defs = json.decode(__DEFS__)
-- BEGIN CODELIST_V2
__SELECT_PROFILE__
-- END CODELIST_V2
local function array(x) return getmetatable(x) == json.array_mt end
local function equal(x, y)
    if x == y then return true end
    if type(x) ~= 'table' or type(y) ~= 'table' or array(x) ~= array(y) then return false end
    for k,v in pairs(x) do if not equal(v, y[k]) then return false end end
    for k in pairs(y) do if x[k] == nil then return false end end
    return true
end
local function includes(values, x)
    for _,v in ipairs(values) do if equal(v, x) then return true end end
    return false
end

local escapes = {['"']='\\"', ['\\']='\\\\', ['\b']='\\b', ['\f']='\\f',
                 ['\n']='\\n', ['\r']='\\r', ['\t']='\\t'}
local function quote(s)
    return '"' .. s:gsub('[%z\1-\31"\\]', function(c)
        return escapes[c] or string.format('\\u%04x', c:byte())
    end) .. '"'
end
local function utf16(s) return (s:gsub('\238','\254'):gsub('\239','\255')) end
local function canonical(x, omit)
-- BEGIN TURNS
    turn()
-- END TURNS
    if x == json.null then return 'null' end
    if type(x) == 'number' then return x == 0 and '0' or string.format('%.0f', x) end
    if type(x) == 'boolean' then return tostring(x) end
    if type(x) == 'string' then return quote(x) end
    local out = {}
    if array(x) then
        for i,v in ipairs(x) do out[i] = canonical(v) end
        return '[' .. table.concat(out, ',') .. ']'
    end
    for k in pairs(x) do if k ~= omit then out[#out+1] = k end end
    table.sort(out, function(a,b) return utf16(a) < utf16(b) end)
    for i,k in ipairs(out) do out[i] = quote(k) .. ':' .. canonical(x[k]) end
    return '{' .. table.concat(out, ',') .. '}'
end
local function digest(raw)
    return require('resty.string').to_hex(require('resty.openssl.digest').new('sha256'):final(raw))
end
local function hash(x, omit) return 'sha256:' .. digest(canonical(x, omit)) end
local function regex(x, pattern)
    -- The pinned control-character ranges are all within U+0000..00FF.
    pattern = pattern:gsub('\\u00(%x%x)', '\\x%1'):gsub('%$$', '\\z')
    return ngx.re.find(x, '(*UCP)' .. pattern, 'u') ~= nil
end
local function matches(s,x)
-- BEGIN TURNS
    turn()
-- END TURNS
    if type(s) == 'boolean' then return s end
    if s['$ref'] and not matches(defs[s['$ref']],x) then return false end
    if s.const ~= nil and not equal(s.const,x) or s.enum and not includes(s.enum,x) then return false end
    local kind = type(x)
    if x == json.null then kind = 'null'
    elseif kind == 'table' then kind = array(x) and 'array' or 'object'
    elseif kind == 'number' then kind = 'integer' end
    if s.type and s.type ~= kind and (type(s.type) ~= 'table' or not includes(s.type,kind)) then return false end
    for _,rule in ipairs(s.allOf or {}) do if not matches(rule,x) then return false end end
    if s.oneOf or s.anyOf then
        local n = 0
        for _,rule in ipairs(s.oneOf or s.anyOf) do if matches(rule,x) then n = n+1 end end
        if n == 0 or s.oneOf and n ~= 1 then return false end
    end
    if s['not'] and matches(s['not'],x) then return false end
    if s['if'] then
        local branch = s['else']
        if matches(s['if'],x) then branch = s['then'] end
        if branch ~= nil and not matches(branch,x) then return false end
    end
    if kind == 'integer' then
        if s.minimum and x < s.minimum or s.maximum and x > s.maximum then return false end
    elseif kind == 'string' then
-- BEGIN DELIVERY
        if s.maxBytes and #x > s.maxBytes then return false end
-- END DELIVERY
        local _, n = x:gsub('[^\128-\191]', '')
        if s.minLength and n < s.minLength or s.maxLength and n > s.maxLength
            or s.pattern and not regex(x,s.pattern) then return false end
        if s.format == 'date-time' and not regex(x, [[^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$]])
            then return false end
    elseif kind == 'array' then
        if s.minItems and #x < s.minItems or s.maxItems and #x > s.maxItems then return false end
        local seen, found = {}, false
        for _,v in ipairs(x) do
            if s.items and not matches(s.items,v) then return false end
            if s.contains and matches(s.contains,v) then found = true end
            if s.uniqueItems then
                local key = canonical(v)
                if seen[key] then return false end
                seen[key] = true
            end
        end
        if s.contains and not found then return false end
    elseif kind == 'object' then
        for _,k in ipairs(s.required or {}) do if x[k] == nil then return false end end
        local n = 0
        for k,v in pairs(x) do
            n = n+1
            if s.propertyNames and not matches(s.propertyNames,k) then return false end
            if s.dependentRequired then
                for _,key in ipairs(s.dependentRequired[k] or {}) do if x[key] == nil then return false end end
            end
            local rule = s.properties and s.properties[k]
            if rule ~= nil and not matches(rule,v) then return false end
            local extra = rule == nil
            for pattern, sub in pairs(s.patternProperties or {}) do
                if regex(k,pattern) then
                    if not matches(sub,v) then return false end
                    extra = false
                end
            end
            if extra and s.additionalProperties ~= nil and not matches(s.additionalProperties,v) then return false end
        end
        if s.minProperties and n < s.minProperties or s.maxProperties and n > s.maxProperties then return false end
    end
    return true
end
-- BEGIN CODELIST_V3
-- D-183: the consent to public links is in the mapping and in the approval, or in neither. The exchange package
-- describes the candidate without this extension, while its hashes cover it.
local function candidate_matches(schema,x)
    local function field(t,k) if type(t) == 'table' then return t[k] end end
    local mapping,approval = field(x,'mapping'),field(field(x,'evidence'),'thsApproval')
    local links,consent = field(mapping,'openLinksV1'),field(approval,'openLinksV1')
    if links == nil and consent == nil then return matches(schema,x) end
    if links ~= true or consent ~= true or field(mapping.source,'mode') ~= 'CSV' then return false end
    mapping.openLinksV1,approval.openLinksV1 = nil,nil
    local ok = matches(schema,x)
    mapping.openLinksV1,approval.openLinksV1 = true,true
    return ok
end
-- END CODELIST_V3
local function document(raw,capture)
    if not ngx.re.find(raw, [[\A.*\z]], 'jsu') then return end
    local x = json.decode(raw)
    if type(x) == 'table' and not array(x) and unique_members(json,raw,nil,true,capture) then return x end
end
