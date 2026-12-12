-- cjson decodes duplicate members with last-value-wins. Reject them before
-- signing the original bytes so neither parser sees an overwritten argument.
local function unique_members(cjson, raw, integers)
    local stack, pos = {}, 1
    while pos <= #raw do
        local char = raw:sub(pos, pos)
        if char == '"' then
            local first = pos
            pos = pos + 1
            while pos <= #raw and raw:sub(pos,pos) ~= '"' do
                pos = pos + (raw:sub(pos,pos) == '\\' and 2 or 1)
            end
            local after = raw:find('%S', pos + 1)
            if after and raw:sub(after,after) == ':' then
                local object = stack[#stack]
                local key = cjson.decode(raw:sub(first,pos))
                if not object or key == nil or object[key] then return false end
                -- cjson would otherwise sign 1.0 or 1e0 as the integer 1.
                if integers and integers[key] and not raw:find('^%s*[1-9]%d*%s*[,}]', after+1) then
                    return false
                end
                object[key] = true
            end
        elseif char == '{' or char == '[' then
            stack[#stack+1] = {}
        elseif char == '}' or char == ']' then
            stack[#stack] = nil
        end
        pos = pos + 1
    end
    return true
end
