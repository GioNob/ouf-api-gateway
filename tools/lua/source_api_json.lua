-- cjson decodes duplicate members with last-value-wins. Reject them before
-- signing the original bytes so neither parser sees an overwritten argument.
local function unique_members(cjson, raw)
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
