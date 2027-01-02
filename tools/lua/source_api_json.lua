-- BEGIN TURNS
-- A long check gives way to the other requests of the worker (--csv-max-rows), also so that its own timers read a
-- current clock. Only the rewrite and access phases may wait. Every value here belongs to one request.
local steps = 0
local function turn()
    steps = steps + 1
    if steps % 1000 == 0 then ngx.sleep(0) end
end
-- END TURNS
-- cjson decodes duplicate members with last-value-wins. Reject them before
-- signing the original bytes so neither parser sees an overwritten argument.
-- BEGIN CSV
local function unique_members(cjson, raw, integers, safe_numbers, capture)
--[[ LEGACY
local function unique_members(cjson, raw, integers)
--]]
-- END CSV
    local stack, pos = {}, 1
    while pos <= #raw do
        local char = raw:sub(pos, pos)
        if char == '"' then
            local first = pos
            pos = pos + 1
-- BEGIN TURNS
            turn()
            while true do
                pos = raw:find('["\\]', pos) or #raw + 1
                if raw:sub(pos,pos) ~= '\\' then break end
                pos = pos + 2
                turn()
            end
--[[ LEGACY
            while pos <= #raw and raw:sub(pos,pos) ~= '"' do
                pos = pos + (raw:sub(pos,pos) == '\\' and 2 or 1)
            end
--]]
-- END TURNS
            local after = raw:find('%S', pos + 1)
            if after and raw:sub(after,after) == ':' then
                local object = stack[#stack]
                local key = cjson.decode(raw:sub(first,pos))
                if not object or key == nil or object[key] then return false end
                -- cjson would otherwise sign 1.0 or 1e0 as the integer 1.
-- BEGIN OPEN_DATA
                if (key == 'accepted' or key == 'rows' or key == 'rowCriteria' or key == 'out' or key == 'known')
                    and not raw:find('^%s*%[', after+1) then return false end
-- END OPEN_DATA
-- BEGIN VISIBILITY
                -- cjson may represent both [] and {} as an empty Lua table.
                if (key == 'columns' or key == 'links') and not raw:find('^%s*%[', after+1) then return false end
                local token = key == 'baseNumber' and '^%s*%d+%s*[,}]' or '^%s*[1-9]%d*%s*[,}]'
                if integers and integers[key] and not raw:find(token, after+1) then
--[[ LEGACY
                if integers and integers[key] and not raw:find('^%s*[1-9]%d*%s*[,}]', after+1) then
--]]
-- END VISIBILITY
                    return false
                end
-- BEGIN CSV
-- BEGIN READER_PROOFS
                if capture and #stack == 1 and key == (capture.key or 'Arguments') then
--[[ LEGACY
                if capture and #stack == 1 and key == 'Arguments' then
--]]
-- END READER_PROOFS
                    capture.first = raw:find('%S', after+1)
                end
-- END CSV
-- BEGIN REFERENCES
                if capture and capture.exampleNumbers and (key == 'values' or key == 'parts')
                    and raw:find('^%s*%[', after+1) then capture.exampleDepth = #stack + 1 end
-- END REFERENCES
                object[key] = true
            end
-- BEGIN CSV
        elseif safe_numbers and (char == '-' or char:match('%d')) then
            -- Inspect the original token before cjson rounds it to a double.
            local last = raw:find('[,%s}%]]', pos)
            local number = raw:sub(pos, last and last - 1 or #raw)
-- BEGIN REFERENCES
            -- Only THS preview components are arbitrary JSON scalars. Keep the
            -- wire bytes intact and never treat a decimal counter as an integer.
            if capture and capture.exampleDepth == #stack then
                if not ngx.re.find(number, [[\A-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?\z]], 'jo') then
                    return false
                end
            else
-- END REFERENCES
            if not number:match('^%-?%d+$') or number:match('^%-?0%d')
                or math.abs(tonumber(number)) > 9007199254740991 then return false end
-- BEGIN REFERENCES
            end
-- END REFERENCES
            pos = (last or (#raw + 1)) - 1
-- END CSV
        elseif char == '{' or char == '[' then
            stack[#stack+1] = {}
        elseif char == '}' or char == ']' then
-- BEGIN CSV
            if capture and #stack == 2 and capture.first and not capture.last then capture.last = pos end
-- END CSV
-- BEGIN REFERENCES
            if capture and capture.exampleDepth == #stack then capture.exampleDepth = nil end
-- END REFERENCES
            stack[#stack] = nil
        end
        pos = pos + 1
-- BEGIN TURNS
        turn()
-- END TURNS
    end
    return true
end
