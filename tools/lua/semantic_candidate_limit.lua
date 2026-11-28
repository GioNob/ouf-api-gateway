-- CJSON loses the numeric spelling that Semantic checks on the original bytes.
local function has_integral_candidate_limit(raw)
    local pos, depth, in_arguments = 1, 0, false
    while true do
        local start = raw:find('[{}%[%]"]', pos)
        if not start then return true end
        local token = raw:sub(start, start)
        pos = start + 1
        if token == '"' then
            -- Skip a complete JSON string, including escaped quotes and backslashes.
            while true do
                local edge = raw:find('["\\]', pos)
                if not edge then return false end
                if raw:sub(edge, edge) == '"' then
                    pos = edge + 1
                    break
                end
                pos = edge + 2
            end
            if depth == 1 or (depth == 2 and in_arguments) then
                local value = raw:match('^[ \t\r\n]*:[ \t\r\n]*()', pos)
                if value then
                    local key = cjson.decode(raw:sub(start, pos - 1))
                    if depth == 1 and key == 'Arguments' then
                        in_arguments = raw:sub(value, value) == '{'
                    elseif depth == 2 and key == 'limit'
                        and not raw:find('^[1-9][0-9]*[ \t\r\n]*[,}]', value) then
                        return false
                    end
                end
            end
        elseif token == '{' or token == '[' then
            depth = depth + 1
        else
            if depth == 2 then in_arguments = false end
            depth = depth - 1
        end
    end
end
if a.limit ~= nil and not has_integral_candidate_limit(body) then return fail(400) end
