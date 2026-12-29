local function retry_after(value, fallback)
    local maximum = 2678400 -- 31 days, same precautionary ceiling as tools.retry_after
    if type(value) ~= 'string' then return fallback end
    value = value:match('^%s*(.-)%s*$')
    if value:match('^%d+$') then
        local digits = value:gsub('^0+', '')
        if #digits > 7 or #digits == 7 and tonumber(digits) > maximum then return tostring(maximum) end
        return digits ~= '' and digits or fallback
    end
    if #value <= 40 and ngx.parse_http_time then
        local deadline = ngx.parse_http_time(value)
        if deadline then
            local seconds = deadline - ngx.time()
            if seconds > 0 then return tostring(math.min(seconds, maximum)) end
        end
    end
    return fallback
end
