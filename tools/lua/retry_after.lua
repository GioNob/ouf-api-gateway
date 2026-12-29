local function retry_after(value, fallback)
    if type(value) ~= 'string' then return fallback end
    value = value:match('^%s*(.-)%s*$')
    if value:match('^%d+$') then
        local digits = value:gsub('^0+', '')
        if #digits > 9 then return fallback end
        return digits ~= '' and digits or fallback
    end
    if #value <= 40 and ngx.parse_http_time then
        local deadline = ngx.parse_http_time(value)
        if deadline then
            local seconds = deadline - ngx.time()
            if seconds > 0 then return tostring(seconds) end
        end
    end
    return fallback
end
