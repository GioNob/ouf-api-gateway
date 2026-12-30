return function()
    local h, err = ngx.req.get_headers(0)
    if err then return ngx.exit(400) end
    for name in pairs(h) do
        local key = name:lower():gsub('_','-')
        if key:sub(1,6) == 'x-ouf-' or key == 'authorization' then ngx.req.clear_header(name) end
    end
    local uri, raw = ngx.var.uri, ngx.var.request_uri
    if raw:match('^[^?]+') ~= uri then return ngx.exit(400) end
    local query = raw:match('^[^?]+%?(.*)$')
    if uri == '/trusted-human/reference-doubts/' then
        if query and query ~= '__ths_login' then return ngx.exit(400) end
        return
    end
    local cookie = h.cookie or h.Cookie
    if type(cookie) ~= 'string' or cookie == '' then return ngx.exit(401) end
    if ngx.var.request_method == 'POST' then
        local csrf = h['x-csrf-token'] or h['X-CSRF-TOKEN']
        if type(csrf) ~= 'string' or csrf == '' then return ngx.exit(403) end
        if query then return ngx.exit(400) end
        return
    end
    if uri ~= '/trusted-human/reference-doubts/api/page' then
        if query then return ngx.exit(400) end
        return
    end
__QUERY__end
