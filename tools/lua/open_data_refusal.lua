return function(conf, ctx)
    local method = ngx.req.get_method()
    local raw = ngx.var.request_uri:match('^[^?]*')
    local wrong_method = method ~= 'GET' and method ~= 'HEAD' and raw == ngx.var.uri
        and ngx.re.find(raw, [[__PATH__]], 'j')
    ngx.status = wrong_method and 405 or 404
    if wrong_method then ngx.header['Allow'] = 'GET, HEAD' end
    ngx.header['Cache-Control'] = 'no-store'
    ngx.header['Access-Control-Allow-Origin'] = '*'
    ngx.header['X-Content-Type-Options'] = 'nosniff'
    ngx.header['Content-Type'] = 'text/plain; charset=utf-8'
    local message = __MISSING__
    ngx.header['Content-Length'] = #message
    if method == 'HEAD' then ngx.send_headers() else ngx.print(message) end
    return ngx.exit(ngx.HTTP_OK)
end
