return function(conf, ctx)
    ngx.header['Cache-Control'] = 'no-store'
    if ngx.status < 200 or ngx.status >= 300 then return end
    local labels = ctx.matched_route.value.labels
    local limit = tonumber(labels['ouf-owner-response-limit'])
    if labels['ouf-action'] == 'pin' and not ctx.ouf_technical_pin then
        limit = tonumber(labels['ouf-mcp-response-limit'])
    end
    -- Onboarding serves frozen JSON as a byte array. Require an exact,
    -- uncompressed entity length before allowing a successful response.
    local length = ngx.header['Content-Length']
    if not length or not tostring(length):match('^%d+$') or tonumber(length) > limit
        or ngx.header['Content-Encoding'] or ngx.header['Transfer-Encoding'] then
        ngx.status = 413
        ngx.header['Content-Encoding'] = nil
        ngx.header['Content-Length'] = nil
    end
end
