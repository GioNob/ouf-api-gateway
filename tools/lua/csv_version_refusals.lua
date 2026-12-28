return function(conf, ctx)
-- Guards and plugins refuse before any service is called, each in its own way. Their answers leave in one form.
-- What a service answered through the proxy is not touched.
__FAILURES__
local cjson = require('cjson.safe')
if ctx.ouf_refusals then return end
ctx.ouf_refusals = true
local plugins = {}
for i, item in ipairs(ctx.plugins) do plugins[i] = item end
plugins[#plugins+1] = {name='ouf-csv-version-refusals', header_filter=function(_, request)
    local status = ngx.status
    if status < 400 or ngx.var.upstream_status then return end
    request.ouf_refused = {}
    ngx.header['Content-Length'] = nil
    ngx.header['Content-Type'] = 'application/json'
    ngx.header['Cache-Control'] = 'no-store'
    if waits(status) then
        local quota = status == 429 and request.matched_route.value.plugins['limit-count']
        ngx.header['Retry-After'] = delay(ngx.header['Retry-After'], quota and tostring(quota.time_window))
    end
end, body_filter=function(_, request)
    local parts = request.ouf_refused
    if not parts then return end
    parts[#parts+1] = ngx.arg[1]
    ngx.arg[1] = nil
    if not ngx.arg[2] then return end
    request.ouf_refused = nil
    local body = table.concat(parts)
    local doc = cjson.decode(body)
    if type(doc) ~= 'table' or type(doc.code) ~= 'string' then body = plain_failure(ngx.status) end
    ngx.arg[1] = body
end}
plugins[#plugins+1] = {}
ctx.plugins = plugins
end
