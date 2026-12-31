return function(conf, ctx)
-- Like csv_version_refusals, handle only refusals made before an owner result.
__RETRY_AFTER__
local plugins = {}
for i, item in ipairs(ctx.plugins) do plugins[i] = item end
plugins[#plugins+1] = {name='ouf-d245-refusals', header_filter=function(_, request)
    local status = ngx.status
    if status < 400 or request.ouf_d245_final or ngx.var.upstream_status then return end
    local op = request.matched_route.value.labels['ouf-reference']
    local reason = op and 'REFERENCE_ARGUMENTS' or 'SEM_DISCOVERY_ARGUMENTS_INVALID'
    ngx.header['Content-Length'] = nil
    ngx.header['Content-Type'] = 'application/json'
    ngx.header['Cache-Control'] = 'no-store'
    if status == 408 or status == 425 or status == 429 or status >= 500 then
        local quota = status == 429 and request.matched_route.value.plugins['limit-count']
        local hint = retry_after(ngx.header['Retry-After'], quota and tostring(quota.time_window) or '5')
-- BEGIN DISCOVERY_V2
        local seconds = hint
--[[ LEGACY
        local seconds = tostring(math.min(86400,tonumber(hint)))
--]]
-- END DISCOVERY_V2
        ngx.header['Retry-After'] = seconds
        reason = op and ((op == 'read' or op == 'decide') and 'REFERENCE_POLICY_WAIT' or 'REFERENCE_INSTALL_WAIT')
            or 'MEANING_VERIFICATION_UNAVAILABLE'
        if status == 429 then reason = 'RATE_LIMITED' end
-- BEGIN DISCOVERY_V2
        request.ouf_refusal = '{"code":"'..reason..'","retryAfterSeconds":'..seconds..',"status":"WAITING","retryable":true}'
--[[ LEGACY
        request.ouf_refusal = '{"code":"'..reason..'","retryAfterSeconds":'..seconds..',"status":"WAITING"}'
--]]
-- END DISCOVERY_V2
        return
    end
    if status == 401 or status == 403 then
        reason = op and 'REFERENCE_AUTHORITY' or 'MEANING_ORIGIN_DENIED'
    elseif status == 422 then
        reason = op and 'REFERENCE_PROFILE_INVALID' or 'UNSAFE_MEANING_TERMS'
    elseif status == 409 and not op then
        reason = 'SEM_DISCOVERY_IDEMPOTENCY_CONFLICT'
    end
    ngx.header['Retry-After'] = nil
-- BEGIN DISCOVERY_V2
    request.ouf_refusal = '{"code":"'..reason..'","status":"REJECTED","retryable":false}'
--[[ LEGACY
    request.ouf_refusal = '{"code":"'..reason..'","status":"REJECTED"}'
--]]
-- END DISCOVERY_V2
end, body_filter=function(_, request)
    if not request.ouf_refusal then return end
    ngx.arg[1] = ngx.arg[2] and request.ouf_refusal or nil
end}
plugins[#plugins+1] = {}
ctx.plugins = plugins
end
