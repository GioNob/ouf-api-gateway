-- A locally rejected complete document is final even when its HTTP status is 502.
-- Any other 4xx is a refusal and has a code. The HTTP status and the body never contradict each other.
local function waits(status) return status == 408 or status == 425 or status == 429
    or status >= 500 and not (status == 502 and ctx.ouf_response_invalid)
end
local function delay(value, usual)
    return type(value) == 'string' and #value <= 9 and value:match('^[1-9]%d*$') or usual or '5'
end
local refused = {[400]='ROW_ARGUMENTS',[401]='CSV_AUTHORITY',[403]='CSV_AUTHORITY',[413]='UDP_LOT_TOO_LARGE'}
local function plain_failure(status)
    if waits(status) then
        return '{"code":"' .. (status == 429 and 'RATE_LIMITED' or 'SERVICE_UNAVAILABLE') .. '","status":"WAITING"}'
    end
    return '{"code":"' .. (refused[status] or 'CSV_BLOCKED') .. '","status":"REJECTED"}'
end
