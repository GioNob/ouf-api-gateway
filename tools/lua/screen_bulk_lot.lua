-- Rejection-only checks on the request line and the headers. The body stays unread here.
local function refuse(status, code)
    ngx.status = status
    ngx.header.content_type = 'application/json'
    ngx.say('{"code":"' .. code .. '"}')
    return ngx.exit(status)
end
local invalid = 'UDP_LOT_HEADER_INVALID'
local headers, err = ngx.req.get_headers(0)
if err then return refuse(400, invalid) end
-- NGINX applies the limit to a chunked body only while it forwards it. Without a length nothing may start.
if headers['content-length'] == nil then return refuse(411, 'UDP_LOT_LENGTH_REQUIRED') end
for name, value in pairs(headers) do
    if type(value) ~= 'string' or FORBIDDEN[name] then return refuse(400, invalid) end
end
for name in pairs(REQUIRED) do
    if not text(headers[name]) then return refuse(400, invalid) end
end
local length = headers['content-length']
if length:find('[^0-9]') then return refuse(400, invalid) end
if tonumber(length) > ctx.matched_route.value.plugins['client-control'].max_body_size then
    return refuse(413, 'UDP_LOT_TOO_LARGE')
end
local media = headers['x-ouf-media-type']
if not ngx.re.find(ngx.var.request_uri, TARGET, 'jo')
    or headers['content-type']:match('^%s*([^;%s]+)') ~= CONTENT_TYPE
    or headers['idempotency-key']:find('[%s,]') or not valid_source_id(headers['x-ouf-source-id'])
    or (REQUIRED['x-ouf-media-type'] and not MEDIA_TYPES[media]) then return refuse(400, invalid) end
