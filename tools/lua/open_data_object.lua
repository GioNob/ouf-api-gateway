-- Only the public edition is authoritative. Never consult an operational API or a cached object.
local function failure(code)
    client:close()
    if code == 404 then return 404 end
    return code or 503, retry_after(headers['Retry-After'], '5')
end
if status == 401 or status == 403 or status == 404 or status == 410 then return failure(404) end
if status == 429 then return failure(429) end
if status ~= 200 then return failure() end
local media, length = headers['Content-Type'], headers['Content-Length']
local maximum = 3 * 1024 * 1024
if type(media) ~= 'string' or headers['Content-Encoding'] or headers['Content-Range']
    or length and (type(length) ~= 'string' or not length:match('^%d+$') or headers['Transfer-Encoding']
        or tonumber(length) > maximum or tonumber(length) == 0) then return failure() end
media = media:lower()
if media ~= 'application/json' and not media:match('^application/json;%s*charset=utf%-8$') then return failure() end

local body
if method == 'GET' then
    -- Bound chunked responses too. Commit no headers or partial fields before the complete document passes.
    local parts, size = {}, 0
    while true do
        local chunk, err = response.body_reader(math.min(16384, maximum + 1 - size))
        if err then return failure() end
        if not chunk or #chunk == 0 then break end
        size = size + #chunk
        if size > maximum then return failure() end
        parts[#parts+1] = chunk
    end
    if length and tonumber(length) ~= size then return failure() end
    body = table.concat(parts)
    local doc = document(body)
    local origin = 'https://' .. route.host .. route.uri:sub(1,-2)
    if not doc or not matches(defs.object, doc) or doc.id ~= suffix:match('/([^/]+)$')
        or doc.url ~= origin .. suffix:sub(2) or doc.dataset:sub(1,#origin) ~= origin
        or not regex(doc.dataset:sub(#origin+1), [[^__SLUG__$]]) then return failure() end
    local previous
    for _, link in ipairs(doc.links) do
        if link.url:sub(1,#origin) ~= origin or not regex(link.url:sub(#origin+1), [[^__OBJECT__$]])
            or previous and (previous.relation > link.relation
                or previous.relation == link.relation and previous.url >= link.url) then return failure() end
        previous = link
    end
end
client:close()
ngx.status = 200
ngx.header['Content-Type'] = 'application/json; charset=utf-8'
ngx.header['Content-Length'] = length
if method == 'HEAD' then ngx.send_headers() else ngx.print(body) end
return true
