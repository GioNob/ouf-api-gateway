-- Only entered after native OIDC verification and workload admission.
if ngx.var.scheme ~= 'https' then return deny(403) end
if (claims.client_id ~= nil and claims.client_id ~= WORKLOAD)
    or (claims.azp ~= nil and claims.azp ~= WORKLOAD) then return deny(403) end
local headers, err = ngx.req.get_headers(0)
local target, method = ngx.var.request_uri, ngx.req.get_method()
if err or headers.authorization ~= auth or headers.expect or headers['transfer-encoding']
    or headers['content-encoding'] or #target > 3 * 2048 + #'/catalogs//fetch?uri=' + 32 or target:find('[%c%s#]') then return deny(400) end
local path, query = target:match('^([^?]+)%?(.*)$')
path = path or target
local id, op = path:match('^/catalogs/([a-z][a-z0-9%-]*)/([a-z]+)$')
local length = headers['content-length'] or '0'
if type(length) ~= 'string' or not length:match('^%d+$') or #length > 6
    or tonumber(length) > 65536 or (id and #id > 32) then return deny(400) end
local send = {Host=TLS_NAME}
local body
if method == 'POST' and op == 'search' and not query then
    local media = headers['content-type']
    if type(media) ~= 'string' or (media:lower() ~= 'application/x-www-form-urlencoded'
        and media:lower() ~= 'application/x-www-form-urlencoded; charset=utf-8') then return deny(400) end
    ngx.req.read_body()
    body = ngx.req.get_body_data()
    if not body or ngx.req.get_body_file() or #body ~= tonumber(length) then return deny(413) end
    send['Content-Type'] = media
    send['Content-Length'] = length
elseif method ~= 'GET' or tonumber(length) ~= 0 or not (target == '/catalogs'
    or (op == 'fetch' and query and query:match('^uri=[^&?]+$'))) then
    return deny(400)
end

local status = reserve(conf, ctx)
if status then return deny(status) end
-- No forwarded caller headers, proxy defaults, pooled TLS sessions or fallback.
local function read(path)
    local f = io.open(path, 'rb')
    if not f then return end
    local data = f:read(65537)
    f:close()
    if data and #data <= 65536 then return data end
end
local pem, key = read(CERT), read(KEY)
if not pem or not key then return deny(503) end
local client = require('resty.http').new()
client:set_timeouts(2000, 3000, 40000)
local connected = client:connect({scheme='https', host=PEER, port=8443, ssl_verify=true,
    ssl_server_name=TLS_NAME, ssl_cert=pem, ssl_key=key})
if not connected then client:close() return deny(503) end
local res = client:request({method=method, path=path, query=query, headers=send, body=body})
__OWNER_EXIT__
__RETRY_AFTER__
local wait = res and (res.status == 408 or res.status == 425 or res.status == 429 or res.status >= 500)
if wait then ngx.header['Retry-After'] = retry_after(res.headers['Retry-After'], '5') end
local function invalid()
    client:close()
    return deny(wait and owner_exit_status(res.status) or 502)
end
local size = res and tonumber(res.headers['Content-Length'])
if not size or size < 0 or size > 8388608 or res.headers['Transfer-Encoding']
    or res.headers['Content-Encoding'] or res.status == 0 or (res.status >= 300 and res.status < 400) then
    return invalid()
end
local data, err = res:read_body()
if err or not data or #data ~= size then return invalid() end
client:close()
local h = res.headers
local authority = h['X-OUF-Authority']
if (h['X-OUF-Catalog'] and h['X-OUF-Catalog'] ~= id)
    or (res.status == 200 and id and (h['X-OUF-Catalog'] ~= id
        or (authority ~= 'HIGH' and authority ~= 'MEDIUM' and authority ~= 'LOW')
        or (op == 'fetch' and h['X-OUF-RDF-Scope'] ~= 'OUTGOING_ASSERTED_SUBJECT_TRIPLES'))) then
    return deny(502)
end
ngx.status = owner_exit_status(res.status)
ngx.header['Cache-Control'] = 'no-store'
for _,name in ipairs({'Content-Type','X-OUF-Catalog','X-OUF-Authority','X-OUF-RDF-Scope'}) do
    ngx.header[name] = h[name]
end
if not wait then ngx.header['Retry-After'] = retry_after(h['Retry-After']) end
ngx.print(data)
return ngx.exit(ngx.status)
