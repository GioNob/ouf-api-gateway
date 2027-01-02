local method=ngx.req.get_method()
local target=ngx.var.request_uri
if method~=METHOD or type(target)~='string' or #target>6144 or target:find('[%c%s]') then return deny(400) end
if METHOD=='POST' and target~=PATH then return deny(400) end
if METHOD=='GET' and target:sub(1,#PATH+1)~=PATH..'?' then return deny(400) end
ngx.req.read_body()
local body=ngx.req.get_body_data() or ''
-- Disk-buffered input is rejected rather than treated as an empty request.
if ngx.req.get_body_file() or #body>MAX_REQUEST_BYTES or (METHOD=='GET' and #body>0) then return deny(413) end
local key=os.getenv(RECEIPT_KEY_ENV)
if type(key)~='string' or #key~=64 or key:find('[^0-9a-fA-F]') then return deny(503) end
local digest=require('resty.openssl.digest').new('sha256')
local hash=digest and digest:final(method..'\n'..target..'\n'..body)
if not hash then return deny(503) end
local receipt={purpose='ouf-semantic-provider-owner-v1',installation=INSTALLATION,
    issuer=ISSUER,audience=AUDIENCE,workload=WORKLOAD,tenant=claims.tenant_id,
    subject=claims.sub,actor='SERVICE',scope=SCOPE,requestHash=require('resty.string').to_hex(hash),
    iat=now,exp=math.min(claims.exp,now+30)}
local encoded=encode64(cjson.encode(receipt))
if #encoded>4000 then return deny(403) end
local hmac=require('resty.openssl.hmac').new(key,'sha256')
local signed=hmac and hmac:final('ouf-semantic-provider-owner-v1.'..encoded)
if not signed then return deny(503) end
-- Preserve only protocol headers. The adapter receives no caller OAuth credential.
for name,_ in pairs(ngx.req.get_headers(0)) do
    local lower=name:lower()
    if lower:sub(1,6)=='x-ouf-' or lower=='authorization' or lower=='cookie'
        or lower=='x-access-token' or lower=='x-id-token' or lower=='x-userinfo' then ngx.req.clear_header(name) end
end
ngx.req.set_header('X-OUF-Semantic-Provider-Receipt',encoded..'.'..require('resty.string').to_hex(signed))
