local all, err = ngx.req.get_headers(0)
if err then return fail(400) end
for name, _ in pairs(all) do
    local lower = name:lower()
    if lower:sub(1,6) == 'x-ouf-' or lower == 'authorization' or lower == 'cookie'
        or lower == 'x-access-token' or lower == 'x-id-token' or lower == 'x-userinfo' then ngx.req.clear_header(name) end
end
local owner_key = os.getenv(OWNER_KEY_ENV)
if type(owner_key) ~= 'string' or #owner_key ~= 64 or owner_key:find('[^0-9a-fA-F]') then return fail(503) end
local digest = require('resty.openssl.digest').new('sha256')
local body_hash = require('resty.string').to_hex(digest:final(body))
local receipt = {v=1,purpose='semantic-proposal-owner',method='POST',path=OWNER_PATH,bodyHash=body_hash,
    capability=RECEIPT_CAPABILITY,iat=now,exp=math.min(p.exp,now+30),issuer=p.iss,audience=p.aud,
    workload=MCP_WORKLOAD,subject=p.principal,tenant=p.tenant,actor=p.actor,acr=p.acr,roles=roles,
    scope=p.scope,idempotencyKey=e.IdempotencyKey}
local encoded = encode64(cjson.encode(receipt))
local hmac = require('resty.openssl.hmac').new(owner_key,'sha256')
local signed = hmac and hmac:final('ouf-semantic-proposal-owner-v1.'..encoded)
if not signed then return fail(503) end
ngx.req.set_header('X-OUF-Semantic-Proposal-Receipt',encoded..'.'..encode64(signed))
ngx.req.set_header('Content-Type','application/json')
-- Keep exact original envelope bytes; never turn empty arrays into objects.
ngx.req.set_body_data(body)
