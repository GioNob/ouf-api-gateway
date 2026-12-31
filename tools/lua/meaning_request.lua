local labels = ctx.matched_route.value.labels
local key = os.getenv(labels['ouf-verify-key-env'])
local port = tonumber(labels['ouf-verify-port'])
if not key or #key ~= 64 or key:find('[^0-9a-fA-F]') or same(key,owner_key)
    or same(key,os.getenv(DELEGATION_KEY_ENV)) or not port or port < 1 or port > 65535 then return __CONFIG_FAILURE__ end
-- Reopen on every admission so a rotated service credential is observed immediately.
local path_to_token = ctx.matched_route.value.desc
if type(path_to_token) ~= 'string' or not path_to_token:match('^/[^%c]+$') then return __CONFIG_FAILURE__ end
local file = io.open(path_to_token,'rb')
if not file then return __CONFIG_FAILURE__ end
local token = file:read(16385)
file:close()
token = token and token:match('^([%w_.%-]+)\n?$')
if not token or #token > 16384 then return __CONFIG_FAILURE__ end
local path = '__VERIFY_PATH__'
local selector = canonical(__SELECTOR__)
local deadline = math.min(p.exp,claims.exp,now+30)
local delegation = {v=1,purpose='source-api-owner',method='POST',path=path,bodyHash=digest(selector),
    capability='ouf.onboarding.meaning-metadata.__ACTION__',iat=now,exp=deadline,issuer=p.iss,audience=p.aud,
    workload=__WORKLOAD__,subject=p.principal,tenant=p.tenant,acr=p.acr,roles=roles,scope=p.scope,
    idempotencyKey=__IDEMPOTENCY__}
local part = encode64(canonical(delegation))
local mac = require('resty.openssl.hmac').new(key,'sha256')
local signed = mac and mac:final('ouf-source-api-owner-v1.'..part)
if not signed or #part + 44 > 16384 then return __CONFIG_FAILURE__ end
local request = {method='POST', path=path, body=selector, headers={
    Accept='application/json', ['Content-Type']='application/json', Authorization='Bearer '..token,
    ['X-OUF-Source-Api-Receipt']=part..'.'..encode64(signed)}}
