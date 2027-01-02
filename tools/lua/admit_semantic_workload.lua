-- Invoked only in access phase AFTER openid-connect signature/scope admission.
local cjson = require('cjson.safe')
local function deny(status) return ngx.exit(status) end
local function text(v)
    return type(v)=='string' and #v>0 and #v<=512 and not v:find('[%c%s]')
end
local function decode64(v)
    if type(v)~='string' or v:find('[^%w_-]') then return nil end
    v=v:gsub('-','+'):gsub('_','/')
    return ngx.decode_base64(v..string.rep('=',(4-#v%4)%4))
end
local function encode64(v)
    return ngx.encode_base64(v):gsub('%+','-'):gsub('/','_'):gsub('=','')
end
local auth=ngx.var.http_authorization
local token=type(auth)=='string' and auth:match('^[Bb]earer%s+([^%s]+)$')
local payload=token and token:match('^[^.]+%.([^.]+)%.[^.]+$')
local raw=payload and decode64(payload)
local claims=raw and cjson.decode(raw)
if type(claims)~='table' then return deny(401) end
local audience_ok=claims.aud==AUDIENCE
if type(claims.aud)=='table' then
    for _,v in ipairs(claims.aud) do if v==AUDIENCE then audience_ok=true end end
end
local scope_ok=false
if type(claims.scope)=='string' then
    for v in claims.scope:gmatch('%S+') do if v==SCOPE then scope_ok=true end end
end
local now=ngx.time()
if claims.iss~=ISSUER or not audience_ok or not scope_ok or claims.ouf_actor_type~='SERVICE'
    or (claims.azp or claims.client_id)~=WORKLOAD or not TENANTS[claims.tenant_id]
    or not text(claims.sub) or type(claims.exp)~='number' or claims.exp%1~=0 or claims.exp<=now
    or type(claims.iat)~='number' or claims.iat%1~=0 or claims.iat>now
    or (claims.nbf~=nil and (type(claims.nbf)~='number' or claims.nbf>now)) then return deny(403) end
