local wait_reason, denied_reason = 'MEANING_VERIFICATION_UNAVAILABLE', 'MEANING_ORIGIN_DENIED'
__CALL__
__METADATA__
if not scope_has(p.scope,'__READ_SCOPE__') or claims.source_id ~= nil
    or claims.client_id and claims.client_id ~= MCP_WORKLOAD then return reject(403,denied_reason) end
if p.iat % 1 ~= 0 or p.exp % 1 ~= 0 or claims.exp % 1 ~= 0 or p.scope:find('^ ')
    or p.scope:find(' $') or p.scope:find('  ') then return reject(403,denied_reason) end
local scopes = {}
for scope in p.scope:gmatch('[^ ]+') do
    if scopes[scope] or not regex(scope, [[^\S+$]]) then return reject(403,denied_reason) end
    scopes[scope] = true
end
if not valid_terms(a) then return reject(422,'UNSAFE_MEANING_TERMS') end
if a.intent ~= table.concat(a.meaningTerms,' ') or e.RequestHash ~= ctx.ouf_meaning_request_hash then
    return reject(400,'SEM_DISCOVERY_ARGUMENTS_INVALID')
end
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
local selector = canonical(a.meaningEvidence)
local deadline = math.min(p.exp,claims.exp,now+30)
local delegation = {v=1,purpose='source-api-owner',method='POST',path=path,bodyHash=digest(selector),
    capability='ouf.onboarding.meaning-metadata.verify',iat=now,exp=deadline,issuer=p.iss,audience=p.aud,
    workload=MCP_WORKLOAD,subject=p.principal,tenant=p.tenant,acr=p.acr,roles=roles,scope=p.scope,
    idempotencyKey=e.IdempotencyKey}
local part = encode64(canonical(delegation))
local mac = require('resty.openssl.hmac').new(key,'sha256')
local signed = mac and mac:final('ouf-source-api-owner-v1.'..part)
if not signed or #part + 44 > 16384 then return __CONFIG_FAILURE__ end
local request = {method='POST', path=path, body=selector, headers={
    Accept='application/json', ['Content-Type']='application/json', Authorization='Bearer '..token,
    ['X-OUF-Source-Api-Receipt']=part..'.'..encode64(signed)}}
local result = call({host=labels['ouf-verify-host'],port=port}, ctx.matched_route.value.upstream.timeout,
    request, deadline, 65536)
if result.status == 409 then return reject(409,'MEANING_METADATA_STALE') end
if result.status == 422 then return reject(422,'UNSAFE_MEANING_TERMS') end
local doc = result.doc
if result.status ~= 200 or not verified_metadata(doc,a.meaningEvidence,p.tenant)
    or doc.evidenceHash ~= a.meaningEvidence.evidenceHash
    or not equal(doc.meaningTerms,a.meaningTerms) or not equal(doc.classTerms,a.classTerms)
    then return reject(403,denied_reason) end
ctx.ouf_meaning_admission = {correlationId=e.CorrelationID,requestHash=e.RequestHash,bodyHash=digest(body)}
-- BEGIN DISCOVERY_V2
verified = {termsOrigin='MCP_ONBOARDING_METADATA_V2', searchPolicy='CSV_D235_RESIDUAL_V1',
    operationId=doc.operationId, classificationGeneration=doc.classificationGeneration, evidenceHash=doc.evidenceHash}
-- Rebuild the closed projection from the checked owner lists.
a = {meaningTerms=doc.meaningTerms, classTerms=doc.classTerms, intent=table.concat(doc.meaningTerms,' '),
     requestedArtifactType='PROPERTY', preferredLanguages=a.preferredLanguages, idempotencyKey=a.idempotencyKey}
e.Arguments = a
--[[ LEGACY
a.meaningEvidence = nil
--]]
-- END DISCOVERY_V2
e.RequestHash = digest(canonical(a))
body = canonical(e)
now, p.exp = ngx.time(), deadline
if now >= deadline then return reject(403,denied_reason) end
