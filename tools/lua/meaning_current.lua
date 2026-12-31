local wait_reason, denied_reason = 'MEANING_VERIFICATION_UNAVAILABLE', 'MEANING_ORIGIN_DENIED'
__CALL__
local query = document(ctx.ouf_row_body)
if not query or not matches(defs.query,query) then return reject(400,'SEM_DISCOVERY_ARGUMENTS_INVALID') end
if claims.exp % 1 ~= 0 or query.tenantId ~= claims.tenant_id then return reject(403,denied_reason) end
-- This is a service read. No human grants or selectors are reconstructed from the old receipt.
local now = ngx.time()
local p = {iss=claims.iss, aud=oidc.client_id, principal=claims.sub, tenant=claims.tenant_id,
    scope=claims.scope, exp=claims.exp}
local roles = ''
local owner_key = os.getenv(labels['ouf-owner-key-env'])
local DELEGATION_KEY_ENV = labels['ouf-delegation-key-env']
__MEANING_REQUEST__
local result = call({host=route.upstream.nodes[1].host,port=port}, route.upstream.timeout, request, deadline,
    tonumber(labels['ouf-owner-response-limit']))
local reply = result.doc
if result.status ~= 200 or not reply or not matches(defs.reply,reply)
    or reply.operationId ~= query.operationId or reply.classificationGeneration ~= query.classificationGeneration
    or reply.evidenceHash ~= query.evidenceHash then return reject(403,denied_reason) end
return finish(200,canonical(reply))
