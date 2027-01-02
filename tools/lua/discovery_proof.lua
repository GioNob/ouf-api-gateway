local wait_reason, denied_reason = 'MEANING_VERIFICATION_UNAVAILABLE', 'DISCOVERY_OFFER_INVALID'
__CALL__
local query = document(ctx.ouf_row_body)
if not query or not matches(defs.query,query) then return reject(400,'SEM_DISCOVERY_ARGUMENTS_INVALID') end
if claims.exp % 1 ~= 0 or query.tenantId ~= claims.tenant_id then return reject(403,denied_reason) end
-- Same service token as the private Row Model catalogue read. No user or delegation.
local request = {method='POST', path=route.uri, body=canonical(query), headers={
    Accept='application/json', ['Content-Type']='application/json', Authorization=headers.authorization}}
local result = call(route.upstream.nodes[1], route.upstream.timeout, request, math.min(claims.exp,ngx.time()+30),
    tonumber(labels['ouf-owner-response-limit']))
local reply = result.doc
if result.status == 409 then
    if type(reply) == 'table' and (reply.status == nil or reply.status == 'REJECTED')
        and (reply.retryable == nil or reply.retryable == false)
        and (reply.code == 'ASSESS_RECEIPT_EXPIRED' or reply.code == 'DISCOVERY_RELEASE_CHANGED') then
        return reject(409,reply.code)
    end
    return reject(403,denied_reason)
end
local function bound()
    if not reply or reply.requestHash ~= hash(query) then return false end
    if query.state == 'NO_MATCH' then return matches(defs.complete,reply) end
    if not matches(defs.verified,reply) then return false end
    local fit = reply.assessment
    if fit.assessRef ~= query.assessRef or fit.bindingHash ~= query.bindingHash then return false end
    local root, column, external
    for _,term in ipairs(fit.terms) do
        if term.published ~= json.null and (term.published.semanticId ~= term.semanticId
            or term.published.publicationSetId ~= query.publicationSetId) then return false end
        if term.role == 'ROW_CLASS' then root = term.semanticId == reply.context.rowClassRef
        else column = term.assessRef == fit.assessRef and term.bindingHash == fit.bindingHash
            and equal(term.published,fit.published) end
    end
    for _,item in ipairs(fit.evidence) do
        if item.code == 'EXTERNAL_RELEASE_VERIFIED' then
            if external then return false end
            external = true
        end
    end
    return root and column and external
end
if not bound() then return reject(403,denied_reason) end
return finish(200,result.raw)
