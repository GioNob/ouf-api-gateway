-- After mTLS and OIDC admission. Never replace the service bearer with the delegated person.
__DELEGATION__
local route = ctx.matched_route.value
local function key(label)
    local name = route.labels[label]
    if type(name) ~= 'string' or not name:match('^[A-Za-z_][A-Za-z0-9_]*$') then return end
    local value = os.getenv(name)
    if type(value) == 'string' and #value == 64 and not value:find('[^0-9a-fA-F]') then return value end
end
local incoming, outgoing = key('ouf-delegation-key-env'), key('ouf-owner-key-env')
if not incoming or not outgoing or same(incoming, outgoing) then return fail(503) end
local function mac(secret, domain, part)
    local h = require('resty.openssl.hmac').new(secret, 'sha256')
    local bytes = h and h:final(domain .. part)
    if bytes then return encode64(bytes) end
end
local function distinct(value, maximum)
    if value:find('^ ') or value:find(' $') or value:find('  ') or value:find('%c') then return false end
    local seen, count = {}, 0
    for word in value:gmatch('[^ ]+') do
        count = count + 1
        if seen[word] or maximum and count > maximum or not regex(word, [[^\S+$]]) then return false end
        seen[word] = true
    end
    return true
end
local token = ctx.ouf_onboarding_delegation
ctx.ouf_onboarding_delegation = nil
if type(token) ~= 'string' or #token > 16384 then return fail(403) end
local payload, signature = token:match('^([%w_-]+)%.([%w_-]+)$')
if not payload or #payload % 4 == 1 then return fail(403) end
local expected = mac(incoming, 'ouf-onboarding-human-delegation-v1.', payload)
if not expected then return fail(503) end
if not same(expected, signature) then return fail(403) end
local raw = decode64(payload)
local p = raw and encode64(raw) == payload and document(raw)
local claims, now = jwt_claims(), ngx.time()
if not p or not matches(defs.proof, p) or p.path ~= route.uri or ngx.var.request_uri ~= p.path
    or p.method ~= ngx.req.get_method() or p.issuer ~= claims.iss or p.tenant ~= claims.tenant_id
    or p.audience ~= route.plugins['openid-connect'].client_id or p.workload ~= (claims.azp or claims.client_id)
    or p.iat > now or p.exp <= now or p.exp - p.iat > 30
    or p.subject:match('^%s*$') or p.client:match('^%s*$') or p.acr:match('^%s*$')
    or not distinct(p.roles, 32) or not distinct(p.scope)
    or not scope_has(p.scope, p.capability) or not scope_has(p.scope, 'ouf.managed-source.onboarding.read')
    or p.correlationId == '00000000-0000-0000-0000-000000000000' then return fail(403) end

local selector = ctx.ouf_row_document
-- BEGIN REFERENCES
local binding = selector.binding
local expected_binding = {sourceId=binding.sourceId, practiceRef=binding.practiceRef,
    revision=binding.revision, ruleId=binding.ruleId}
local preview = route.labels['ouf-reference'] == 'preview'
if preview then
    expected_binding.configurationHash = binding.configurationHash
else
    expected_binding.expectedVersion = binding.expectedVersion
    expected_binding.decisionRef = selector.decisionRef
    expected_binding.previewHash = selector.previewHash
    if selector.action == 'INSTALL' then
        -- Only the signed delegation identifies the approved offer. UDP checks it against the current keys.
        if not p.binding.keyId then return fail(403) end
        expected_binding.keyId = p.binding.keyId
    end
end
if binding.tenant ~= p.tenant or not equal(p.binding, expected_binding)
    or not scope_has(p.scope, 'ouf.managed-source.onboarding.review.prepare')
    or (not preview and not scope_has(p.scope, 'ouf.onboarding.configuration.write'))
--[[ LEGACY
if p.binding.comparisonRef ~= selector.comparisonRef or p.binding.comparisonHash ~= selector.comparisonHash
--]]
-- END REFERENCES
    or p.bodyHash ~= digest(ctx.ouf_row_body) or p.requestHash ~= digest(canonical(selector)) then
    return fail(403)
end
-- Sign only a validated closed document. Keep the original deadline even on an identical page retry.
-- BEGIN REFERENCES
-- Onboarding signs the reviewer's full scope. Neither operation delegates a doubt decision.
local scopes = {}
for word in p.scope:gmatch('%S+') do
    if word ~= 'authority.override' then scopes[#scopes+1] = word end
end
p.scope = table.concat(scopes, ' ')
p.iat, p.exp = now, math.min(p.exp,claims.exp)
p.purpose = preview and 'udp-reference-preview-owner' or 'udp-reference-binding-owner'
local part = encode64(canonical(p))
local signed = mac(outgoing, 'ouf-'..p.purpose..'-v1.', part)
if not signed or #part + #signed + 1 > 16384 then return fail(503) end
ctx.ouf_reference_exp = p.exp
ctx.ouf_reference_receipt = part .. '.' .. signed
--[[ LEGACY
p.iat, p.purpose = now, 'udp-csv-differences-owner'
local part = encode64(canonical(p))
local signed = mac(outgoing, 'ouf-udp-csv-differences-owner-v1.', part)
if not signed or #part + #signed + 1 > 16384 then return fail(503) end
ctx.ouf_differences_exp = p.exp
ctx.ouf_differences_receipt = part .. '.' .. signed
--]]
-- END REFERENCES
