-- Check the original envelope before signing. Keep Arguments byte-for-byte,
-- including arrays, object keys, RequestHash and the negotiated response size.
if e.verification ~= nil or not unique_members(cjson, body, nil, true) then return fail(400) end
if a.contract == 'ouf.semantic.published-batch.v2' and a.rowCount == nil then
    local proof = ctx.ouf_profile_binding
    if proof == nil then
        ngx.header['Retry-After'] = '5'
        return fail(503)
    end
    if type(proof) ~= 'string' or #proof > 4140 then return fail(403) end
    local payload, signature = proof:match('^([%w_-]+)%.([%w_-]+)$')
    if not payload or #signature ~= 43 then return fail(403) end
    local mac = require('resty.openssl.hmac').new(owner_key, 'sha256')
    local signed = mac and mac:final('ouf-csv-profile-binding-v1.' .. payload)
    if not signed then return fail(503) end
    if not same(encode64(signed), signature) then return fail(403) end
    local pin = cjson.decode(decode64(payload) or '')
    if type(pin) ~= 'table' or pin.issuer ~= p.iss or pin.audience ~= p.aud or pin.workload ~= MCP_WORKLOAD
        or pin.subject ~= p.principal or pin.tenant ~= p.tenant or pin.publicationSetId ~= a.publicationSetId
        or not text(pin.practiceRef) or pin.practiceRef ~= ctx.ouf_practice_ref
        or not text(pin.profileHash) or pin.profileHash ~= ctx.ouf_profile_hash
        or type(pin.iat) ~= 'number' or type(pin.exp) ~= 'number' or pin.iat > now or pin.exp <= pin.iat or pin.exp - pin.iat > 30 then
        return fail(403)
    end
    if pin.exp <= now then
        ngx.header['Retry-After'] = '5'
        return fail(503)
    end
    p.exp = math.min(p.exp, pin.exp)
    body = body:gsub('{', '{"verification":"PROFILE_VERIFIED",', 1)
    if #body > 65536 then return fail(413) end
end
