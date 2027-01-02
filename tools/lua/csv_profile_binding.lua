-- A read-only binding, minted only on a successful Onboarding pin read.
-- Consume it under a fresh delegation or an active table mandate.
local function profile_binding(pin, selector, identity)
    local label = route.labels['ouf-profile-key-env']
    if not label or not identity or pin.accessPolicyRef ~= 'urn:ouf:csv:access:v1'
        or pin.tenant ~= identity.tenant or pin.verification ~= 'PROFILE_VERIFIED'
        or identity.exp <= ngx.time() then return end
    local key = os.getenv(label)
    if type(key) ~= 'string' or #key ~= 64 or key:find('[^0-9a-fA-F]') then return end
    local evidence = {issuer=identity.issuer, audience=identity.audience, workload=identity.workload,
        subject=identity.subject, tenant=pin.tenant, iat=identity.iat, exp=identity.exp,
        practiceRef=pin.practiceRef, assetId=pin.assetId, profileHash=pin.profileHash,
        unitProfileRef=pin.unitProfileRef, publicationSetId=pin.catalog.publicationSetId,
        batchId=selector.batchId, generation=pin.generation, version=pin.version}
    local encoded = ngx.encode_base64(json.encode(evidence)):gsub('%+', '-'):gsub('/', '_'):gsub('=', '')
    local mac = require('resty.openssl.hmac').new(key, 'sha256')
    local signed = mac and mac:final('ouf-csv-profile-binding-v1.' .. encoded)
    if signed and #encoded <= 4096 then
        ngx.header['X-OUF-CSV-Profile-Binding'] = encoded .. '.' ..
            ngx.encode_base64(signed):gsub('%+', '-'):gsub('/', '_'):gsub('=', '')
    end
end
