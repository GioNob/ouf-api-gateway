-- ouf.tls-identity.v1. Only the authenticated TLS leaf or the configured client PEM.
local function tls_identity(pem)
    local cert = require('resty.openssl.x509').new(pem, 'PEM')
    if not cert then return nil end
    local names, err = cert:get_subject_alt_name()
    if err then return nil end
    local uri
    if names then
        for kind, value in names:each() do
            if (kind == 'URI' or kind == 'uniformResourceIdentifier') and value:sub(1,9) == 'spiffe://' then
                local site, role = value:match('^spiffe://([a-z0-9.-]+)/ouf/([a-z0-9][a-z0-9-]*)$')
                if uri or not site or #site > 253 or #role > 63
                    or not site:match('^[a-z0-9]') or not site:match('[a-z0-9]$') then return nil end
                uri = value
            end
        end
    end
    local data = uri or require('ngx.ssl').cert_pem_to_der(pem)
    local md = data and require('resty.openssl.digest').new('sha256')
    local hash = md and md:final(data)
    return hash and require('resty.string').to_hex(hash)
end
