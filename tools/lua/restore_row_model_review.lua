-- Access follows OIDC and schema validation. Sign only the screened original bytes.
local headers, err = ngx.req.get_headers(0)
if err or type(headers.authorization) ~= 'string' then return fail(400) end
local claims = jwt_claims()
if type(claims) ~= 'table' or (claims.azp and claims.client_id and claims.azp ~= claims.client_id) then
    return fail(403)
end
if not ctx.ouf_source_api_body then return fail(503) end
local route = ctx.matched_route.value
-- BEGIN READER_PROOFS
local typed_create = route.name == 'row-model-create' and ctx.ouf_source_api_envelope.Arguments.readerProofsContract
if typed_create or route.name == 'row-model-discovery-assess' or route.name == 'row-model-adopt' then
--[[ LEGACY
if route.name == 'row-model-discovery-assess' or route.name == 'row-model-adopt' then
--]]
-- END READER_PROOFS
    -- Only these closed schemas: ASCII keys, safe integers, strings without
    -- controls, one nonempty path array and objects (including empty args).
    -- The hash input never replaces the validated request bytes.
    local function canonical(value)
        if type(value) == 'number' then return string.format('%.0f', value) end
        if type(value) == 'string' then
            if value:find('%c') then return fail(400) end
            return '"' .. value:gsub('\\', '\\\\'):gsub('"', '\\"') .. '"'
        end
        local parts = {}
        if value[1] then
            for i, item in ipairs(value) do parts[i] = canonical(item) end
            return '[' .. table.concat(parts, ',') .. ']'
        end
        local keys = {}
        for k in pairs(value) do keys[#keys+1] = k end
        table.sort(keys)
        for i, k in ipairs(keys) do parts[i] = '"' .. k .. '":' .. canonical(value[k]) end
        return '{' .. table.concat(parts, ',') .. '}'
    end
    local function fingerprint(value)
        local hash = require('resty.openssl.digest').new('sha256'):final(canonical(value))
        return require('resty.string').to_hex(hash)
    end
    local e = ctx.ouf_source_api_envelope
    if fingerprint(e.Arguments) ~= e.RequestHash then return fail(400) end
    if route.name == 'row-model-discovery-assess' then
        local t, c = e.Arguments.target, e.TableContext
        local p = c.targetProfile
-- BEGIN DISCOVERY_V2
        if e.Arguments.candidate.candidateId then
            for _, iri in ipairs(t.path) do
                if #iri > 2048 then return fail(400) end
            end
        end
-- END DISCOVERY_V2
-- BEGIN READER_PROOFS
        local reader = t.transform
        if reader.id ~= 'IDENTITY' then
            local kinds = __READER_TYPES__
            local hash = reader.args.proofHash
            if reader.version ~= 1 or kinds[reader.id] ~= p.dataType
                -- A partial column has a few invalid values. Only Semantic reads the proof that says so.
                or p.nonNullCount and (p.nonNullCount < 1 or p.invalidCount >= p.nonNullCount)
                or type(hash) ~= 'string' or #hash ~= 71 or not hash:match('^sha256:[0-9a-f]+$')
                then return fail(400) end
        end
-- END READER_PROOFS
        if p.nonNullCount == nil and t.transform.id == 'IDENTITY' and p.dataType ~= 'STRING' then return fail(400) end
        if (p.invalidCount == nil) ~= (p.nonNullCount == nil)
            or p.invalidCount and p.invalidCount > p.nonNullCount
            or t.subjectRef ~= p.subjectRef or t.ordinal ~= p.ordinal
            or fingerprint(p) ~= c.targetContextDigest then return fail(400) end
    end
end
if route.labels['ouf-table-scope'] then
    -- Keep only the proof and correlation inputs needed by the owner signer.
    local allowed = {host=true, authorization=true, accept=true, ['content-type']=true, ['content-length']=true,
                     ['x-ouf-delegation']=true, ['x-correlation-id']=true, ['idempotency-key']=true,
                     ['x-tool-attempt-id']=true}
    for name in pairs(headers) do
        if not allowed[name] then ngx.req.clear_header(name) end
    end
end
ctx.ouf_original_body = ctx.ouf_source_api_body
ngx.req.set_body_data(ctx.ouf_source_api_body)
