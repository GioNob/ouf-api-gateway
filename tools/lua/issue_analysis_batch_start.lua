-- The materializer places this after OIDC and before the Authorization header is stripped.
local body = require('apisix.core').request.get_body(1048576)
if not body then return end
local wire = cjson.new()
wire.decode_array_with_array_mt(true)
local rpc = wire.decode(body)
local params = type(rpc) == 'table' and rpc.method == 'tools/call' and rpc.params
if type(params) ~= 'table' or params.name ~= 'source.analysis.plan'
    or type(params.arguments) ~= 'table' or params.arguments.mode ~= 'BATCH_V1' then return end
local a = params.arguments
local plan = a
local function plan_text(value)
    return type(value) == 'string' and ngx.re.find(value, [[\A.{0,500}\z]], 'osu') ~= nil
end
if a.unitProfileRef ~= nil then
    local ref = a.unitProfileRef
    local allowed = {mode=true,unitProfileRef=true,commandKey=true}
    local ref_fields = {profileId=true,profileVersion=true,unitRef=true,schemaHash=true}
    if type(ref) ~= 'table' or type(ref.unitRef) ~= 'string' then return fail(400) end
    local file_unit = ref.unitRef ~= 'collection:0'
    if not file_unit and (a.discoveryKind ~= nil or a.discoveryVersion ~= nil) then
        if not ROW_MODEL or a.discoveryKind ~= 'API_SCHEMA' or a.discoveryVersion ~= 1
            or not unique_members(cjson, body, {discoveryVersion=true, profileVersion=true}) then
            return fail(400)
        end
        allowed.discoveryKind, allowed.discoveryVersion = true, true
    elseif file_unit then
        if ref.unitRef ~= 'table:0' and ref.unitRef ~= 'sheet:0'
            and not ref.unitRef:match('^sheet:[1-9][0-9]?[0-9]?[0-9]?$') then return fail(400) end
        allowed.assetId, allowed.profileId, allowed.schemaHash = true, true, true
        allowed.descriptions, allowed.rowClass = true, true
        allowed.tableDiscoveryVersion = true
-- BEGIN CSV_VERSION
        if ref.unitRef == 'table:0' and a.tableDiscoveryVersion == 1 then
            allowed.csvChoice, allowed.destination = true, true
        end
-- END CSV_VERSION
    end
    for k in pairs(a) do
        if not allowed[k] then return fail(400) end
    end
    for k in pairs(ref) do
        if not ref_fields[k] then return fail(400) end
    end
    local version = ref.profileVersion
    local hex = '[0-9a-f]'
    local uuid = '^' .. hex:rep(8) .. '%-' .. hex:rep(4) .. '%-' .. hex:rep(4) .. '%-' .. hex:rep(4)
        .. '%-' .. hex:rep(12) .. '$'
    if not text(ref.profileId) or not ref.profileId:match(uuid)
        or type(version) ~= 'number' or version < 1 or version > 2147483647 or version % 1 ~= 0
        or not text(ref.schemaHash) or #ref.schemaHash ~= 71 or not ref.schemaHash:match('^sha256:[0-9a-f]+$')
        or not text(a.commandKey) or not a.commandKey:match(uuid)
        or a.commandKey:sub(15, 15) ~= '4' or not a.commandKey:sub(20, 20):match('[89ab]') then
        return fail(400)
    end
    if file_unit then
        local discovery = a.tableDiscoveryVersion
        if discovery ~= nil and discovery ~= 1 then return fail(400) end
        if discovery == nil and (a.profileId == nil or a.schemaHash == nil) then return fail(400) end
        if not text(a.assetId) or not a.assetId:match(uuid)
            or (a.profileId ~= nil and a.profileId ~= ref.profileId)
            or (a.schemaHash ~= nil and a.schemaHash ~= ref.schemaHash:sub(8)) then return fail(400) end
        if a.rowClass ~= nil and not plan_text(a.rowClass) then return fail(400) end
-- BEGIN CSV_VERSION
        -- The answer to «update this list or open another». MCP checks that it is the one it offered.
        if a.csvChoice ~= nil and (a.destination ~= nil or type(a.csvChoice) ~= 'string'
            or #a.csvChoice ~= 64 or a.csvChoice:find('[^0-9a-f]')) then return fail(400) end
        if a.destination ~= nil then
            local d = a.destination
            local fields = {mode=true, sourceId=true, basePracticeRef=true, basePublicationRef=true}
            if type(d) ~= 'table' then return fail(400) end
            for k in pairs(d) do
                if not fields[k] then return fail(400) end
            end
            if d.mode == 'NEW' then
                if d.sourceId ~= nil or d.basePracticeRef ~= nil or d.basePublicationRef ~= nil then return fail(400) end
            elseif d.mode ~= 'REPLACE' or not text(d.sourceId) or not d.sourceId:match('^csv%-' .. uuid:sub(2))
                or not text(d.basePracticeRef) or not d.basePracticeRef:match(uuid)
                or not text(d.basePublicationRef) or #d.basePublicationRef > 512
                or not ngx.re.find(d.basePublicationRef, [[__CSV_PUBLICATION__]], 'j') then return fail(400) end
        end
-- END CSV_VERSION
        if a.descriptions ~= nil then
            if type(a.descriptions) ~= 'table' or getmetatable(a.descriptions) == wire.array_mt then
                return fail(400)
            end
            local count = 0
            for ordinal, description in pairs(a.descriptions) do
                count = count + 1
                if count > 1024 or type(ordinal) ~= 'string'
                    or (ordinal ~= '0' and (not ordinal:match('^[1-9][0-9]?[0-9]?[0-9]?$')
                        or tonumber(ordinal) > 1023)) or not plan_text(description) then return fail(400) end
            end
        end
        -- Plan metadata stays in the MCP request. The proof binds the asset and selected profile.
        plan = {mode=a.mode, commandKey=a.commandKey, assetId=a.assetId, profileId=a.profileId,
                schemaHash=a.schemaHash, unitProfileRef=ref, tableDiscoveryVersion=discovery}
    end
else
    local allowed = {mode=true,assetId=true,profileId=true,schemaHash=true,commandKey=true}
    for k in pairs(a) do
        if not allowed[k] then return fail(400) end
    end
    for k in pairs(allowed) do
        if not text(a[k]) or #a[k] > 64 then return fail(400) end
    end
end
-- BEGIN M8
-- Decode the bearer already verified by OIDC with array metatables. A
-- JSON object (including {}) is never an authentication method array.
local auth = ngx.var.http_authorization
local payload = type(auth) == 'string' and auth:match('^[Bb]earer%s+[^%.%s]+%.([^%.%s]+)%.[^%.%s]+$')
local jwt = payload and decode64(payload)
if not jwt or not unique_members(cjson, jwt) then return fail(403) end
local claims = wire.decode(jwt)
if type(claims) ~= 'table' or type(claims.acr) ~= 'string' or #claims.acr < 1
    or #claims.acr > 512 or claims.acr:find('[^!-~]') then return fail(403) end
local methods = claims.amr
if methods == nil then methods = setmetatable({}, wire.array_mt) end
if type(methods) ~= 'table' or getmetatable(methods) ~= wire.array_mt or #methods > 16 then
    return fail(403)
end
local seen = {}
for _, method in ipairs(methods) do
    if type(method) ~= 'string' or #method < 1 or #method > 64
        or method:find('[^!-~]') or seen[method] then return fail(403) end
    seen[method] = true
end
table.sort(methods)
--[[ LEGACY
local claims = jwt_claims()
--]]
-- END M8
local now = ngx.time()
if type(claims) ~= 'table' or claims.iss ~= ISSUER or not audience_has(claims.aud, AUDIENCE)
    or claims.ouf_actor_type ~= 'HUMAN' or type(claims.exp) ~= 'number' or claims.exp <= now then return fail(403) end
local authenticated_at = claims.auth_time
if type(authenticated_at) ~= 'number' or authenticated_at % 1 ~= 0
    or authenticated_at <= 0 or authenticated_at > now then return fail(403) end
local client = claims.azp or claims.client_id
if not text(client) or #client > 512 or not text(claims.sub) or #claims.sub > 512
    or not text(claims.tenant_id) or #claims.tenant_id > 512 or not text(claims.scope) then return fail(403) end
local key = os.getenv(START_KEY_ENV)
if type(key) ~= 'string' or #key ~= 64 or key:find('[^0-9a-fA-F]') then return fail(503) end
-- BEGIN CSV
-- Opt in on the signed proof too. A historical proof can outlive a rollout.
local table_mandate
if plan.tableDiscoveryVersion and plan.unitProfileRef.unitRef == 'table:0' then
    if not unique_members(cjson, body, {tableDiscoveryVersion=true, profileVersion=true}) then
        return fail(400)
    end
    if not scope_has(claims.scope, 'ouf.managed-source.preview') then return fail(403) end
    table_mandate = true
end
-- END CSV
-- BEGIN M8
local raw = wire.encode({
    v=2, acr=claims.acr, amr=methods,
--[[ LEGACY
local raw = cjson.encode({
--]]
-- END M8
-- BEGIN CSV
    tableMandate=table_mandate,
-- END CSV
-- BEGIN M8
    installation=INSTALLATION, issuer=ISSUER, audience=AUDIENCE, workload=MCP_WORKLOAD,
--[[ LEGACY
    v=1, installation=INSTALLATION, issuer=ISSUER, audience=AUDIENCE, workload=MCP_WORKLOAD,
--]]
-- END M8
    tenant=claims.tenant_id, subject=claims.sub, client=client, actor='HUMAN', scope=claims.scope,
    iat=now, exp=math.min(claims.exp, now+60), authTime=authenticated_at, plan=plan,
})
if not raw then return fail(503) end
local encoded = encode64(raw)
if #encoded > 8192 then return fail(403) end
local hmac = require('resty.openssl.hmac').new(key, 'sha256')
-- BEGIN M8
local signature = hmac and hmac:final('ouf-analysis-batch-start-v2.' .. encoded)
--[[ LEGACY
local signature = hmac and hmac:final('ouf-analysis-batch-start-v1.' .. encoded)
--]]
-- END M8
if not signature then return fail(503) end
ngx.req.set_header('X-OUF-Analysis-Batch-Start', encoded .. '.' .. encode64(signature))
