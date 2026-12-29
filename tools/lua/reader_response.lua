-- Last access hook. A body filter would see the bytes only after sending 200.
local route = ctx.matched_route.value
local pin = route.labels['ouf-action'] == 'pin'
local compact = pin and not ctx.ouf_technical_pin
local limit = tonumber(route.labels[compact and 'ouf-mcp-response-limit' or 'ouf-owner-response-limit'])
__READER_COUNTS__
__CSV_CHAT__
__PROFILE_BINDING__
local function valid(raw)
    local _, _, invalid = ngx.re.find(raw, '.', 'su')
    if invalid then return false end
    local doc = json.decode(raw)
    local capture = {key='readerProofs'}
    if type(doc) ~= 'table' or not unique_members(json, raw, nil, true, capture) then return false end
    local schema = json.decode([==[__READER_SCHEMA__]==])
    if not require('apisix.core').schema.check(schema, doc) then return false end
    local wrapped = doc.pin ~= nil
    if wrapped then
        if not pin or compact or not semantic_projection(doc) then return false end
        doc = doc.pin
    end
    local proofs = doc.readerProofs
    local owner = doc.source or doc
    local a = ctx.ouf_pin_selectors
    if not a or owner.unitProfileRef.profileId ~= a.profileId
        or owner.unitProfileRef.profileVersion ~= tonumber(a.profileVersion) then return false end
    if not pin then
        return (not proofs or capture.last and capture.last - capture.first + 1 <= 262144) and chat_source(doc)
    end
    if doc.tenant ~= ctx.ouf_profile_tenant or (a.practiceRef and (doc.practiceRef ~= a.practiceRef
        or not doc.typedColumns)) then return false end
    local c = doc.contracts
    if c[1] ~= 'ouf.row-model.v2' or c[2] ~= 'ouf.mapping-bundle.v1' or c[3] ~= 'ouf.lot-outcome.v1'
        or getmetatable(doc.classifications) ~= json.array_mt then return false end
    if compact then
        if not chat_pin(doc) then return false end
        profile_binding(doc, a, ctx.ouf_pin_identity)
        return true
    end
    if doc.verification or (proofs ~= nil) ~= (doc.typedColumns ~= nil)
        or getmetatable(doc.points) ~= json.array_mt or getmetatable(doc.sharedLists) ~= json.array_mt then return false end
    if not proofs then return true end
    if (wrapped and #canonical(proofs) > 262144)
        or (not wrapped and (not capture.last or capture.last - capture.first + 1 > 262144))
        or proofs.fileHash ~= owner.fileHash or proofs.profileHash ~= owner.profileHash
        or hash(proofs) ~= doc.typedColumns.proofHash then return false end
    for key, value in pairs(owner.unitProfileRef) do
        if proofs.unitProfileRef[key] ~= value then return false end
    end
    for i, column in ipairs(proofs.columns) do
        if column.ordinal ~= i-1 or column.nullCount + column.blankCount + column.nonNullCount ~= proofs.rowCount
            or not column_counts(proofs.contract, column) then return false end
    end
    return true
end

local headers = ngx.req.get_headers(0)
local request = {method='GET', path=ngx.var.request_uri,
    headers={Accept='application/json', Authorization=headers.authorization,
        ['X-OUF-Source-Api-Receipt']=headers['x-ouf-source-api-receipt'],
        ['X-Correlation-ID']=headers['x-correlation-id']}}
__CSV_OWNER_CALL__
