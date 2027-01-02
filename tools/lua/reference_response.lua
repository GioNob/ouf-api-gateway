__DELEGATION__
local route = ctx.matched_route.value
local op = route.labels['ouf-reference']
local wait_reason = (op == 'read' or op == 'decide') and 'REFERENCE_POLICY_WAIT' or 'REFERENCE_INSTALL_WAIT'
local denied_reason = 'REFERENCE_AUTHORITY'
__CALL__
local input = ctx.ouf_row_document
local deadline = jwt_claims().exp
local headers = {Authorization=ngx.req.get_headers(0).authorization, Accept='application/json',
    ['Content-Type']='application/json'}
if op == 'preview' or op == 'binding' then
    if not ctx.ouf_reference_receipt then return reject(403,denied_reason) end
    deadline = math.min(deadline,ctx.ouf_reference_exp)
    local header = op == 'preview' and 'X-OUF-UDP-Reference-Preview-Receipt' or 'X-OUF-UDP-Reference-Binding-Receipt'
    headers[header] = ctx.ouf_reference_receipt
end
if op ~= 'read' and op ~= 'decide' and op ~= 'definition' then headers['X-OUF-Source-Binding'] = 'OWNER' end
local request = {method='POST',path=route.uri,headers=headers,body=ctx.ouf_row_body}
local result = call(route.upstream.nodes[1],route.upstream.timeout,request,deadline,1048576)
local doc, status = result.doc, result.status
local failures = defs.failures
if status >= 400 then
    if doc and failures[doc.code] == status then return reject(status,doc.code) end
    return reject(400,'REFERENCE_ARGUMENTS')
end
-- BEGIN REFERENCES
__PROFILES__
local function projection()
    if status ~= 200 or doc.nextCursor ~= json.null and doc.nextCursor == input.cursor then return false end
    __UNICODE__
    local keys = input.contract == 'ReferenceKeysV1'
    if doc.contract ~= (keys and 'ReferenceKeysPageV1' or 'ReferenceCandidatesPageV1') then return false end
    local seen = {}
    for _, item in ipairs(doc.items) do
        if not normal_key(item.label) then return false end
        if keys then
            if input.targetType ~= json.null and input.targetType ~= item.type
                or input.targetSourceId ~= json.null and input.targetSourceId ~= item.sourceId then return false end
            local identity = item.sourceId .. item.keyId
            if seen[identity] then return false end
            seen[identity] = true
            local properties = {}
            for _, part in ipairs(item.components) do
                if properties[part.property] then return false end
                properties[part.property] = true
            end
        else
            if #item.from ~= #item.to or input.targetType ~= json.null
                and (input.targetType ~= item.targetType or not equal(input.key, item.to)) then return false end
            for _, property in ipairs(item.from) do
                if not includes(input.properties, property) then return false end
            end
            if item.state == 'PROPOSABLE' then
                local draft = item.draft
                local domain, range = input.recordType, item.targetType
                if item.direction == 'INBOUND' then domain, range = range, domain end
                if draft.iri ~= item.relation or draft.inverseIri ~= item.inverse
                    or draft.domain ~= domain or draft.range ~= range
                    or not valid_profiles(draft, item.profileIds, #item.to) then return false end
            end
        end
    end
    return true
end
-- END REFERENCES
local function valid()
    if not doc or not matches(defs.answer,doc) or status ~= 200 and status ~= 202 then return false end
-- BEGIN REFERENCES
    if input.contract == 'ReferenceCandidatesV1' or input.contract == 'ReferenceKeysV1' then
        return projection()
    end
    if doc.contract == 'ReferenceKeysPageV1' or doc.contract == 'ReferenceCandidatesPageV1' then return false end
-- END REFERENCES
    if op == 'definition' then
        local def = doc.definition
        if status ~= 200 or def.definitionId ~= input.definitionId or def.version ~= input.version
            or doc.definitionHash ~= hash(def) then return false end
        return valid_profiles(def)
    elseif op == 'preview' then
        if status ~= 200 or #doc.effects ~= #input.samples then return false end
        for i,row in ipairs(doc.effects) do if row.row ~= input.samples[i].row then return false end end
        return true
    elseif op == 'read' then
        if status ~= 200 or doc.page ~= (input.page or 1) or input.listId and doc.listId ~= input.listId
            or doc.nextPage ~= json.null and doc.nextPage ~= doc.page + 1 then return false end
        local groups = {}
        for _, group in ipairs(doc.items) do
            if groups[group.groupId] then return false end
            groups[group.groupId] = true
            local options = {}
            for _, item in ipairs(group.candidates) do
                if options[item.optionId] then return false end
                options[item.optionId] = true
            end
        end
        return true
    elseif op == 'decide' then
        return doc.commandKey == input.commandKey and doc.groupId == input.groupId
            and doc.version == input.expectedVersion + 1 and (status == 202) == (doc.state == 'APPLYING')
    end
    if doc.eventId ~= input.eventId then return false end
    if op == 'lookup' then return doc.bodyHash == input.bodyHash and (doc.status == 'ABSENT' or doc.duplicate) end
    return doc.bodyHash == hash(input) and doc.state.ruleId == input.binding.ruleId
        and doc.state.version == input.binding.expectedVersion + 1
end
if not valid() then return pause() end
if op == 'read' then
    -- Compare only the validated UTC form. A cursor cannot outlive its list.
    local now = ngx.now and ngx.now() or ngx.time()
    local seconds = os.date('!%Y-%m-%dT%H:%M:%S',math.floor(now))
    local expiry = doc.expiresAt:sub(1,19)
    local fraction = tonumber('0'..(doc.expiresAt:match('(%..+)Z$') or ''))
    if expiry < seconds or expiry == seconds and fraction <= now - math.floor(now) then
        return reject(410,'REFERENCE_LIST_EXPIRED')
    end
end
return finish(status,result.raw)
