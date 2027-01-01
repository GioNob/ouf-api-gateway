-- Single request under current authority. No retries, redirects or owner diagnostics.
local policy = json.decode(__POLICY__)
local client
-- BEGIN CSV_VERSION
__VERSION_FAILURE__
-- END CSV_VERSION
__OWNER_EXIT__
local function reply(status, body, headers)
-- BEGIN CSV_VERSION
    if status >= 400 and not body then
        body = plain_failure(status)
        if waits(status) then headers = {['Retry-After']=delay(headers and headers['Retry-After'])} end
    end
-- END CSV_VERSION
    if client then client:close() end
    ngx.status = owner_exit_status(status)
    ngx.header['Cache-Control'] = 'no-store'
-- BEGIN CODELIST_V2
    if not body and (status >= 500 or status == 408 or status == 425 or status == 429) then
        ngx.header['Retry-After'] = '5'
    end
-- END CODELIST_V2
    for k,v in pairs(headers or {}) do ngx.header[k] = v end
-- BEGIN CODELIST_V3
    if body and not (headers and headers['Content-Type']) then ngx.header.content_type = 'application/json' end
--[[ LEGACY
    if body then ngx.header.content_type = 'application/json' end
--]]
-- END CODELIST_V3
    if body then ngx.print(body) else ngx.send_headers() end
    return ngx.exit(ngx.status)
end
local function positive(s) return type(s) == 'string' and s:match('^[1-9]%d*$') end
local method, target = ngx.req.get_method(), ngx.var.request_uri
local headers, err = ngx.req.get_headers(0)
if err or method ~= route.methods[1] or headers.expect or headers['transfer-encoding']
    or headers['content-encoding'] then return reply(400) end
for _,v in pairs(headers) do if type(v) ~= 'string' then return reply(400) end end
local head, get = method == 'HEAD', method == 'GET'
if ngx.var.ouf_source_api_tls_verified ~= '1' or ngx.var.ssl_client_verify ~= 'SUCCESS'
    or not ngx.var.ssl_client_raw_cert then return reply(403) end
local identity = tls_identity(ngx.var.ssl_client_raw_cert)
if not identity then return reply(403) end
local pins, ids = {}, {}
for _,role in ipairs({'semantic','onboarding','ingestion','udp','mcp','authorization'}) do
    local id, pin = labels['ouf-'..role..'-workload'], labels['ouf-'..role..'-cert']
    if not text(id) or id:find('%s') or ids[id] or not text(pin) or #pin ~= 64
        or pin:find('[^0-9a-f]') or pins[pin] then return reply(403) end
    pins[pin], ids[id] = role, true
end
local role = pins[identity]
if not role then return reply(403) end
local claims, scope
local oidc = route.plugins['openid-connect']
if head then
    scope = labels['ouf-capability']
    if headers.authorization then return reply(403) end
else
    -- The route's bearer-only OIDC plugin has already verified the token.
    local auth = headers.authorization
    if not auth or auth ~= ngx.var.http_authorization then return reply(403) end
    local token = decode64(auth:match('^[Bb]earer%s+[^.]+%.([^.]+)%.[^.%s]+$'))
    claims = token and document(token)
    local id = labels['ouf-'..role..'-workload']
    if not claims or claims.ouf_actor_type ~= 'SERVICE' or not text(claims.sub)
        or claims.iss ~= oidc.claim_validator.issuer.valid_issuers[1] or not audience_has(claims.aud,oidc.client_id)
        or not text(claims.tenant_id) or claims.tenant_id:find('%s') or type(claims.exp) ~= 'number'
        or claims.exp <= ngx.time() or (claims.azp or claims.client_id) ~= id
        or claims.client_id ~= nil and claims.client_id ~= id
        or claims.azp ~= nil and claims.azp ~= id then return reply(403) end
    scope = claims.scope
end

local function selectors()
    local path, q = target:match('^([^?]+)%?(.+)$')
    if path ~= route.uri or not q or #q > 270 then return end
    local id,version,tail = q:match('^profileId=([0-9a-f%-]+)&profileVersion=([1-9]%d*)(.*)$')
    if not id then return end
    local a = {profileId=id,profileVersion=tonumber(version)}
    if tail == '' then
        if #q <= 256 then return a end
        return
    end
    local p,b,i,r = tail:match('^&practiceRef=([0-9a-f%-]+)&batchId=([0-9a-f]+)&analysisId=([0-9a-f%-]+)&expectedRevision=(%d+)$')
    if not p or r ~= '0' and not positive(r) then return end
    a.practiceRef,a.batchId,a.analysisId,a.expectedRevision = p,b,i,tonumber(r)
    return a
end
local raw, a, capture = '', nil, {}
local limit = route.plugins['client-control'].max_body_size
-- BEGIN CODELIST_V2
-- The v1 catalogue POST has no entity. Never treat a failed body read as legacy.
if limit > 0 and policy.rules[1].request == '' then
    ngx.req.read_body()
    if not ngx.req.get_body_file() and #(ngx.req.get_body_data() or '') == 0 then limit = 0 end
end
-- END CODELIST_V2
if not get and target ~= route.uri then return reply(400) end
if limit == 0 then
    ngx.req.read_body()
    if headers['content-length'] and headers['content-length'] ~= '0' or ngx.req.get_body_file()
        or #(ngx.req.get_body_data() or '') > 0 then return reply(400) end
    if get then a = selectors() end
else
    raw = require('apisix.core').request.get_body(limit)
    if not raw or #raw > limit then return reply(413) end
    if headers['content-length'] and headers['content-length'] ~= tostring(#raw) then return reply(400) end
    if headers['content-type'] ~= 'application/json' then return reply(415) end
    a = document(raw,capture)
end
local rules, allowed = {}, nil
-- BEGIN CODELIST_V2
local too_large, ceiling = false, 0
-- END CODELIST_V2
for _,r in ipairs(policy.rules) do
    if role == r.caller and scope == r.scope then allowed = true end
-- BEGIN CODELIST_V2
    defs = graphs[r.version]
-- BEGIN CODELIST_V3
    local accepts = r.request == 'check' and candidate_matches or matches
    if role == r.caller and scope == r.scope and ((r.request == '' and limit == 0)
        or r.request ~= '' and a and accepts(defs[r.request],a)) then
--[[ LEGACY
    if role == r.caller and scope == r.scope and ((r.request == '' and limit == 0)
        or r.request ~= '' and a and matches(defs[r.request],a)) then
--]]
-- END CODELIST_V3
        if #raw > r.requestLimit then too_large = true
        else
            rules[#rules+1] = r
            ceiling = math.max(ceiling,r.limit)
        end
    end
--[[ LEGACY
    if role == r.caller and scope == r.scope and (r.request == '' or a and matches(defs[r.request],a)) then
        rules[#rules+1] = r
    end
--]]
-- END CODELIST_V2
end
-- The technical pins of a table and of an API share the short selector. The answer tells them apart.
local rule = rules[1]
-- BEGIN CODELIST_V2
if not rule and too_large then return reply(413) end
-- END CODELIST_V2
if not rule then return reply(allowed and 400 or 403) end
local kind = rule.request
local send = {Accept='application/json'}
if limit > 0 then send['Content-Type'] = 'application/json' end
local stopping = kind == 'propose' and a.Arguments.targetStop
-- BEGIN DELIVERY
__DISCOVERY_RECEIPT__
local supplement = kind == 'propose' and a.Arguments.discoveryUpdate
if supplement and supplement.offer and supplement.offer.published ~= json.null
    and supplement.offer.published.semanticId ~= supplement.offer.semanticId then return reply(400) end
if stopping or supplement then
--[[ LEGACY
if stopping then
--]]
-- END DELIVERY
    if #raw > 65536 then return reply(413) end
    if claims.source_id ~= nil then return reply(403) end
end
-- BEGIN DELIVERY
if headers['idempotency-key'] ~= ((stopping or supplement) and a.IdempotencyKey or policy.keyed and hash(a) or nil) then return reply(400) end
--[[ LEGACY
if headers['idempotency-key'] ~= (stopping and a.IdempotencyKey or policy.keyed and hash(a) or nil) then return reply(400) end
--]]
-- END DELIVERY
send['Idempotency-Key'] = headers['idempotency-key']
local cause, ready = headers['ouf-ready-cause'], headers['ouf-ready-scope']
if head then
    if not text(ready) or #ready ~= 71 or not ready:match('^sha256:[0-9a-f]+$')
        or not includes({'SOURCE_UNAVAILABLE','SOURCE_RATE_LIMITED','SOURCE_OUTCOME_UNKNOWN'},cause)
        or headers['cache-control'] ~= 'no-cache' then return reply(400) end
    send['OUF-Ready-Cause'], send['OUF-Ready-Scope'], send['Cache-Control'] = cause, ready, 'no-cache'
elseif cause or ready then return reply(403)
else send.Authorization = headers.authorization end
if role ~= 'mcp' and headers['x-ouf-delegation'] then return reply(403) end

local pin_identity
local function delegate()
    local token = headers['x-ouf-delegation']
    if type(token) ~= 'string' or #token > 16384 or not DELEGATION_KEY_ENV then return false end
    local payload, mac = token:match('^([%w_-]+)%.([%w_-]+)$')
    local expected = payload and sign(payload)
    if not expected or not same(encode64(expected),mac) then return false end
    local decoded = decode64(payload)
    local p, now = decoded and document(decoded), ngx.time()
    if not p or p.v ~= 1 or p.purpose ~= 'mcp-execute' or p.actor ~= 'HUMAN'
        or p.iss ~= claims.iss or p.aud ~= oidc.client_id or p.workload ~= labels['ouf-mcp-workload']
        or p.tenant ~= claims.tenant_id or not text(p.principal) or not text(p.acr) or not text(p.client)
        or type(p.exp) ~= 'number' or type(p.iat) ~= 'number' or p.exp <= now or p.iat > now or p.exp-p.iat > 60
        or not scope_has(p.scope,get and 'ouf.managed-source.preview' or scope) then return false end
    local roles, key = role_header(p.roles), os.getenv(labels['ouf-owner-key-env'])
    if not roles or not key or #key ~= 64 or key:find('[^0-9a-fA-F]') or same(key,os.getenv(DELEGATION_KEY_ENV))
        then return false end
    if not get then
        local i, args = a.Identity,a.Arguments
        if i.PrincipalID ~= p.principal or i.TenantID ~= p.tenant or i.ActorType ~= p.actor
            or i.AuthenticationContextRef ~= p.acr or i.ServicePrincipalID ~= p.client or a.CapabilityID ~= scope
            or a.GatewayBindingRef ~= 'capability://'..scope or a.Owner ~= 'onboarding'
            or not capture.last or digest(raw:sub(capture.first,capture.last)) ~= a.RequestHash
            or a.OperationClass == 'COMMAND' and a.IdempotencyKey ~= (args.commandKey or args.analysisId)
            or args.basis and (args.basis.tenant ~= p.tenant or args.basis.analysisId ~= args.analysisId)
            then return false end
        send.Authorization = nil
    end
    local purpose = kind == 'open' and 'managed-file-owner' or 'source-api-owner'
    local receipt = {v=1,purpose=purpose,method=method,path=target,bodyHash=digest(raw),capability=scope,
        iat=now,exp=math.min(now+30,p.exp,claims.exp),issuer=p.iss,audience=p.aud,workload=p.workload,
        subject=p.principal,tenant=p.tenant,acr=p.acr,roles=roles,scope=p.scope,idempotencyKey=a.IdempotencyKey}
    if get then pin_identity = receipt end
    local encoded = encode64(json.encode(receipt))
    local signature = require('resty.openssl.hmac').new(key,'sha256'):final('ouf-'..purpose..'-v1.'..encoded)
    local header = kind == 'open' and 'X-OUF-Managed-File-Receipt' or 'X-OUF-Source-Api-Receipt'
    send[header] = encoded .. '.' .. encode64(signature)
    return true
end
if role == 'mcp' and not delegate() then return reply(403) end

local subject = a and (a.request or a.context or a.evidence or a.scope or a)
-- BEGIN CODELIST_V2
-- BEGIN CODELIST_V3
if kind == 'verify' and rule.version >= 2 then subject = a.evidence.context end
--[[ LEGACY
if kind == 'verify' and rule.version == 2 then subject = a.evidence.context end
--]]
-- END CODELIST_V3
-- END CODELIST_V2
-- One tenant, source and generation across request and answer. Current grants belong to the recipient.
local source, generation = claims and claims.source_id, nil
-- BEGIN CSV_VERSION
if kind == 'open' then
    local destination = a.Arguments.destination
    if source and source ~= destination.sourceId then return reply(403) end
    source = destination.sourceId
elseif kind == 'check' and a.asset then
    __VALID_ASSET__
    if not valid_asset(a) then return reply(400) end
end
-- END CSV_VERSION
local function bound(x)
    if x.tenant and x.tenant ~= claims.tenant_id then return false end
    if x.sourceId then
        if source ~= nil and x.sourceId ~= source then return false end
        source = x.sourceId
    end
    if x.generation then
        if generation and x.generation ~= generation then return false end
        generation = x.generation
    end
    return true
end
if a and (not bound(a) or not bound(subject) or subject.target and not bound(subject.target)
    or kind == 'check' and not bound(a.mapping.scope)
    or a.Arguments and a.Arguments.basis and not bound(a.Arguments.basis.source)) then return reply(403) end
-- These workloads hold one token per scope, or the recipient forbids source_id. Elsewhere it is required.
local owner = kind == 'preflight' or kind == 'check' and a.mapping.source.mode == 'CSV'
if claims and claims.source_id == nil then
    if source and role ~= 'mcp' and not owner and subject.basis ~= 'CSV_FILE'
        and not includes({'recheck','probeRECHECK','read','probeREAD','artifact'},kind) then return reply(403) end
    -- Same obligation as the previous routes. The recipient applies the approved CSV rule.
    if owner then send['X-OUF-Source-Binding'] = 'OWNER' end
end
if kind == 'verify' or kind == 'chunk' or kind == 'finalize' then
-- BEGIN CODELIST_V2
    if a.sourceId ~= subject.sourceId or rule.version == 1 and a.proposal.field ~= subject.field
--[[ LEGACY
    if a.sourceId ~= subject.sourceId or a.proposal.field ~= subject.field
--]]
-- END CODELIST_V2
        or a.practiceRef and (a.practiceRef ~= subject.practiceRef or a.analysisId ~= subject.analysisId
            or subject.basis ~= 'CSV_FILE')
        or a.pageHash and (a.pageHash ~= hash(a,'pageHash') or a.offset+#a.observations > a.observationCount)
        then return reply(400) end
elseif kind == 'preflight' then
    if a.onboardingClient ~= labels['ouf-onboarding-workload'] or a.expiresAt ~= a.attestationExpiresAt
        or a.scope.bundleRef:match('^.+:([^:]+):sha256:') ~= a.scope.bundleVersion then return reply(403) end
elseif kind == 'check' then
    local m,e,p = a.mapping,a.evidence,a.publication
    if not equal(m.scope,e.scope) or not bound(m.scope) or not bound(m) or not bound(e.model)
        or not bound(e.model.source) or not bound(p.source) or p.checksum ~= hash(p,'checksum')
        or m.bundleHash ~= hash(m,'bundleHash') or m.scope.bundleRef ~= p.bundleId..':'..p.bundleVersion..':'..p.checksum
        or m.bundleHash ~= e.bundleHash or m.configurationHash ~= e.configurationHash
        or m.configRevision ~= e.configRevision then return reply(409) end
end
if subject and subject.target then
    local key = '['..quote(subject.occurrenceId)..','..quote(subject.expectedSourceRevision)..','..quote(subject.target.ruleHash)..']'
    if subject.idempotencyKey ~= 'sha256:'..digest(key) then return reply(409) end
end

local function same_fields(left,right,keys)
    for _,k in ipairs(keys) do if not equal(left[k],right[k]) then return false end end
    return true
end
-- BEGIN CODELIST_V2
local invalid_summary, summary_ordinal = false, nil
-- END CODELIST_V2
local function counts(s)
-- BEGIN CODELIST_V2
-- BEGIN CODELIST_V3
    if rule.version == 3 then
        invalid_summary = true
        for _,c in ipairs({s.rows,s.distinct}) do
            if c.total ~= c.positive+c.negative+c.doubt+c.missing then return false end
        end
        for key,d in pairs(s.distinct) do
            local n = s.rows[key]
            if n < d or (n == 0) ~= (d == 0) then return false end
        end
        local c = s.rows
        local status = c.positive == 0 and 'ABSTAINED'
            or c.negative+c.doubt > 0 and 'VERIFIED_PARTIAL' or 'VERIFIED'
        if s.status == 'INCOMPATIBLE' then
            if c.positive ~= 0 then return false end
        elseif s.status ~= 'UNVERIFIED' and s.status ~= status then return false end
        for _,key in ipairs({'route','meaning','explanation'}) do
            local text = s[key]
            if text and (text:find('%c') or text:find('\194[\128-\159]')) then return false end
        end
        invalid_summary = false
        return true
    end
-- END CODELIST_V3
    if rule.version == 2 then
        invalid_summary = true
        for _,key in ipairs({'route','meaning','explanation'}) do
            local text = s[key]
            if text and (text:find('%c') or text:find('\194[\128-\159]')) then return false end
        end
        -- Positive frequencies imply unit weights exactly when totals coincide.
        local unit = s.rows.total == s.distinct.total
        for key,d in pairs(s.distinct) do
            local n = s.rows[key]
            if n < d or (unit or d == 0) and n ~= d then return false end
        end
    end
-- END CODELIST_V2
    for _,c in ipairs({s.rows,s.distinct}) do
-- BEGIN CODELIST_V2
        if c.ambiguous+(c.conflicting or 0)+(c.outOfPeriod or 0) > c.unmatched then return false end
-- END CODELIST_V2
        if c.total ~= c.matched+c.unmatched+(c.missing or 0) or c.ambiguous > c.unmatched then return false end
    end
-- BEGIN CODELIST_V2
    invalid_summary = false
-- END CODELIST_V2
    return true
end
-- BEGIN CODELIST_V2
__VERIFY_V2__
-- BEGIN CODELIST_V3
if rule.version >= 2 and a then
--[[ LEGACY
if rule.version == 2 and a then
--]]
-- END CODELIST_V3
    local intent = a.request or a
    if intent.proposal and not proposed(intent.proposal) then return reply(400) end
    if kind == 'project' then
        for _,proposal in ipairs(a.Arguments.codelistProposals or {}) do
            if not proposed(proposal) then return reply(400) end
        end
-- BEGIN DELIVERY
    elseif kind == 'propose' and not stopping and not supplement then
--[[ LEGACY
    elseif kind == 'propose' and not stopping then
--]]
-- END DELIVERY
        for _,leaf in ipairs(a.Arguments.basis.plan.leaves) do
            if leaf.codelist and not proposed(leaf.codelist) then return reply(400) end
        end
-- BEGIN MEANING_REVIEW
        for _,column in ipairs((a.Arguments.meaningOffers or {columns={}}).columns) do
            for _,option in ipairs(column.options) do
                local proposal = option.leaf.codelist
                if proposal and not proposed(proposal) then return reply(400) end
            end
        end
-- END MEANING_REVIEW
    end
    if kind == 'verify' or kind == 'chunk' then
        local tuples = {}
        for _,obs in ipairs((a.evidence or a).observations) do
            local fields = {}
            for _,item in ipairs(obs.input) do
                if fields[item.field] ~= nil then return reply(400) end
                fields[item.field] = item.original
            end
-- BEGIN CODELIST_V3
            if rule.version == 3 then
                -- An omitted dependency and an explicit null identify the same tuple.
                for field,value in pairs(fields) do
                    if value == json.null then fields[field] = nil end
                end
            end
-- END CODELIST_V3
            local key = canonical(fields)
            if tuples[key] then return reply(400) end
            tuples[key] = true
        end
    end
end
-- END CODELIST_V2
-- BEGIN MEANING_REVIEW
__MEANING_OFFERS__
if kind == 'propose' and a.Arguments.meaningOffers then
    if #canonical(a.Arguments.meaningOffers) > 1048576 then return reply(413) end
    if not coherent_offers(a.Arguments.meaningOffers) then return reply(400) end
end
-- END MEANING_REVIEW
local function verified(b)
-- BEGIN CODELIST_V2
-- BEGIN CODELIST_V3
    if rule.version >= 2 then return verified_v2(b) end
--[[ LEGACY
    if rule.version == 2 then return verified_v2(b) end
--]]
-- END CODELIST_V3
-- END CODELIST_V2
    local s,c,r,d = b.summary,b.candidate,b.receipt,b.descriptor
    if not counts(s) or s.field ~= subject.field or (c ~= nil) ~= (s.status == 'VERIFIED'
        or s.status == 'VERIFIED_PARTIAL') then return false end
    if not r then return s.rows.matched == 0 and s.distinct.matched == 0 and not c end
    if r.evidenceHash ~= (a.evidenceHash or hash(a.evidence))
        or not same_fields(r,subject,{'tenant','sourceId','practiceRef','analysisId','field','revision',
            'profileHash','catalogHash','generation','basis','evidenceRef','pinVersion'})
        or not same_fields(s,r,{'status','field','rows','distinct'}) then return false end
    if not c then return true end
    local v = c.rule.vocabulary
    return hash(c.rule) == c.ruleHash and c.ruleHash == r.ruleHash and c.evidenceRef == subject.evidenceRef
        and c.verification.assessmentRef == r.assessmentRef and c.verification.receiptHash == hash(r)
        and c.rule.valueMapRef == d.valueMapRef and v.revisionId == d.revisionId
        and same_fields(v,d.definition,{'indexHash','indexRef'})
        and d.definitionSha256 == digest(canonical(d.definition))
        and same_fields(c.rule,a.proposal,{'node','field','match','propertyIri','rangeIri','normalization','validity'})
end
-- BEGIN READER_VERSIONS
__READER_COUNTS__
-- END READER_VERSIONS
local function reader_counts(proof,src)
    if src and (proof.rowCount ~= src.observed.rowCount
        or #proof.columns ~= #src.projection.header) then return false end
    for i,c in ipairs(proof.columns) do
-- BEGIN READER_VERSIONS
        if c.ordinal ~= i-1 or c.nullCount + c.blankCount + c.nonNullCount ~= proof.rowCount
            or not column_counts(proof.contract,c)
--[[ LEGACY
        local n,int,date = c.nonNullCount,c.INTEGER_V1,c.DATE_ISO_V1
        if c.ordinal ~= i-1 or c.nullCount + c.blankCount + n ~= proof.rowCount
            or int.validCount + int.invalidCount ~= n or date.validCount + date.invalidCount ~= n
            or int.validCount + date.validCount > n
            or math.max(int.leadingZeroCount,int.outsideIntCount,int.overLimitCount) > int.validCount
--]]
-- END READER_VERSIONS
            or src and c.nullCount ~= src.observed.columns[src.projection.header[i]].nullCount
            then return false end
    end
    return true
end
__CSV_CHAT__
__MEANING_TARGETS__
__PROFILE_BINDING__
local function response_ok(b,status)
-- BEGIN DELIVERY
    if supplement or b.contract == 'ouf.csv.discovery-update.v1' then
        return status == 200 and discovery_receipt(a.Arguments,b,false)
    end
-- END DELIVERY
    if kind == 'propose' and (stopping or b.targetStop) then
        return status == 200 and b.requestId == a.Arguments.commandKey and b.targetStop == stopping
    end
    if kind == 'readSummary' and not valid_targets(b) then return false end
    if rule.response == 'pinCsvAnswer' and b.pin then
        if role ~= 'semantic' or not semantic_projection(b) then return false end
        b = b.pin
    end
    if b.resume and not bound(b) then return false end
    if b.resume then
        local args, ref = a.Arguments, b.resume.arguments
        if b.practiceRef ~= b.onboardingVersionId or ref.onboardingVersionId ~= b.practiceRef
            or ref.sourceId ~= b.sourceId or status ~= 422 and not equal(b.next,b.resume)
            or args.practiceRef and args.practiceRef ~= b.practiceRef
            or args.basis and (b.sourceId ~= args.basis.source.sourceId or b.profileHash ~= hash(args.basis.source))
            or b.receiptRef and b.verifiedReceiptRef and b.receiptRef ~= b.verifiedReceiptRef then return false end
        if kind == 'readSummary' then
            local model = b.model
            if not b.codelistSummaries then return b.analysisId == args.batchId and (not model or model.analysisId == args.analysisId
                and model.revision == b.revision and model.result.status == b.state
                and same_fields(model.result.binding,b,{'profileHash','basisHash'})) end
        end
    end
    if status == 422 then
        local args = a.Arguments
        if b.resume and (not args.basis or b.version ~= args.expectedVersion
            or b.revision ~= args.basis.revision - 1) then return false end
        local s = b.codelistSummaries[1]
        if s.status:match('^VERIFIED') then return false end
        for _,item in ipairs(args.codelistProposals or args.basis.plan.leaves) do
            local proposal = args.codelistProposals and item or item.codelist
            if proposal and proposal.field == s.field then return true end
        end
        return false
    end
    local src = rule.response == 'sourceWithReaders' and b.source or b
    if not bound(src) then return false end
-- BEGIN CSV_VERSION
    if kind == 'open' and b.state == 'CURRENT' then
        local d = a.Arguments.destination
        return d.mode == 'REPLACE' and b.practiceRef == d.basePracticeRef and b.publicationRef == d.basePublicationRef
    end
-- END CSV_VERSION
    if get then
        if not same_fields(src.unitProfileRef,a,{'profileId','profileVersion'}) then return false end
        if role == 'mcp' then
            if rule.response == 'sourceWithReaders' or rule.response == 'source' then return chat_source(b) end
            if not chat_pin(b) or a.practiceRef and b.practiceRef ~= a.practiceRef then return false end
            profile_binding(b, a, pin_identity)
            return true
        end
-- BEGIN CODELIST_V2
        -- A search has no scope yet but may receive the proofs. A scoped request must always receive them.
-- BEGIN CODELIST_V3
        if rule.version >= 2 and a.practiceRef == nil and b.readerProofs ~= nil and text(b.practiceRef) then
--[[ LEGACY
        if rule.version == 2 and a.practiceRef == nil and b.readerProofs ~= nil and text(b.practiceRef) then
--]]
-- END CODELIST_V3
            a = setmetatable({practiceRef=b.practiceRef},{__index=a})
        end
-- END CODELIST_V2
        if (a.practiceRef ~= nil) ~= (b.readerProofs ~= nil)
            or (b.readerProofs ~= nil) ~= (b.typedColumns ~= nil) then return false end
        for i,h in ipairs(b.evidenceHashes or {}) do
            if i > 1 and h <= b.evidenceHashes[i-1] then return false end
        end
        if b.readerProofs then
-- BEGIN READER_VERSIONS
            if b.typedColumns.contract ~= b.readerProofs.contract then return false end
-- END READER_VERSIONS
            return reader_counts(b.readerProofs) and b.practiceRef == a.practiceRef
                and b.typedColumns.proofHash == hash(b.readerProofs)
                and same_fields(b.readerProofs,b,{'profileHash','fileHash','unitProfileRef'})
        end
    elseif kind == 'verify' or kind == 'finalize' then return verified(b)
    elseif kind == 'chunk' then return b.pageHash == a.pageHash and b.nextOffset == a.offset+#a.observations
    elseif kind == 'manifestRequest' then
        local n = 0
-- BEGIN CODELIST_V2
-- BEGIN CODELIST_V3
        if rule.version >= 2 then
--[[ LEGACY
        if rule.version == 2 then
--]]
-- END CODELIST_V3
            for i,page in ipairs(b.pages) do
                if page.number ~= i-1 then return false end
                n = n+page.conceptCount
            end
            return n == b.conceptCount and same_fields(b,a,{'indexRef','indexHash'})
                and hash(b,'indexHash') == a.indexHash
        end
-- END CODELIST_V2
        for i,page in ipairs(b.pages) do
            if page.ordinal ~= i-1 then return false end
            n = n+page.count
        end
        return n == b.conceptCount and same_fields(b,a,{'indexRef','indexHash'})
-- BEGIN CODELIST_V2
-- BEGIN CODELIST_V3
    elseif kind == 'pageRequest' and rule.version >= 2 then
--[[ LEGACY
    elseif kind == 'pageRequest' and rule.version == 2 then
--]]
-- END CODELIST_V3
        return b.number == a.ordinal and b.indexRef == a.indexRef
-- BEGIN CODELIST_V3
    elseif kind == 'artifact' and rule.version >= 2 then
--[[ LEGACY
    elseif kind == 'artifact' and rule.version == 2 then
--]]
-- END CODELIST_V3
-- BEGIN CODELIST_V3
        if rule.version == 3 and a.kind == 'receipt' and not counts(b.content) then return false end
-- END CODELIST_V3
        return same_fields(a,b,{'kind','digest'}) and hash(b.content) == a.digest
            and (a.kind == 'localMap' or same_fields(b.content.context or b.content,a,{'tenant','sourceId','generation'}))
-- END CODELIST_V2
    elseif kind == 'artifact' then
        return same_fields(a,b,{'kind','digest'}) and hash(b.content) == a.digest
            and (a.kind == 'localMap' or same_fields(b.content,a,{'tenant','sourceId','generation'}))
    elseif kind == 'check' then
        return same_fields(b,a.mapping,{'bundleHash','configurationHash','configRevision'})
            and (b.consumer ~= 'INGESTION_RUNTIME' or b.attestationRef == 'ingestion:'..digest(canonical(a)))
    elseif kind == 'preflight' then return b.preflightHash == hash(a)
    elseif kind == 'firstLot' then
-- BEGIN CODELIST_V2
-- BEGIN CODELIST_V3
        if rule.version >= 2 then
--[[ LEGACY
        if rule.version == 2 then
--]]
-- END CODELIST_V3
            for k,v in pairs(b.evidence.context) do
                if k ~= 'sourceCurrent' and k ~= 'observedDate' and not equal(v,a[k]) then return false end
            end
            return b.requestHash == hash(a)
        end
-- END CODELIST_V2
        for k,v in pairs(b.evidence) do
            if k ~= 'inputHash' and k ~= 'observations' and not equal(v,a[k]) then return false end
        end
        return b.requestHash == hash(a)
    elseif kind == 'recheck' then
        return b.targetBundleRef == a.target.bundleRef and (not b.value or b.value.ruleHash == a.target.ruleHash)
            and same_fields(a,b,{'operationId','occurrenceId','idempotencyKey','expectedOccurrenceVersion',
                'expectedSourceRevision','tenant','sourceId'})
    elseif a and a.request then
        if b.requestHash ~= hash(subject) or a.fence ~= b.fence
            or b.generation ~= (subject.target or subject).generation then return false end
        if a.action == 'PROBE' then
            -- Only these two closed schemas have a terminal branch.
            return (b.healthy == true or (kind == 'probeREAD' or kind == 'probeMANDATE') and b.healthy == false)
                and same_fields(a,b,{'operation','dependency','pin'})
        elseif kind == 'snapshot' then
            local page = b.page
            return equal(a.cursor,b.cursor) and (page.next == json.null) == page.snapshotComplete
                and page.hasMore ~= page.snapshotComplete
                and same_fields(page,subject,{'epoch','collection','schemaVersion','fieldsSha256'})
        elseif kind == 'read' and b.status == 'CURRENT' then
            return same_fields(b,subject,{'origin','target','originalRef'}) and hash(b.published.rule) == b.target.ruleHash
        end
    elseif kind == 'propose' then
        -- The verdict adds one version. It can arrive before this reply.
        return b.practiceRef == a.Arguments.practiceRef
            and b.version == a.Arguments.expectedVersion + (b.state == 'VERIFYING' and 1 or 2)
    elseif b.codelistSummaries then
        local seen = {}
-- BEGIN CODELIST_V2
        for i,s in ipairs(b.codelistSummaries) do
            if seen[s.field] then summary_ordinal = i - 1; return false end
--[[ LEGACY
        for _,s in ipairs(b.codelistSummaries) do
            if seen[s.field] then return false end
--]]
-- END CODELIST_V2
            seen[s.field] = true
        end
        return b.analysisId == a.Arguments.batchId
            and (not b.practiceRef or b.practiceRef == a.Arguments.practiceRef)
-- BEGIN MEANING_REVIEW
    elseif kind == 'readSummary' then
        local model = b.model
        return b.analysisId == a.Arguments.batchId and b.practiceRef == a.Arguments.practiceRef
            and (not model or model.analysisId == a.Arguments.analysisId and model.result.status == b.state)
-- END MEANING_REVIEW
    end
    return true
end

-- Resolve native sources from installation data, never from a caller address.
local upstream = route.upstream
local node, timeout = upstream.nodes[1], upstream.timeout
if upstream.scheme ~= 'https' or #upstream.nodes ~= 1 then return reply(409) end
if policy.native then
    local registry = os.getenv('OUF_CODELIST_NATIVE_BINDINGS')
    local bindings = registry and #registry <= 262144 and document(registry)
    local key = hash({tenant=subject.tenant,sourceId=subject.sourceId,generation=subject.generation,
        collection=subject.collection})
    node = bindings and bindings[key]
    if type(node) ~= 'table' or not text(node.host) or not node.host:match('^[a-z0-9][a-z0-9%.%-]*$')
        or type(node.port) ~= 'number' or node.port < 1 or node.port > 65535 then return reply(403) end
end
__GATEWAY_CLIENT__
local leaf = tls_identity(pem)
-- Our own certificate is being installed or renewed. Never a verdict on the request.
if not leaf then return reply(503) end
if kind == 'preflight' and a.gatewayCertificateSha256 ~= 'sha256:'..leaf then return reply(409) end
client = require('resty.http').new()
if not client then return reply(503) end
client:set_timeouts(timeout.connect*1000,timeout.send*1000,timeout.read*1000)
-- APISIX 3.18.0 ships api7-lua-resty-http 0.2.3: ssl_cert and ssl_key are PEM strings.
local connected, reason = client:connect({scheme='https',host=node.host,port=node.port,ssl_verify=true,
    ssl_server_name=node.host,ssl_cert=pem,ssl_key=key})
if not connected then
    if reason == 'timeout' then return reply(504) end
    -- Only another server identity is a refusal. An expired certificate, an incomplete chain or our own
    -- certificate are repaired in place, so the work waits. No case connects without verification.
    return reply(tostring(reason):find('certificate host mismatch',1,true) and 409 or 503)
end
-- The client refuses a question mark in the path. The selectors are already checked in their only form.
local response = client:request({method=method,path=route.uri,query=get and target:sub(#route.uri+2) or nil,
    headers=send,body=limit > 0 and raw or nil})
if not response then return reply(504) end
local status,h = response.status,response.headers
__RETRY_AFTER__
local after = retry_after(h['Retry-After'])
local probing = head or kind:match('^probe') ~= nil
local function waiting()
    return reply(503,nil,{['Retry-After']=positive(after) and after or '5'})
end
-- BEGIN CSV_VERSION
-- Versioned OPEN and CHECK use the owner's typed WAITING code below.
--[[ LEGACY
-- A delay in the body must not hide an already authoritative wait.
if status == 408 or status == 425 or status == 429 then
    return reply(status,nil,{['Retry-After']=after or (status == 408 and '5' or nil)})
end
--]]
-- END CSV_VERSION
__CSV_CHAT_ERRORS__
local problem
if role == 'mcp' and status >= 400 and status < 500
    and includes({'application/json','application/problem+json'}, h['Content-Type']) then
    problem = owner_error(error_body(65536))
-- BEGIN DELIVERY
    local refusal = discovery_error(supplement,status,problem)
    if refusal and #refusal <= math.min(rule.limit,a.MaxResultBytes) then return reply(status,refusal) end
-- END DELIVERY
    if status == 403 and denied_by_owner(problem) then return reply(403,canonical({code=problem.code})) end
    if status == 422 and problem and problem.state == 'RETURNED' and problem.code ~= 'CODELIST_ABSTAIN' then
        local answer = returned_rows(problem, a and a.Arguments, math.min(rule.limit,a.MaxResultBytes or rule.limit))
        if answer then return reply(422,answer) end
        if public_codes[problem.code] then return reply(422,canonical({code=problem.code})) end
        return reply(422)
    end
end
-- BEGIN CSV_VERSION
if status >= 400 then
    if role ~= 'mcp' or status >= 500 then problem = owner_error(error_body(65536)) end
    local verdict, answer, pause = owner_failure(status,after,problem and canonical(problem))
    if answer then return reply(verdict,answer,{['Retry-After']=pause}) end
    if not problem or role ~= 'mcp' then
        local code = problem and problem.code
        if type(code) ~= 'string' or #code > 80 or not code:match('^[A-Z][A-Z0-9_]+$') then return reply(status) end
        return reply(status,canonical({code=code,status='REJECTED'}))
    end
end
-- END CSV_VERSION
-- Preserve the owner status even on the original exchange profile.
if includes(policy.transient,status) or status == 425 or status >= 500 then
    if (probing and status >= 500 or status == 403 or status == 408) and not positive(after) then return reply(status,nil,{['Retry-After']='5'}) end
    return reply(status,nil,{['Retry-After']=positive(after) and after or nil})
end
-- An explicit refusal still belongs to the owner. Never manufacture one
-- from an unrecognized success or an incomplete pending receipt.
if status < 400 and h['Retry-After'] and (status ~= 202 or not positive(after)) then return waiting() end
if status == 202 then
    if not policy.pending or not after then return waiting() end
    return reply(202,nil,{['Retry-After']=after})
end
local abstain = status == 422 and policy.abstention ~= json.null
-- BEGIN CODELIST_V3
local room = math.min(ceiling,a and a.MaxResultBytes or ceiling)
-- The person's agent must read why it was refused, or it waits for nothing. One form for every refusal of the owner:
-- a known code, one blocked step, the same practice link and the public row decision. All of it is
-- rebuilt here. A member out of form stays behind and leaves the rest. Without a code nothing crosses. An abstention
-- has its own form, checked below.
local row_outcome = json.decode(__ROW_OUTCOME__)
-- Only the THS page of the practice named in this request.
local function own_page(link,path)
    return practice_page(link,path,a and a.Arguments and a.Arguments.practiceRef)
end
-- What Onboarding adds to a published practice. It informs the person and proves nothing about the table, so it is
-- checked apart. An invalid open data summary can be omitted on its own.
local published = json.decode(__PUBLISHED_PRACTICE__)
local function valid_open_data(data)
    if not own_page(data.reviewUrl,'/trusted-human/published-data/') then return false end
    local port = data.url ~= json.null and data.url:match('^https://[^/]+:(%d+)/')
    return not port or tonumber(port) <= 65535
end
local function publishable(fields)
    local path = '/trusted-human/published-data/'
    return matches(published,fields) and own_page(fields.publishedDataUrl,path)
        and (not fields.visibilityUrl or own_page(fields.visibilityUrl,path))
end
local function set_published_apart(b)
    local fields = {}
    for name in pairs(published.properties) do fields[name], b[name] = b[name], nil end
    if next(fields) == nil then return true end
    if publishable(fields) and (fields.openData == nil or valid_open_data(fields.openData)) then return true end
    if fields.openData ~= nil then
        fields.openData = nil
        if publishable(fields) then return false, fields end
    end
    return false, {}
end
-- END CODELIST_V3
local function refusal(b)
    local code, step = b and b.code, b and b.next
    if type(code) ~= 'string' or #code < 3 or #code > 80 or not code:match('^[A-Z][A-Z0-9_]*$')
        or code == 'CODELIST_ABSTAIN' then return end
    if not public_codes[code] then return canonical({code='ONB_REQUEST_FAILED'}) end
    local out = {code=code}
-- BEGIN CODELIST_V3
    if type(step) == 'table' and step.contract == 'ouf.next-step.v1' and step.action == 'BLOCKED'
        and step.reasonCode == code and includes({'AGENT','HUMAN','OPERATOR'},step.actor)
        and array(step.alternatives) and #step.alternatives == 0
        and matches({type='string',minLength=1,maxLength=4096},step.userMessage) then
        local message = reader_reason[code] or 'Controlla la richiesta in ouf.'
        out.next = {contract=step.contract,action=step.action,reasonCode=code,actor=step.actor,
            alternatives=step.alternatives,userMessage=message}
    end
    if own_page(b.reviewUrl,'/trusted-human/onboarding/') then out.reviewUrl = b.reviewUrl end
    if b.rowOutcome and matches(row_outcome,b.rowOutcome) then out.rowOutcome = b.rowOutcome end
    -- Private counts and owner diagnostics never cross in an error.
    local answer = canonical(out)
    if #answer <= room then return answer end
-- END CODELIST_V3
    return canonical({code=code})
end
if problem then
    local answer = refusal(problem)
    if answer then return reply(includes(policy.permanent,status) and status or 409,answer) end
end
-- BEGIN CODELIST_V3
-- Without its reason a wrong proposal looks like a fault between services, and the caller waits for nothing.
-- Only the code of a verification crosses, rebuilt here. Any other text from the owner stays behind.
if rule.version == 3 and includes(policy.permanent,status) and not abstain and response.body_reader
    and (kind == 'verify' or kind == 'chunk' or kind == 'finalize')
    and h['Content-Type'] == 'application/problem+json' and not h['Content-Encoding'] then
    local problem = owner_error(error_body(4096))
    local code = type(problem) == 'table' and problem.code
    if type(code) == 'string' and #code <= 64 and code:match('^[A-Z][A-Z0-9_]*$') and problem.status == status then
        return reply(status,canonical({code=code,status=status}),{['Content-Type']='application/problem+json'})
    end
end
-- END CODELIST_V3
if includes(policy.permanent,status) and not abstain then return reply(status) end
if abstain and role == 'mcp' then
    if not problem or problem.code ~= 'CODELIST_ABSTAIN' then return reply(422) end
    local clean = canonical(problem)
    h['Content-Length'], h['Transfer-Encoding'] = tostring(#clean), nil
    response.body_reader = function()
        local once = clean
        clean = nil
        return once
    end
end
if head then
    if status ~= 204 or h['OUF-Ready-Scope'] ~= ready or h['OUF-Ready-Cause'] ~= cause
        or h['OUF-Ready-Profile'] ~= 'ouf.codelist.v1' or not positive(h['OUF-Ready-Epoch'])
        or h['Content-Length'] and h['Content-Length'] ~= '0' or h['Transfer-Encoding'] or h['Content-Encoding']
        then return waiting() end
    return reply(204,nil,{['OUF-Ready-Scope']=ready,['OUF-Ready-Cause']=cause,
        ['OUF-Ready-Profile']=h['OUF-Ready-Profile'],['OUF-Ready-Epoch']=h['OUF-Ready-Epoch']})
end
if status ~= 200 and not abstain then return waiting() end
local length = h['Content-Length']
-- BEGIN CODELIST_V2
local maximum = math.min(ceiling,a and a.MaxResultBytes or ceiling)
-- Only classify an incompatible document after the entire body has arrived.
-- BEGIN CODELIST_V3
local invalid_status = abstain and 422 or rule.version >= 2 and 502 or 409
--[[ LEGACY
local invalid_status = abstain and 422 or rule.version == 2 and 502 or 409
--]]
-- END CODELIST_V3
local malformed_status = invalid_status
for _,r in ipairs(rules) do
-- BEGIN CODELIST_V3
    if not abstain and r.version >= 2 then malformed_status = 502 end
--[[ LEGACY
    if not abstain and r.version == 2 then malformed_status = 502 end
--]]
-- END CODELIST_V3
end
--[[ LEGACY
local maximum = math.min(rule.limit,a and a.MaxResultBytes or rule.limit)
--]]
-- END CODELIST_V2
local function invalid_transport()
    if abstain then return reply(422) end
    if probing then return waiting() end
    return reply(502,canonical({code='CODELIST_RESPONSE_INVALID'}),{['Retry-After']='5'})
end
if length and positive(length) and tonumber(length) > maximum then return invalid_transport() end
if h['Content-Encoding'] or h['Content-Type'] ~= 'application/json' or not response.body_reader
-- BEGIN CODELIST_V2
    or length and (length ~= '0' and not positive(length) or h['Transfer-Encoding']) then return invalid_transport() end
--[[ LEGACY
    or length and (not positive(length) or h['Transfer-Encoding']) then return invalid_transport() end
--]]
-- END CODELIST_V2
local size, chunks = 0, {}
while true do
    local chunk, failure = response.body_reader(math.min(16384,maximum+1-size))
    if failure then
        if probing then return waiting() end
        return reply(504)
    end
    if not chunk or #chunk == 0 then break end
    size = size + #chunk
    if size > maximum then return invalid_transport() end
    chunks[#chunks+1] = chunk
end
-- BEGIN CODELIST_V2
if length and size ~= tonumber(length) then
    if probing then return waiting() end
    return reply(504)
end
local matched, oversized = false, false
--[[ LEGACY
if length and size ~= tonumber(length) then return waiting() end
local matched = false
--]]
-- END CODELIST_V2
local body = table.concat(chunks)
local ok, valid = pcall(function()
    local b = document(body)
-- BEGIN CODELIST_V2
    if not b then
        if not abstain then malformed_status = 502 end
        return false
    end
--[[ LEGACY
    if not b then return false end
--]]
-- END CODELIST_V2
-- BEGIN CODELIST_V3
    if kind == 'readSummary' then
        local whole, kept = set_published_apart(b)
        if not whole then
            for name, value in pairs(kept) do b[name] = value end
            body = canonical(b)
            for name in pairs(kept) do b[name] = nil end
        end
    end
-- END CODELIST_V3
-- BEGIN CODELIST_V2
    -- Neutral requests (selectors, recovery) may leave both profiles possible.
    -- Only a complete request/response pair in one graph can be returned.
    for _,r in ipairs(rules) do
        defs = graphs[r.version]
        if matches(defs[abstain and policy.abstention or r.response],b) then
            matched = true
            rule = r
            if size > r.limit then oversized = true
            elseif response_ok(b,status) then return true end
        end
    end
    -- A broken member can prevent the enclosing schema from matching at all.
    if not matched and kind == 'readSummary' and array(b.codelistSummaries) then
        for i,s in ipairs(b.codelistSummaries) do
            local known = false
            for _,r in ipairs(rules) do
                defs = graphs[r.version]
                local schema = defs['#/$defs/summary']
                if schema and matches(schema,s) then known = true; break end
            end
            if not known then summary_ordinal = i - 1; break end
        end
    end
    -- A valid pin for another selector on this route proves drift.
    if get and not matched and not abstain then
        for _,r in ipairs(policy.rules) do
            if role == r.caller and scope == r.scope and r.request ~= kind then
                defs = graphs[r.version]
                if matches(defs[r.response],b) then matched = true; break end
            end
        end
    end
--[[ LEGACY
    if abstain then return matches(defs[policy.abstention],b) and response_ok(b,status) end
    for _,r in ipairs(rules) do
        if matches(defs[r.response],b) then matched = true; rule = r; return response_ok(b,status) end
    end
--]]
-- END CODELIST_V2
    return false
end)
if probing and (not ok or not valid) then return waiting() end
-- BEGIN CODELIST_V2
if not ok or not valid then
    if oversized then return invalid_transport() end
    if role == 'mcp' and (get or kind == 'readSummary' and matched or summary_ordinal ~= nil) then
        local reason = get and (route.uri:match('source$') and 'Sorgente o prove dei lettori incoerenti.'
            or 'Profilo o decisioni sulle colonne incoerenti.') or 'Riepilogo della pratica non conforme.'
        ctx.ouf_response_invalid = true
        return reply(502,canonical({code='CODELIST_RESPONSE_INVALID',reason=reason,summaryOrdinal=summary_ordinal}))
    end
    if not matched and not abstain and malformed_status ~= 502 then return invalid_transport() end
    local failure = matched and not invalid_summary and invalid_status or malformed_status
    if failure == 502 then
        ctx.ouf_response_invalid = true
        return reply(502,canonical({code='CODELIST_RESPONSE_INVALID',summaryOrdinal=summary_ordinal}))
    end
    return reply(failure)
end
--[[ LEGACY
if not ok or not valid then
    if role == 'mcp' and (get or kind == 'readSummary') then
        local reason = get and (route.uri:match('source$') and 'Sorgente o prove dei lettori incoerenti.'
            or 'Profilo o decisioni sulle colonne incoerenti.') or 'Riepilogo della pratica non conforme.'
        return reply(502,canonical({code='CODELIST_RESPONSE_INVALID',reason=reason}))
    end
    if not matched and not abstain then return invalid_transport() end
    return reply(abstain and 422 or 409)
end
--]]
-- END CODELIST_V2
return reply(status,body)
