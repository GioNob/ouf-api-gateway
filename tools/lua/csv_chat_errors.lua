-- CodelistChatProjection.error and RowCsvReaderProofs.ERRORS (133c9e48).
local public_codes = {
    ROW_STALE_VERSION=true, ONB_COMMAND_KEY_CONFLICT=true, SERVICE_CREDENTIAL_REJECTED=true, INVALID_TOKEN=true,
    ACCESS_POLICY_REQUIRED=true, CHANGE_NOT_REQUESTED=true, CODELIST_ABSTAIN=true, CODELIST_CODES=true,
    CODELIST_COVERAGE=true, CODELIST_DECISION_REQUIRED=true, CODELIST_PERIOD=true, CODELIST_PIN=true,
    CODELIST_REVERIFY_REQUIRED=true, CSV_ACCESS_LABEL_UNSUPPORTED=true, CSV_ALL_ROWS_QUARANTINED=true, CSV_BASE_CHANGED=true,
    CSV_CONCEPT_REQUIRES_MAP_OR_LIST=true, CSV_CONFLICT=true, CSV_CONSTRUCTOR=true, CSV_CONSTRUCTOR_INPUTS=true,
    CSV_FILE_CHANGED=true, CSV_IDENTITY_READER_FORBIDDEN=true, CSV_KEY_CHANGE=true, CSV_LOCAL_KEY_INVALID=true,
    CSV_LOCAL_KEY_USAGE=true, CSV_NATIVE_PROPERTY=true, CSV_NATIVE_READER=true, CSV_POINT_REQUIRES_LAT_LON=true,
    CSV_READER_BINDING_MISMATCH=true, CSV_READER_LEADING_ZERO=true, CSV_READER_LIMIT=true, CSV_READER_PROOF_INVALID=true,
    CSV_READER_PROOF_MISMATCH=true, CSV_RECORD_PROPERTY_REQUIRED=true, CSV_RENAME=true, CSV_REQUEST_SHAPE_REJECTED=true,
    CSV_ROW_NUMBER_MIXED=true, CSV_ROW_NUMBER_USAGE=true, CSV_SERVICE_WAIT=true, CSV_TYPED_NOT_NEGOTIATED=true,
    CSV_VOCABULARY_UNVERIFIED=true, DECIMAL_CONSTRAINT=true, DUPLICATE_DEFAULT=true, EXCLUDED_CONDITION=true,
    EXCLUDED_DEPENDENCY=true, GROUP_CONDITION=true, GROUP_MISSING=true, GROUP_OVERLAP=true,
    GROUP_REASON=true, IDEMPOTENCY_KEY_REUSE=true, IDENTICAL_ROWS=true, INPUT_DEPENDENCY=true,
    JOIN_TYPE=true, KEY_INCOMPLETE=true, KEY_SCOPE=true, KEY_UNIQUENESS_OR_MINIMALITY=true,
    LEAF_COVERAGE=true, LIST_DEPENDENCY=true, LIST_TARGET=true, LIST_TYPE=true,
    NODE_CYCLE=true, NODE_KEY=true, NODE_PORTION=true, NODE_SCOPE=true,
    NO_RECORD_GROUP=true, ONB_BAD_REQUEST=true, ONB_CONFIGURATION_WAIT=true, ONB_DEPENDENCY_FAILURE=true,
    ONB_DISTINCT_VALUES_CURSOR_INVALID=true, ONB_FILE_ASSET_NOT_FOUND=true, ONB_FILE_FIELD_DECISION_INVALID=true, ONB_FILE_LIMIT_EXCEEDED=true,
    ONB_FILE_MEDIA_TYPE_MISMATCH=true, ONB_FILE_MEDIA_TYPE_UNSUPPORTED=true, ONB_FILE_OWNER_SCOPE_UNPROVEN=true, ONB_FILE_PROFILE_NOT_FOUND=true,
    ONB_GOVERNED_IDENTITY_INVALID=true, ONB_HEADER_NOT_CONFIRMED=true, ONB_MANAGED_EXECUTION_PROPOSAL_INVALID=true, ONB_MANAGED_FILE_RECEIPT_INVALID=true,
    ONB_PERSISTENCE_FAILURE=true, ONB_PROFILE_PAGE_FORMAT_UNSUPPORTED=true, ONB_PROFILE_PAGE_INVALID=true, ONB_PROFILE_UNIT_NOT_FOUND=true,
    ONB_READ_OPTIONS_UNSUPPORTED=true, ONB_REQUEST_FAILED=true, ONB_REVIEW_ARGUMENTS_INVALID=true, ONB_REVIEW_INTERNAL_ERROR=true,
    ONB_UNIT_ALREADY_BOUND=true, ONB_UNIT_ASSET_ALREADY_BOUND=true, ONB_UNIT_FORMAT_UNSUPPORTED=true, ONB_UNIT_PROFILE_CHANGED=true,
    ONB_UNIT_PROFILE_OUTDATED=true, ONB_UNIT_REJECTED=true, ONB_UNIT_SCHEMA_CHANGED=true, ONB_UNIT_SELECTION_CHANGED=true,
    PAIR_FIELD=true, PREVIOUS_BASIS=true, RECHECK_COLLISIONS=true, RECHECK_DEPENDENCIES=true,
    RECORD_GROUP_REF=true, RECORD_KEY=true, ROOT_SHADOW=true, ROW_ARGUMENTS=true,
    ROW_AUTHORITY_REQUIRED=true, ROW_DATASET=true, ROW_DENIED=true, ROW_EXECUTION_PINS=true,
    ROW_ID=true, ROW_INVALID=true, ROW_LEAF=true, ROW_PENDING_BASIS=true,
    ROW_PIN_PENDING=true, ROW_REFUSED=true, ROW_SIZE=true, ROW_STALE=true,
    SEM_ASSESS_BINDING_STALE=true, SEM_TERM_NOT_IN_RELEASE=true, TRANSFORM_TYPE=true, UDP_STORE_FULL=true,
    UNKNOWN_CHANGE=true, UNKNOWN_PARENT=true, VALUE_EVIDENCE_MISSING=true,
}

-- RowCsvPractice.readerInstruction. Never forward a free-form owner message.
local reader_reason = {
    CSV_READER_PROOF_INVALID='Le prove di lettura non hanno il formato o i conteggi previsti. Verifica la versione del contratto.',
    CSV_READER_PROOF_MISMATCH='Il profilo della tabella o le prove di lettura non corrispondono alla pratica. Rileggi la pratica e verifica le colonne.',
    CSV_READER_BINDING_MISMATCH='La lettura proposta non corrisponde alla colonna, al tipo o alla copertura verificata. Ricontrolla la proposta.',
    CSV_IDENTITY_READER_FORBIDDEN='La colonna che identifica le righe deve conservare il testo originale.',
    CSV_READER_LEADING_ZERO='La lettura come numero eliminerebbe gli zeri iniziali. Conserva il testo.',
    CSV_READER_LIMIT='La tabella o i numeri superano i limiti della lettura proposta.',
    CSV_TYPED_NOT_NEGOTIATED='La lettura richiesta non è abilitata per questa pratica. Verifica la versione del contratto.',
}

-- resty.http removes chunk framing. Require EOF without an error, even
-- after a complete JSON value, and never trust conflicting framing.
local function error_body(limit)
    local length, transfer = h['Content-Length'], h['Transfer-Encoding']
    if not response.body_reader or h['Content-Encoding'] then return end
    if length ~= nil then
        if transfer or type(length) ~= 'string' or not length:match('^[1-9]%d*$')
            or tonumber(length) > limit then return end
        length = tonumber(length)
    elseif type(transfer) ~= 'string' or transfer:lower() ~= 'chunked' then return end
    local parts, size = {}, 0
    local maximum = length or limit
    while size <= maximum do
        local part, err = response.body_reader(math.min(16384, maximum + 1 - size))
        if err then return end
        if not part or #part == 0 then
            if not length or length == size then return table.concat(parts) end
            return
        end
        size = size + #part
        parts[#parts+1] = part
    end
end

-- ManagedMcpErrorObservation adds these three members together. Older owners
-- omit the group. A partial group or a different observation is not evidence.
local function owner_error(raw)
    local b = raw and document(raw)
    if not b then return end
    if b.workflowState ~= nil or b.reasonCode ~= nil or b.allowedActions ~= nil then
        if b.workflowState ~= 'ERROR' or b.reasonCode ~= 'OWNER_ERROR' or not array(b.allowedActions)
            or #b.allowedActions ~= 1 or b.allowedActions[1] ~= 'NONE' then return end
        b.workflowState, b.reasonCode, b.allowedActions = nil, nil, nil
    end
    return b
end

local function denied_by_owner(b)
    return b and (b.code == 'ROW_DENIED' or b.code == 'ROW_AUTHORITY_REQUIRED'
        or b.code == 'ACCESS_POLICY_REQUIRED')
end

local function practice_page(link, path, practice)
    local host = route.labels['ouf-ths-host']
    if type(link) ~= 'string' or not practice or not host then return false end
    local origin, page = 'https://' .. host, path .. '?practice=' .. practice
    local port = link:sub(#origin+1,-#page-1)
    return (port == '' or port:match('^:[1-9]%d*$') and #port <= 6 and tonumber(port:sub(2)) <= 65535)
        and link == origin .. port .. page
end

local function returned_rows(b, args, room)
    if not args or not args.basis or not defs.returnedRows or not matches(defs.returnedRows,b) then return end
    local ref, step = b.resume.arguments, b.next
    local src = args.basis.source
    if b.practiceRef ~= args.practiceRef or b.onboardingVersionId ~= b.practiceRef
        or ref.onboardingVersionId ~= b.practiceRef or ref.sourceId ~= b.sourceId
        or b.sourceId ~= src.sourceId or b.profileHash ~= hash(src) or b.version ~= args.expectedVersion
        or b.revision ~= args.basis.revision - 1 or step.reasonCode ~= b.code then return end
    if b.code == 'CSV_ALL_ROWS_QUARANTINED' then
        if step.actor ~= 'HUMAN_THS' or b.rowOutcome.status ~= 'ALL' or #b.rowOutcome.reasons == 0
            or not practice_page(b.reviewUrl,'/trusted-human/onboarding/',b.practiceRef) then return end
        step.userMessage = 'Controlla nella scheda THS le righe in quarantena.'
    else
        if step.actor ~= 'AGENT' or b.reviewUrl then return end
        step.userMessage = 'Chiedi quale chiave identifica la riga e ripresenta la proposta dopo la scelta.'
    end
    local answer = canonical(b)
    if #answer <= room then return answer end
end
