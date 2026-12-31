-- Project only a recognized definitive refusal for this operation. Never echo diagnostics.
local function discovery_error(update, status, doc)
    if not update or not doc or doc.status ~= 'REJECTED' or doc.retryable ~= false then return end
    local expected = {SEM_DISCOVERY_ARGUMENTS_INVALID=400, MEANING_ORIGIN_DENIED=403, DISCOVERY_CARD_STALE=409,
        MEANING_METADATA_STALE=409, DISCOVERY_SELECTION_CONFLICT=409, IDEMPOTENCY_KEY_REUSE=409,
        ASSESS_RECEIPT_EXPIRED=409, DISCOVERY_RELEASE_CHANGED=409, DISCOVERY_OFFER_INVALID=422}
    if expected[doc.code] ~= status or doc.operationId and doc.operationId ~= update.operationId then return end
    return canonical({status='REJECTED', code=doc.code, retryable=false, operationId=doc.operationId})
end

-- The owner resolves the PROPOSE hash to the journal. UNKNOWN never confirms a write.
local function discovery_receipt(args, doc, lookup)
    if doc.contract ~= 'ouf.csv.discovery-update.v1' or doc.commandKey ~= args.commandKey then return false end
    if lookup then
        return args.operation == 'PROPOSE' and (doc.state == 'RECORDED'
            or doc.state == 'UNKNOWN' and doc.requestHash == args.requestHash)
    end
    local update = args.discoveryUpdate
    return update and doc.state == 'RECORDED' and doc.operationId == update.operationId
        and doc.revision == update.revision and doc.sequence == update.sequence
        and doc.practiceVersion == args.expectedVersion
        and (doc.offerId ~= nil) == (update.state == 'CANDIDATE_AVAILABLE')
end
