-- The signing hook has already admitted exactly this envelope and set the receipt.
local route = ctx.matched_route.value
local answer = '__ANSWER__'
local create = answer == 'opened'
if not create and not ctx.ouf_csv then return end
local envelope = ctx.ouf_source_api_envelope
local args = envelope.Arguments
local limit = math.min(envelope.MaxResultBytes, 2097152)
__MEANING_TARGETS__
-- BEGIN DELIVERY
__DISCOVERY_RECEIPT__
-- END DELIVERY
local function valid(raw)
    local doc = document(raw)
    if not doc or not matches(defs[answer],doc) or not valid_targets(doc) then return false end
-- BEGIN DELIVERY
    if args.discoveryUpdate or doc.contract == 'ouf.csv.discovery-update.v1' then
        return discovery_receipt(args,doc,answer == 'reconcile')
    end
-- END DELIVERY
    if answer == 'proposed' and (args.targetStop or doc.targetStop) then
        return doc.requestId == args.commandKey and doc.targetStop == args.targetStop
    end
    if doc.resume then
        local ref = doc.resume.arguments
        if doc.onboardingVersionId ~= doc.practiceRef or ref.onboardingVersionId ~= doc.practiceRef
            or ref.sourceId ~= doc.sourceId or doc.status ~= 'UNKNOWN' and not equal(doc.next,doc.resume)
            or doc.receiptRef and doc.verifiedReceiptRef and doc.receiptRef ~= doc.verifiedReceiptRef then return false end
    end
    if create then
        local d = args.destination
        return doc.state ~= 'CURRENT' or d and d.mode == 'REPLACE'
            and doc.practiceRef == d.basePracticeRef and doc.publicationRef == d.basePublicationRef
    end
    if answer == 'reconcile' then
        return doc.requestHash == args.requestHash and (not args.practiceRef or doc.practiceRef == args.practiceRef)
    end
    if doc.practiceRef ~= args.practiceRef then return false end
    if answer == 'proposed' then
        return doc.version == args.expectedVersion + (doc.state == 'VERIFYING' and 1 or 2)
            and (not doc.resume or doc.sourceId == args.basis.source.sourceId and doc.profileHash == hash(args.basis.source))
    end
    local model = doc.model
    return doc.analysisId == args.batchId and (not model or model.analysisId == args.analysisId
        and model.revision == doc.revision and model.result.status == doc.state
        and model.result.binding.profileHash == doc.profileHash and model.result.binding.basisHash == doc.basisHash)
end
local headers = ngx.req.get_headers(0)
local request = {method='POST', path=route.plugins['proxy-rewrite'].uri, body=ctx.ouf_source_api_body,
    headers={Accept='application/json', ['Content-Type']='application/json',
        ['X-OUF-Source-Api-Receipt']=headers['x-ouf-source-api-receipt'],
        ['X-OUF-Managed-File-Receipt']=headers['x-ouf-managed-file-receipt']}}
if answer == 'proposed' and args.targetStop then request.headers['Idempotency-Key'] = envelope.IdempotencyKey end
-- BEGIN DELIVERY
if answer == 'proposed' and args.discoveryUpdate then request.headers['Idempotency-Key'] = envelope.IdempotencyKey end
-- END DELIVERY
__CSV_OWNER_CALL__
