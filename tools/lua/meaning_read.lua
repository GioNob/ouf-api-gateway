local e = ctx.ouf_source_api_envelope
-- BEGIN DISCOVERY_V2
if not ctx.ouf_csv or e.Arguments.view ~= 'MEANING_METADATA_V2' then return end
--[[ LEGACY
if not ctx.ouf_csv or e.Arguments.view ~= 'MEANING_METADATA_V1' then return end
--]]
-- END DISCOVERY_V2
local route = ctx.matched_route.value
local wait_reason, denied_reason = 'MEANING_VERIFICATION_UNAVAILABLE', 'MEANING_ORIGIN_DENIED'
__CALL__
__METADATA__
local capture = {}
local raw_body = ctx.ouf_source_api_body
local original = document(raw_body,capture)
local args = original and original.Arguments
if not capture.last or not matches(defs.selector,args)
    or digest(raw_body:sub(capture.first,capture.last)) ~= e.RequestHash then
    return reject(400, 'SEM_DISCOVERY_ARGUMENTS_INVALID')
end
local headers = ngx.req.get_headers(0)
local receipt = headers['x-ouf-source-api-receipt']
local payload = receipt and receipt:match('^([%w_-]+)%.')
local raw = payload and ngx.decode_base64((payload:gsub('-', '+'):gsub('_', '/')) .. string.rep('=', (4-#payload%4)%4))
local signed = raw and document(raw)
if not signed or not signed.exp or #receipt > 16384 then return reject(403, denied_reason) end
local request = {method='POST', path=route.uri, body=ctx.ouf_source_api_body,
    headers={Accept='application/json', ['Content-Type']='application/json', ['X-OUF-Source-Api-Receipt']=receipt}}
local result = call(route.upstream.nodes[1], route.upstream.timeout, request, signed.exp, math.min(65536,e.MaxResultBytes))
if result.status == 409 then return reject(409,'MEANING_METADATA_STALE') end
if result.status == 422 then return reject(422,'UNSAFE_MEANING_TERMS') end
local doc = result.doc
if result.status == 200 and doc and (matches(defs.localOnly,doc)
    or verified_metadata(doc,args,e.Identity.TenantID) and equal(doc.unitProfileRef,args.unitProfileRef)) then
    return finish(200,result.raw)
end
return reject(403,denied_reason)
