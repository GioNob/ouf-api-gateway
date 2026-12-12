-- Access follows OIDC and schema validation. Sign only the screened original bytes.
local headers, err = ngx.req.get_headers(0)
if err or type(headers.authorization) ~= 'string' then return fail(400) end
local claims = jwt_claims()
if type(claims) ~= 'table' or (claims.azp and claims.client_id and claims.azp ~= claims.client_id) then
    return fail(403)
end
if not ctx.ouf_source_api_body then return fail(503) end
ngx.req.set_body_data(ctx.ouf_source_api_body)
