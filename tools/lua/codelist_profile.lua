local envelope = ctx.ouf_row_document
local candidate = envelope.candidate or envelope
local negotiated = (candidate.evidence or envelope).extensions
-- BEGIN CODELIST_V3
local profile = type(negotiated) == 'table' and negotiated[1]
defs = defs[profile == 'ouf.codelist.v3' and 3 or profile == 'ouf.codelist.v2' and 2 or 1]
--[[ LEGACY
defs = defs[type(negotiated) == 'table' and negotiated[1] == 'ouf.codelist.v2' and 2 or 1]
--]]
-- END CODELIST_V3
