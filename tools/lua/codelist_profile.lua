local envelope = ctx.ouf_row_document
local candidate = envelope.candidate or envelope
local negotiated = (candidate.evidence or envelope).extensions
defs = defs[type(negotiated) == 'table' and negotiated[1] == 'ouf.codelist.v2' and 2 or 1]
