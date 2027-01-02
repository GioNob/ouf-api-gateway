"""Shared limits for the two published-data hops."""

CAPABILITY = 'urban.object.search'
SURFACE = 'TRUSTED_HUMAN_PUBLISHED_DATA'
REQUEST_BYTES = 65536

# Headers have already gone out at body_filter time. Never forward a prefix
# of an oversized response, even with chunked transfer or no Content-Length.
FILTER = """
return function(conf, ctx)
    local data, eof = ngx.arg[1] or "", ngx.arg[2]
    ngx.arg[1] = nil
    local size = (ctx.published_size or 0) + #data
    if size > 4194304 then
        ctx.published_chunks = nil
        ngx.arg[2] = true
        return
    end
    ctx.published_size = size
    local chunks = ctx.published_chunks or {}
    ctx.published_chunks = chunks
    if #data > 0 then chunks[#chunks + 1] = data end
    if eof then
        ngx.arg[1] = table.concat(chunks)
        ctx.published_chunks = nil
    end
end
"""


def protect(route, hook, request_bytes):
    plugins = route['plugins']
    plugins['client-control'] = {'max_body_size': request_bytes}
    plugins[hook] = {'phase': 'body_filter', 'functions': [FILTER]}
    plugins['response-rewrite'] = {'headers': {
        'remove': ['Content-Length', 'ETag', 'Last-Modified'],
        'set': {'Cache-Control': 'no-store'},
    }}
    route['labels'].update({'ouf-capability': CAPABILITY, 'ouf-surface': SURFACE})
    return route
