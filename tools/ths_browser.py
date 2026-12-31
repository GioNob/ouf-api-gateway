"""Closed browser methods and query shapes behind the shared APISIX prefixes."""
from tools.ths_queries import UUID, get_query_guard


# Paths are Lua patterns relative to /trusted-human/. Keep navigation (including
# the session's __ths_login suffix) separate from API and form parameters.
SESSION = """return function()
    for k,_ in pairs(ngx.req.get_headers(0)) do
        local n=k:lower()
        if n:sub(1,6)=='x-ouf-' or n=='authorization' then ngx.req.clear_header(k) end
    end
    -- Exact published-data and codelist selectors have their own read guards.
    if ngx.var.uri:match('^/trusted%-human/published%-data/') or ngx.var.uri:match('^/trusted%-human/codelist%-doubts/') then
        if ngx.var.request_method == 'POST' and ngx.var.request_uri ~= ngx.var.uri then return ngx.exit(400) end
        return
    end
    local method, uri, raw = ngx.var.request_method, ngx.var.uri, ngx.var.request_uri
    local path = uri:match('^/trusted%-human/(.+)$')
    if not path then return ngx.exit(404) end
    local query = raw:match('^[^?]+%?(.*)$')
    if raw:match('^[^?]+') ~= uri then return ngx.exit(400) end
    if query and query:gsub('%%%x%x', ''):find('%%') then return ngx.exit(400) end
    local function matches(pattern)
        return query and query:match('^' .. pattern .. '$')
    end
    local function plain()
        if query then return ngx.exit(400) end
    end
"""
QUERIES = """
    local value = '[%w._~-]+'
    if path == 'managed-files/session' then
""" + get_query_guard('managed-files', 'session') + """    end
    if path == 'managed-files/upload' then
        if not query or matches('handoff='..value) or matches('assetId='..value..'&profileId='..value)
            or matches('handoff='..value..'&abandon=1&version=%d+')
            or matches('receipt='..value..'&abandon=1&version=%d+') then return end
        for _, preview in ipairs({'preview=1', 'preview=1&handoff='..value}) do
            if matches(preview) or matches(preview..'&sheet=%d+')
                or matches(preview..'&sheet=%d+&header=%d+') then return end
        end
        return ngx.exit(400)
    end
    if path == 'managed-files/rejection' then
        if not matches('handoff='..value) then return ngx.exit(400) end
        return
    end
    if path == 'managed-files/expiry/api/preview' then
        if not matches('days=%d+') then return ngx.exit(400) end
        return
    end
"""

SESSION_HEADERS = """        local h = ngx.req.get_headers(0)
        local cookie, csrf = h.cookie or h.Cookie, h['x-csrf-token'] or h['X-CSRF-TOKEN']
        if type(cookie) ~= 'string' or cookie == '' then return ngx.exit(401) end
        if method == 'POST' and (type(csrf) ~= 'string' or csrf == '') then
            return ngx.exit(403)
        end
"""
SESSION_API = """
    if path:match('^onboarding/recoveries/api/') or path:match('^onboarding/api/[^/]+/term%-plan') then
""" + SESSION_HEADERS + """        if method == 'GET' and path == 'onboarding/recoveries/api/materialization' then
""" + get_query_guard('recoveries', 'api/materialization') + """        end
        return plain()
    end
"""

CSV = """
    if method == 'GET' and path:match('^onboarding/api/[^/]+/values$') then
""" + get_query_guard('onboarding', 'api/{challengeId}/values') + """    end
    if method == 'GET' and path:match('^onboarding/api/[^/]+/rows$') then
""" + get_query_guard('onboarding', 'api/{challengeId}/rows') + """    end
    if method == 'GET' and path:match('^onboarding/api/practices/[^/]+/rows$') then
""" + get_query_guard('onboarding', 'api/practices/{practiceId}/rows') + """    end
"""

TABLE = """
    if method == 'POST' and path:match('^table%-review/api/') then
        local limit = path:match('/semantic/decision$') and 61440 or 32768
        local length = tonumber(ngx.var.content_length)
        if (length and length > limit) or (ngx.var.http_transfer_encoding
            and not require('apisix.core').request.get_body(limit)) then return ngx.exit(413) end
    end
    if method == 'GET' and path:match('^table%-review/api/[^/]+$') then
""" + get_query_guard('table-review', 'api/{id}') + """    end
"""


def session_paths(*, source=False, rows=False, csv=False, meanings=False, table=False, certificates=False,
                  recoveries=True, references=False, csv_version=False, csv_external_discovery_v2=False):
    """Compile only enabled actions. The picker also supplies the templates for sibling pages."""
    pages = ['managed-files/', 'managed-files/expiry/', 'managed-files/recovery/',
             'ingestion-run-recovery/', 'resolution/', 'onboarding/', 'semantic/']
    read = ['managed-files/session', 'managed-files/expiry/api/preview', 'managed-files/expiry/api/term', 'resolution/api/package',
            'managed-files/recovery/api/:id/:id', 'managed-files/recovery/api/:id/:id/ownership',
            'ingestion-run-recovery/api/:id/:id', 'onboarding/api/:id', 'semantic/api/:id']
    write = ['managed-files/upload', 'managed-files/rejection', 'managed-files/expiry/api/term', 'resolution/api/package/confirm']
    assets = ['managed-files/picker.js', 'managed-files/expiry/expiry.js', 'managed-files/expiry/expiry.css']
    for root in ('managed-files/recovery/', 'ingestion-run-recovery/'):
        assets.extend([root + 'recovery.js', root + 'recovery.css'])
    for prefix, actions in (
        ('managed-files/recovery/api/:id/:id/', 'resume budget cancel ownership'),
        ('ingestion-run-recovery/api/:id/:id/', 'resume abort'),
        ('semantic/api/:id/', 'decision publish'),
        ('onboarding/api/:id/', 'confirm reject changes activate resume budget'),
    ):
        write.extend(prefix + action for action in actions.split())
    reviews = ['resolution/', 'semantic/', 'onboarding/']
    if recoveries:
        root = 'onboarding/recoveries/'
        pages.append(root)
        assets.extend([root + 'recoveries.js', root + 'recoveries.css'])
        for kind in ('quarantine', 'discovery', 'materialization', 'mandates'):
            read.append(root + 'api/' + kind)
            write.append(root + 'api/' + kind + '/:id')
        read.extend([root + 'api/materialization/:id', root + 'api/reminders'])
    if source:
        root = 'onboarding/source-api/'
        pages.extend(root + name for name in ('notices', 'credential', 'credential/:id', 'time-zero/:id', 'review/:id'))
        assets.append(root + 'form.js')
        write.extend(root + name for name in ('notices/:id/review', 'api/credential/:id',
                                               'api/credential/:id/reconcile', 'api/time-zero/:id'))
    if rows or csv:
        form = 'onboarding/source-api/row-model/:id/:id'
        pages.append(form)
        write.append(form)
    if csv:
        pages.append('onboarding/row-model/:id/lots/:id')
        read.append('onboarding/api/:id/values')
        plan = 'onboarding/api/:id/term-plan'
        read.append(plan)
        write.extend([plan, plan + '/advance', plan + '/decision'])
        for path in ('onboarding/api/:id/rows', 'onboarding/api/practices/:id/rows'):
            read.extend([path, path + '/list'])
            write.append(path)
        write.extend(['onboarding/api/:id/access', 'onboarding/api/:id/continue-visible'])
    if csv_version:
        read.append('onboarding/api/destinations/:uuid')
        write.append('onboarding/api/destinations/:uuid/choose')
        write.extend('onboarding/api/:uuid/csv-version/' + action
                     for action in ('lookup', 'differences', 'renew', 'rename'))
    if meanings:
        write.append('onboarding/api/:id/meanings')
    if csv_external_discovery_v2:
        feed = 'onboarding/api/:uuid/discovery'
        read.append(feed)
        write.extend([feed + '-meaning', feed + '-decision'])
    if certificates:
        root = 'onboarding/certificate-settings/'
        pages.append(root)
        assets.extend([root + 'settings.js', root + 'settings.css'])
        read.append(root + 'api/settings')
        write.extend([root + 'api/settings', root + 'api/preview'])
    if table:
        reviews.append('table-review/')
        pages.append('table-review/')
        read.extend(['table-review/api/:id', 'table-review/api/:id/semantic'])
        write.extend('table-review/api/:id/' + name for name in ('patch', 'submit', 'confirm', 'semantic/decision'))
    if references:
        pages.append('onboarding/references/')
        assets.append('onboarding/references/review.js')
        root = 'onboarding/api/:uuid/references'
        read.append(root)
        write.extend([root + '/prepare', root + '/preview', root + '/decide'])
    for root in reviews:
        assets.extend([root + 'review.js', root + 'review.css'])

    return pages, read + assets, write


def onboarding_selector(**profile):
    # Filter disabled subtrees during APISIX selection, before any body hooks.
    uuid = '[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}'

    def selector(path):
        if ':uuid' in path:
            from tools.ths_csv_version import PATH_ID
            return path.replace(':uuid', PATH_ID)
        strict = path.startswith('onboarding/recoveries/')
        return path.replace('.', r'\.').replace(':id', uuid if strict else '[^/]+')

    paths = {selector(path)
             for group in session_paths(**profile) for path in group
             if path.startswith(('onboarding/', 'table-review/'))}
    return [['uri', '~~', '^/trusted-human/(?:' + '|'.join(sorted(paths)) + ')$']]


def session_guard(**profile):
    def choices(paths):
        def pattern(path):
            return path.replace('-', '%-').replace('.', '%.').replace(':id', '[^/]+').replace(':uuid', UUID)
        return ' or\n        '.join(f"path:match('^{pattern(path)}$')" for path in paths)

    pages, read, write = session_paths(**profile)
    recoveries = profile.get('recoveries', True)
    navigation = """
    if path == 'onboarding/recoveries/' and query and query ~= '__ths_login' then return ngx.exit(400) end
""" if recoveries else ''
    rules = f'''    if method == 'GET' then
        if {choices(pages)} then return end
        if not ({choices(read)}) then return ngx.exit(404) end
    elseif method ~= 'POST' or not ({choices(write)}) then return ngx.exit(404) end'''
    version_api = ''
    if profile.get('csv_version'):
        from tools.ths_csv_version import API, NAVIGATION
        navigation += NAVIGATION
        version_api = API.replace('__SESSION__', SESSION_HEADERS)
    if profile.get('csv_external_discovery_v2'):
        version_api += """
    local challenge = path:match('^onboarding/api/([^/]+)/discovery')
    if challenge then
        if challenge == '00000000-0000-0000-0000-000000000000' then return ngx.exit(404) end
""" + SESSION_HEADERS + """        if method == 'GET' then
            if ngx.var.http_transfer_encoding or (ngx.var.content_length and ngx.var.content_length ~= '0') then
                return ngx.exit(400)
            end
""" + get_query_guard('onboarding', 'api/{challengeId}/discovery') + """        end
        return plain()
    end
"""
    if profile.get('references'):
        navigation += """
    local practice = path:match('^onboarding/api/([^/]+)/references')
    local home = path == 'onboarding/references/'
    if home and query and query ~= '__ths_login' then
        local q = query:gsub('&__ths_login$', '')
        practice = q:match('^practice=(""" + UUID + """)$')
        if not practice then return ngx.exit(400) end
    end
    if practice or home or path == 'onboarding/references/review.js' then
        if practice == '00000000-0000-0000-0000-000000000000' then return ngx.exit(400) end
""" + SESSION_HEADERS + """        if method == 'GET' and path:match('/references$') then
            if ngx.var.http_transfer_encoding or (ngx.var.content_length and ngx.var.content_length ~= '0') then
                return ngx.exit(400)
            end
""" + get_query_guard('onboarding', 'api/{practiceRef}/references') + """        end
    end
"""
    return (SESSION + navigation + rules + QUERIES + version_api
            + (SESSION_API if recoveries or profile.get('csv') else '')
            + (CSV if profile.get('csv') else '')
            + (TABLE if profile.get('table') else '') + '    return plain()\nend')
