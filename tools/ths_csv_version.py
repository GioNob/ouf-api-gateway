"""Browser-only D-245 §1 selectors. Onboarding owns authority, revisions and replay."""
from tools.d245_contract import COUNTER, HASH, ID, ORDINAL, POSITIVE, REVISION, array, closed, guard
from tools.ths_queries import UUID, get_query_guard

EMPTY = ID['not']['const']
PATH_ID = '(?!' + EMPTY + ')' + ID['pattern'][1:-1]
COMMAND = """ngx.var.request_method == 'POST' and (
        ngx.var.uri:match('^/trusted%-human/onboarding/api/[^/]+/csv%-version/')
        or ngx.var.uri:match('^/trusted%-human/onboarding/api/destinations/[^/]+/choose$'))"""

# Preserve legacy challenge links, including batches. Spring decodes parameter
# names, so an escaped key must not bypass the closed view selectors.
NAVIGATION = """
    if method == 'GET' and path == 'onboarding/' and query then
        local version = false
        for key in ('&'..query):gmatch('&([^&=]*)') do
            if key:find('%%') then return ngx.exit(400) end
            if key == 'view' or key == 'revision' or key == 'selectionRef' then version = true end
        end
        if version then
            local q = query:gsub('&__ths_login$', '')
            local selection = q:match('^view=destinations&selectionRef=__ID__$')
            if selection and selection ~= '__EMPTY__' then return end
            local view, id, revision = q:match('^view=([a-z%-]+)&practice=__ID__&revision=([1-9]%d*)$')
            if (view == 'rename' or view == 'csv-version') and id ~= '__EMPTY__'
                and #revision <= 10 and tonumber(revision) <= 2147483647 then return end
            return ngx.exit(400)
        end
    end
""".replace('__ID__', '(' + UUID + ')').replace('__EMPTY__', EMPTY)

API = """
    local selection = path:match('^onboarding/api/destinations/(__ID__)')
    local practice = path:match('^onboarding/api/([^/]+)/csv%-version/')
    if selection or practice then
        if (selection or practice) == '__EMPTY__' then return ngx.exit(404) end
__SESSION__        if method == 'GET' then
""".replace('__EMPTY__', EMPTY).replace('__ID__', UUID) + get_query_guard('onboarding', 'api/destinations/{selectionRef}') + """
        end
        return plain()
    end
"""


def commands():
    choice = dict(expectedVersion=POSITIVE, commandKey=ID)
    check = guard('screen_csv_version.lua',
                  choose={'oneOf': [closed(**choice, mode={'const': 'NEW'}, optionId={'type': 'null'}),
                                    closed(**choice, mode={'const': 'REPLACE'}, optionId=ID)]},
                  lookup=closed(revision=REVISION),
                  differences=closed(revision=REVISION, comparisonHash=HASH,
                                     offset=dict(REVISION, minimum=0), limit=dict(POSITIVE, maximum=100)),
                  renew=closed(revision=REVISION, version=COUNTER, decisionRef=ID, reason=True,
                               attempts=True, seconds=True),
                  budget=closed(reason={'enum': ['RETRY_AFTER_SERVICE_RECOVERY', 'RETRY_AFTER_CAPACITY_RECOVERY',
                                                'RETRY_AFTER_CONFIGURATION_RECOVERY', 'RETRY_RECONCILIATION']},
                                attempts=dict(POSITIVE, maximum=128), seconds=dict(POSITIVE, maximum=86400)),
                  rename=closed(revision=REVISION, configurationHash=HASH, commandKey=ID,
                                pairs=array(closed(fromOrdinal=ORDINAL, toOrdinal=ORDINAL), 512, 1)))
    return """return function(conf, ctx)
    if not (""" + COMMAND + """) then return end
    local check = """ + check.removeprefix('return ') + """
    return check(conf, ctx)
end"""
