"""F5a browser/session routes and HUMAN bearer APIs owned by Onboarding."""
import copy

from tools.ths_queries import get_query_guard
from tools.published_data import protect
from tools.ths_browser import onboarding_selector, session_guard
from tools.release_family_ths_owner_api import recovery_filter

from tools.apply_installation_projection import THS_CLIENT_FIELD, ProjectionError, require_ths_client_id
from tools.materialize_managed_file_ths import materialize as picker
from tools.materialize_trusted_human_authorization_runtime import materialize as authorization
from tools.materialize_trusted_human_onboarding_runtime import (
    ACCESS_PAGE_GUARD, ACCESS_PAGE_RESTORE, MaterializationError, enable_meanings, human_guard,
    materialize_route as approval,
)


PAGE_IDS = (
    'trusted-human-onboarding-review', 'trusted-human-semantic-review',
    'authorization-ths-login', 'authorization-ths-page', 'authorization-ths-api', 'authorization-ths-logout',
)
APPROVAL_IDS = ('trusted-human-onboarding-approvals-get', 'trusted-human-onboarding-approvals-post')
ADMIN_IDS = ('trusted-human-authorization-get', 'trusted-human-authorization-post')
ADMIN_IDS += ('trusted-human-authorization-put', 'trusted-human-authorization-delete')


def published_pages(template, *, open_data=False):
    page = copy.deepcopy(template)
    if (page.pop('uri') != '/trusted-human/onboarding/*' or 'proxy-rewrite' in page['plugins']
            or 'openid-connect' in page['plugins'] or page['upstream']['retries'] != 0):
        raise ValueError('unexpected Onboarding session boundary')
    prefix = '/trusted-human/published-data/'
    page.update(id='trusted-human-published-data', methods=['GET'], priority=0, status=1,
                uris=[prefix + suffix for suffix in (
                    '', 'review.js', 'review.css', 'api/rows', 'api/visibility', 'api/publications')])
    page['upstream']['timeout'] = {'connect': 3, 'send': 3, 'read': 30}
    commands = copy.deepcopy(page)
    commands.update(id='trusted-human-published-data-post', methods=['POST'],
                    uris=[prefix + suffix for suffix in (
                        'api/visibility', 'api/visibility/decide', 'api/visibility/confirm', 'api/visibility/seen',
                        'api/withdraw')])
    page['plugins']['serverless-pre-function']['functions'].append(
        "return function() if ngx.var.http_transfer_encoding or (ngx.var.content_length "
        "and ngx.var.content_length ~= '0') then return ngx.exit(413) end end")
    if open_data:
        api = prefix + 'api/open-data'
        for base, suffix, paths, limit in (
                (page, '', [api], 1024),
                (commands, '-post', [api + '/' + name for name in ('prepare', 'preview', 'decide', 'stop')], 262144)):
            route = copy.deepcopy(base)
            route.update(id='trusted-human-open-data' + suffix, uris=paths)
            route['labels']['ouf-surface'] = 'TRUSTED_HUMAN_OPEN_DATA'
            route['plugins']['client-control'] = {'max_body_size': limit}
            route['plugins']['serverless-pre-function']['functions'].append("""return function()
    local raw = ngx.var.request_uri
    if ngx.req.get_method() == 'GET' then
        local path, query = raw:match('^([^?]+)%?(.+)$')
        if path ~= ngx.var.uri or not (query:match('^practice=[%w._~-]+$')
            or query:match('^practice=[%w._~-]+&refresh=true$')) then return ngx.exit(400) end
    elseif raw ~= ngx.var.uri then return ngx.exit(400) end
end""")
            route['plugins']['response-rewrite'] = {'headers': {'set': {'Cache-Control': 'no-store'}}}
            yield route
    page['plugins']['serverless-pre-function']['functions'].insert(-1, """return function()
    local api = ngx.var.uri:match('^/trusted%-human/published%-data/api/(.+)$')
    if not api then return end
    local query = ngx.var.request_uri:match('^[^?]+%?(.*)$')
    if api == 'publications' and not query then return end
    if api == 'visibility' and query and query:match('^practice=[%w._~-]+$') then return end
    if api == 'rows' then
""" + get_query_guard('published-data', 'api/rows') + """    end
    return ngx.exit(400)
end""")
    yield protect(page, 'serverless-post-function', 1024)
    yield protect(commands, 'serverless-post-function', 262144)


def materialize(reviewed, runtime, bindings, secret_ref, *, csv=False, release_template=False,
                publishedData=False, csv_meaning_review=False, open_data=False, source=False,
                rows=False, table_review=False, certificate_settings=False, references=False, csv_version=False,
                csv_external_discovery_v2=False):
    if csv:
        # Keep the identifier in JSON data, never splice a site value into Lua.
        if release_template:
            ths_client = {'$installation': THS_CLIENT_FIELD}
        else:
            try:
                ths_client = require_ths_client_id(runtime['x-ouf-installation'].get('thsClientId'))
            except ProjectionError as exc:
                raise MaterializationError(str(exc)) from exc
    # The permission materializer supplies the login variant actually installed.
    for route_id in PAGE_IDS:
        route, = (row for row in reviewed['routes'] if row['id'] == route_id)
        if publishedData is True and route_id == 'trusted-human-onboarding-review':
            yield from published_pages(route, open_data=open_data)
        if route_id == 'trusted-human-onboarding-review':
            # Leave the original template intact for published data and source revisions.
            route = copy.deepcopy(route)
            if table_review:
                route['uris'] = [route.pop('uri'), '/trusted-human/table-review/*']
            hooks = route['plugins']['serverless-pre-function']['functions']
            profile = dict(source=source, rows=rows, csv=csv, csv_version=csv_version, meanings=csv_meaning_review,
                           table=table_review, certificates=certificate_settings, references=references,
                           csv_external_discovery_v2=csv_external_discovery_v2)
            route['vars'] = onboarding_selector(**profile)
            hooks[hooks.index(session_guard(recoveries=False))] = session_guard(**profile)
            if csv_version:
                from tools.ths_csv_version import commands
                hooks.append(commands())
            if csv_external_discovery_v2:
                from tools.csv_discovery import browser_commands
                hooks.append(browser_commands())
            if references:
                from tools.release_family_references import rule_commands
                hooks.append(rule_commands())
            route['plugins']['serverless-post-function'] = recovery_filter(browser=True)
        if csv and route_id == 'trusted-human-onboarding-review':
            functions = route['plugins']['serverless-pre-function']['functions']
            functions.insert(0, ACCESS_PAGE_GUARD)
            functions.append(ACCESS_PAGE_RESTORE)
            if csv_meaning_review:
                enable_meanings(route, page=True, csv_version=csv_version)
        yield dict(route, priority=0, status=1)
    managed_picker, _ = picker(runtime)['routes']
    yield managed_picker

    for route_id in APPROVAL_IDS:
        route = approval(bindings[route_id], runtime['x-ouf-installation'], secret_ref)
        if csv and route_id == 'trusted-human-onboarding-approvals-post':
            if csv_meaning_review:
                enable_meanings(route, page=False)
            route['labels']['ouf-ths-client-id'] = ths_client
            route['plugins']['serverless-post-function']['functions'] = [
                human_guard(approvals=True, csv_meaning_review=csv_meaning_review)]
        route.update(priority=0, status=1)
        yield with_installation_limits(route, 'thsApprovals')
    admin_routes = {route['id']: route for route in authorization(runtime, secret_ref)['routes']}
    for route_id in ADMIN_IDS:
        yield with_installation_limits(admin_routes[route_id], 'thsAuthorization')


def with_installation_limits(route, rate_class):
    # Keep the plugin's existing key and quota-header defaults.
    limits = route['plugins']['limit-count']
    for field, setting in [('count', 'count'), ('time_window', 'timeWindowSeconds')]:
        limits[field] = {'$installation': f'gateway.rateLimits.{rate_class}.{setting}'}
    return route
