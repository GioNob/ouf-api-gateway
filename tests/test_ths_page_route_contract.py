"""Check browser requests against APISIX documents generated entirely offline."""
import json
import os
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin

import pytest
from lupa import LuaRuntime

from ops.apisix.deploy_managed_file_ths import select, select_login
from tools.apply_installation_projection import apply_projection
from tools.compile_config import compile_config
from tools.materialize_managed_file_ths import materialize as picker
from tools.materialize_onboarding_review import materialize as review
from tools.materialize_permission_proposals import materialize as permissions
from tools.materialize_resolution_ths import materialize as resolution
from tools.release_family_codelist_doubts import page_routes as doubt_pages
from tools.release_family_ths_pages import published_pages

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "config/ths-page-route-contract-v1.json").read_text(encoding="utf-8"))


def browser_requests():
    for name, surface in CONTRACT["surfaces"].items():
        page = surface["page"]
        yield name, "GET", page
        for asset in surface["scripts"] + surface["stylesheets"]:
            yield name, "GET", urljoin(page, asset)
        for method, paths in surface["api"].items():
            for path in paths:
                yield name, method, urljoin(page, path)
    for method, paths in CONTRACT["oidc"].items():
        for path in paths:
            yield "oidc", method, path


@pytest.fixture(scope="module")
def routes():
    projection = json.loads((ROOT / "tests/fixtures/installation-projection-lab.json").read_text())
    runtime = apply_projection(compile_config(ROOT / "ouf-config"), projection)
    existing = permissions(runtime, "$ENV://OIDC_SECRET", "DELEGATION_KEY", "AUTHORIZATION_OWNER_KEY")
    workflows = review(existing, runtime, "DELEGATION_KEY", "ONBOARDING_OWNER_KEY")
    managed = picker(runtime)
    template, = (r for r in workflows["routes"] if r["id"] == "trusted-human-onboarding-review")
    semantic, = (r for r in workflows["routes"] if r["id"] == "trusted-human-semantic-review")
    return [*workflows["routes"], select(managed), select_login(managed), *resolution(runtime, "$ENV://OIDC_SECRET"),
            *published_pages(template, open_data=True), *(item["body"] for item in doubt_pages(semantic))]


def covers(route, method, path):
    if "methods" in route and method not in route["methods"]:
        return False
    # These browser routes have no additional APISIX match conditions.
    conditions = ("vars", "host", "hosts", "remote_addr", "remote_addrs", "filter_func")
    if route.get("status") == 0 or any(route.get(key) for key in conditions):
        return False
    for pattern in route.get("uris", [route.get("uri", "")]):
        # A terminal wildcard must cover every value of the first dynamic segment.
        if pattern.endswith("*") and path.partition("{")[0].startswith(pattern[:-1]):
            return True
        if "{" not in path and pattern == path:
            return True
    return False


def test_contract_scope():
    assert CONTRACT["version"] == 1
    assert set(CONTRACT["surfaces"]) == {
        "authorization", "managed-files", "onboarding", "semantic", "resolution", "profile-recovery",
        "ingestion-run-recovery", "published-data", "codelist-doubts",
    }
    assert CONTRACT["oidc"]["GET"]
    assert [(name, method) for name, method, path in browser_requests() if path.endswith("/access")] == [
        ("onboarding", "POST")
    ]
    assert "api/{challengeId}/access" in CONTRACT["surfaces"]["onboarding"]["api"]["POST"]


@pytest.mark.parametrize(
    "surface,method,path",
    [pytest.param(*row, id=" ".join(row)) for row in browser_requests()],
)
def test_browser_request_has_route(routes, surface, method, path):
    assert any(covers(route, method, path) and route["labels"]["ouf-exposure"] == "public" for route in routes), (
        f"No materialized APISIX route for {surface}: {method} {path}"
    )


def test_exact_page_does_not_cover_a_sibling_script():
    page = "/trusted-human/authorization/"
    route = {"uris": [page, page + "permissions.js"], "methods": ["GET"]}
    assert covers(route, "GET", page + "permissions.js")
    assert not covers(route, "POST", page + "permissions.js")
    assert not covers(route, "GET", page + "session.js")


class PageAssets(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []
        self.stylesheets = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])
        if tag == "link" and "stylesheet" in attrs.get("rel", "").lower().split():
            self.stylesheets.append(attrs["href"])


@pytest.mark.parametrize("surface", CONTRACT["surfaces"])
def test_assets_match_onboarding_html(surface):
    checkout = os.environ.get("OUF_ONBOARDING_CHECKOUT")
    if not checkout:
        pytest.skip("Set OUF_ONBOARDING_CHECKOUT to compare owner HTML")
    spec = CONTRACT["surfaces"][surface]
    assets = PageAssets()
    assets.feed((Path(checkout) / "src/main/resources/ths" / spec["html"]).read_text(encoding="utf-8"))
    assets.close()
    for actual, expected in ((assets.scripts, spec["scripts"]), (assets.stylesheets, spec["stylesheets"])):
        assert [urljoin(spec["page"], url) for url in actual] == [urljoin(spec["page"], url) for url in expected]


@pytest.mark.parametrize("surface,path", [
    (name, path) for name, spec in CONTRACT["surfaces"].items() for path in spec["api"]["GET"]
])
def test_api_queries(routes, surface, path):
    spec = CONTRACT["surfaces"][surface]
    assert set(spec["getQueries"]) == set(spec["api"]["GET"])
    uri = urljoin(spec["page"], re.sub(r"\{\w+\}", "sample", path))
    route, = (r for r in routes if covers(r, "GET", uri))
    lua = LuaRuntime()
    lua.execute("""
        ngx={var={request_method='GET'}, exit=function(code) return code end,
             req={get_headers=function() return {} end, get_method=function() return 'GET' end}}
    """)
    var = lua.globals().ngx.var
    var.uri = uri
    guards = [lua.execute(source) for source in route["plugins"]["serverless-pre-function"]["functions"]]

    def check(target, expected):
        var.request_uri = target
        for guard in guards:
            result = guard()
            if result is not None:
                break
        assert result == expected, target

    valid = {q.format(value="item-1", cursor="next_1", number=2) for q in spec["getQueries"][path]}
    invalid = {"", "unknown=x", "refresh=true", "practice=item-1&refresh=false",
               "practice=item-1&cursor=next_1&version=1", "practice=item-1&cursor=next_1&groupCursor=item-1",
               "from=abc", "line=abc", "list=item-1&page=abc"}
    for query in valid:
        check(uri + ("?" + query if query else ""), None)
        if query:
            parts = query.split("&")
            invalid.update([query + "&extra=1", query + "&", "&".join(reversed(parts))])
            for i, part in enumerate(parts):
                invalid.add(query + "&" + part)
                invalid.add("&".join(parts[:i] + parts[i+1:]))
                invalid.add("&".join(parts[:i] + [part.split("=")[0] + "="] + parts[i+1:]))
    check(uri + "?", 400)
    for query in invalid - valid:
        check(uri + ("?" + query if query else ""), 400)


def test_query_builders_match_onboarding_scripts():
    """Track the owner expressions that supply query strings to fetch, including the conditional branches."""
    checkout = os.environ.get("OUF_ONBOARDING_CHECKOUT")
    if not checkout:
        pytest.skip("Set OUF_ONBOARDING_CHECKOUT to compare owner JavaScript")
    root = Path(checkout) / "src/main/resources/ths"

    def script(name):
        return re.sub(r"\s+", "", (root / name).read_text(encoding="utf-8"))

    published = CONTRACT["surfaces"]["published-data"]["getQueries"]
    source = script("open-data.js")
    assert "constendpoint='api/open-data';" in source
    assert "newURLSearchParams(force?{practice,refresh:'true'}:{practice});" in source
    assert "ThsSession.fetch(endpoint+(action?'/'+action:'?'+query)," in source
    assert "refresh(false,true)" in source and "request(null,null,force)" in source
    assert published["api/open-data"] == ["practice={value}", "practice={value}&refresh=true"]

    source = script("published-data.js")
    assert ["practice,groupCursor:next", "practice"] == re.findall(r"constquery=newURLSearchParams\(\{([^}]+)\}\);", source)
    assert source.count("ThsSession.fetch('api/rows?'+query,") == 2
    assert "if(cursor)query.set('cursor',cursor);if(cursor&&linkedPage)query.set('version','2');" in source
    first = "practice={value}"
    cursor = first + "&cursor={cursor}"
    assert published["api/rows"] == [first, cursor, cursor + "&version=2", first + "&groupCursor={value}"]
    assert "constendpoint='api/visibility'" in source
    assert "fetch(practice?endpoint+'?'+newURLSearchParams({practice}):'api/publications'," in source
    assert published["api/visibility"] == ["practice={value}"] and published["api/publications"] == [""]

    source = script("workflow-review.js")
    workflow = CONTRACT["surfaces"]["onboarding"]["getQueries"]
    assert "/values?from=$" in source and workflow["api/{challengeId}/values"] == ["from={number}"]
    assert "askRows(view.source+'?line='+value)" in source and "askRows(view.source)" in source
    for path in ("api/{challengeId}/rows", "api/practices/{practiceId}/rows"):
        assert workflow[path] == ["", "line={number}"]

    source = script("codelist-doubts.js")
    assert "send('api/page'+query,{},render)" in source and "load(location.search)" in source
    assert "load('?'+newURLSearchParams({list:current.listId,page:current.page+1}))" in source
    assert CONTRACT["surfaces"]["codelist-doubts"]["getQueries"]["api/page"] == ["", "list={value}&page={number}"]
