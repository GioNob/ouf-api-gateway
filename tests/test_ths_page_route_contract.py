"""Bidirectional browser contract against the actual, offline APISIX release."""
import hashlib
import json
import os
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin

import pytest
from lupa import LuaRuntime

from tools.gateway_release_bundle import generate

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = json.loads((ROOT / "config/ths-page-route-contract-v1.json").read_bytes())
FULL = dict(include_schema_change=True, include_handoff_outcome_read=True, include_analysis_batch_start=True,
            include_row_model_v2=True, include_row_model_exchange=True, csv_local_key=True,
            csv_reader_proofs=True, publishedData=True, codelist_v2=True, codelist_v3=True, column_meaning=True,
            csv_meaning_review=True, codelist_doubts=True, lot_bulk=True, csv_version=True, open_data=True,
            table_review=True, certificate_settings=True)


def browser_requests():
    for name, spec in CONTRACT["surfaces"].items():
        base = spec.get("page") or spec["base"]
        for page in spec.get("pages", [""]):
            yield name, "GET", urljoin(base, page)
        for group in ("scripts", "stylesheets", "additionalAssets"):
            for asset in spec.get(group, []):
                yield name, "GET", urljoin(base, asset)
        for method, paths in spec.get("api", {}).items():
            for path in paths:
                yield name, method, urljoin(base, path)
    for method, paths in CONTRACT["oidc"].items():
        for path in paths:
            yield "oidc", method, path


def bundle(folder, **flags):
    generate(folder, "1" * 40, ".github/workflows/ci.yml", "1029", **flags)
    resources = json.loads((folder / "bundle.json").read_bytes())["resources"]
    return [dict(row["body"], id=row["id"]) for row in resources if row["kind"] == "routes"]


@pytest.fixture(scope="module")
def routes(tmp_path_factory):
    return bundle(tmp_path_factory.mktemp("ths-full"), **FULL)


def selectors(route):
    return route.get("uris", [route.get("uri", "")])


def covers(route, method, path):
    if method not in route.get("methods", []) or not any(
            pattern == path or pattern.endswith("*") and path.partition("{")[0].startswith(pattern[:-1])
            for pattern in selectors(route)):
        return False
    for field, op, regex in route.get("vars", []):
        if field != "uri" or op != "~~" or not re.fullmatch(regex, sample(path)):
            return False
    conditions = ("host", "hosts", "remote_addr", "remote_addrs", "filter_func")
    if route.get("status") == 0 or any(route.get(key) for key in conditions):
        return False
    return True


def sample(path):
    return re.sub(r"\{\w+\}", "11111111-2222-4333-8444-555555555555", path)


def query_value(template):
    return template.format(value="item-1", number=2, uuid=sample("{id}"), fileId=sample("{id}"), start=0, line=1, page=2,
                           offset=50, table="next_1", opaque="a%2Bb", form="a%2Fb", linked="a"*107,
                           policy="policy%3A1", grant="grant%3A1")


def guard(route, method, uri, *, cookie="session", csrf="csrf", length=None):
    """Run the release rewrite hooks. Validated JSON commands have separate body/CSRF tests."""
    lua = LuaRuntime()
    lua.execute("""
        headers={Cookie='session',['X-CSRF-TOKEN']='csrf',Authorization='caller',['X-OUF-Actor']='caller'}
        ngx={var={},exit=function(code) return code end,
             req={get_headers=function() return headers end,clear_header=function(k) headers[k]=nil end,
                  get_method=function() return ngx.var.request_method end}}
    """)
    headers = lua.globals().headers
    headers.Cookie, headers["X-CSRF-TOKEN"] = cookie, csrf
    var = lua.globals().ngx.var
    var.uri, var.request_method = uri, method
    var.content_length = length
    functions = [lua.execute(source) for source in route["plugins"]["serverless-pre-function"]["functions"]]

    def run(query=None):
        var.request_uri = uri + ("?" + query if query is not None else "")
        ctx = lua.table()
        for hook in functions:
            result = hook(None, ctx)
            if result is not None:
                return result
        assert dict(lua.globals().headers) == {"Cookie": "session", "X-CSRF-TOKEN": "csrf"}

    return run


@pytest.mark.parametrize("flags,previous,current", [
    ({}, "ede4239b7f9f67a2e91016ba96ddffc5ae0cd8d3f2401970aeadb055784758a5",
     "b416efb48a0927023b76143dcac530a39470a4ef795728c6f12155157e43671d"),
    (FULL, "a1c5b05010de987fd0a0c3fd5893f01b153cd4027eede70169ddd66681ebb961",
     "24dffb6a0f380dce9fe79edc757b7ca59e3561688ca809fc26f2ab2eca8c8d02"),
], ids=["base", "full"])
def test_reminders_only_extend_the_selector_and_get_guard(tmp_path, flags, previous, current):
    from tools.gateway_release_bundle import canonical

    bundle(tmp_path, **flags)
    release = json.loads((tmp_path / "bundle.json").read_bytes())
    resources = release["resources"]
    assert hashlib.sha256(canonical(resources)).hexdigest() == release["resourcesSha256"] == current
    page, = (r["body"] for r in resources if r["id"] == "trusted-human-onboarding-review")
    selector, = page["vars"]
    selector[2] = selector[2].replace("|onboarding/recoveries/api/reminders", "", 1)
    hooks = page["plugins"]["serverless-pre-function"]["functions"]
    index, = (i for i, hook in enumerate(hooks) if "api/reminders" in hook)
    hooks[index] = hooks[index].replace("path:match('^onboarding/recoveries/api/reminders$') or\n        ", "", 1)
    # Base still matches Gateway 7eb0c55. Full also carries the CSV destination and differences routes (D-245).
    assert hashlib.sha256(canonical(resources)).hexdigest() == previous


def test_recoveries_session(routes):
    root = "/trusted-human/onboarding/recoveries/"
    page, = (r for r in routes if covers(r, "GET", root))
    assert page["id"] == "trusted-human-onboarding-review"
    assert guard(page, "GET", root)("__ths_login") is None
    assert guard(page, "GET", root)("next=elsewhere") == 400
    reminders = root + "api/reminders"
    assert covers(page, "GET", reminders)
    assert guard(page, "GET", reminders, cookie=None)() == 401
    assert guard(page, "GET", reminders)() is None
    assert guard(page, "GET", reminders)("subject=other") == 400
    assert guard(page, "POST", reminders)() == 404
    assert not covers(page, "GET", reminders + "/other")
    for kind in ("quarantine", "materialization", "discovery", "mandates"):
        api = root + "api/" + kind
        command = sample(api + "/{id}")
        assert guard(page, "GET", api, cookie=None)() == 401
        assert guard(page, "POST", command, cookie=None)() == 401
        assert guard(page, "POST", command, csrf=None)() == 403
        assert guard(page, "POST", command)() is None
        assert not covers(page, "POST", api + "/wrong")
    for suffix in ("session.js", "api/other", "api/discovery/x/resume", "api/mandates/revoke"):
        assert not covers(page, "GET", root + suffix)


def test_materialization_continuation(routes):
    root = "/trusted-human/onboarding/recoveries/api/"
    path = root + "materialization"
    route, = (r for r in routes if covers(r, "GET", path))
    run = guard(route, "GET", path)
    assert run("cursor=a%2Bb%2Fc%3D") is None
    assert run("cursor=" + "a" * 4096) is None
    assert run("cursor=" + "%C3%A8" * 4096) is None
    for bad in ("", "a" * 4097, "%20", "%", "%ZZ", "a%00", "x%0A", "%C2%80", "%FF",
                "a+b", "a/b", "x&cursor=y", "x&limit=1"):
        assert run("cursor=" + bad) == 400
    assert guard(route, "GET", path, cookie=None)("cursor=x") == 401
    for kind in ("discovery", "quarantine", "mandates", "materialization/{id}"):
        assert guard(route, "GET", sample(root + kind))("cursor=x") == 400
    assert guard(route, "POST", sample(path + "/{id}"))("cursor=x") == 400


def test_picker_continuation(owner, routes):
    source = re.sub(r"\s+", "", owner["managed-file-picker.js"])
    selectors = re.search(r"newURLSearchParams\(handoff\?\{(\w+)\}:\{(\w+)\}\)", source).groups()
    pinned, = re.findall(r"selector\.set\('([^']+)',data.profileId\)", source)
    path = "/trusted-human/managed-files/session"
    route, = (r for r in routes if covers(r, "GET", path))
    run = guard(route, "GET", path)
    for selector in selectors:
        prefix = sample(f"isolations=1&{selector}={{id}}&{pinned}={{id}}&offset=")
        assert run(prefix + "50") is None
        for bad in ("01", "51", "2147483650"):
            assert run(prefix + bad) == 400


@pytest.mark.parametrize("endpoint,prefix,valid,invalid", [
    ("table-review/api/{id}", "cursor=", ["A_-" + "x"*8189, "a.b", "%41"], ["a"*8193, "%00", "%ZZ"]),
    ("onboarding/api/{id}/values", "from=", ["0", "9999"], ["00", "10000", "-1"]),
    ("onboarding/api/{id}/rows", "line=", ["1", "999999999"], ["0", "01", "1000000000"]),
    ("onboarding/api/practices/{id}/rows", "line=", ["1"], ["0", "01", "1000000000"]),
    ("codelist-doubts/api/page", "list={id}&page=", ["1", "1000000"], ["0", "01", "1000001"]),
    ("published-data/api/rows", "practice={id}&cursor=", ["a"*4096, "a+b%3D"],
     ["a"*4097, "%0A", "%ZZ", "x/y", "a"*257+"&version=2"]),
    ("published-data/api/rows", "practice={id}&groupCursor=", ["a"*107, "a"*256, "a.b%3D"],
     ["", "a"*257, "%00", "a"*107+"&version=2"]),
    ("authorization/api/permissions", "policyRef=policy%3A1&after=", ["g"*128, "a%3Ab"],
     ["g"*129, "%00", "%ZZ", "a+b"]),
])
def test_page_boundaries(routes, endpoint, prefix, valid, invalid):
    uri = sample("/trusted-human/" + endpoint)
    route, = (r for r in routes if covers(r, "GET", uri))
    run = guard(route, "GET", uri)
    for value in valid:
        assert run(sample(prefix) + value) is None
    for value in invalid:
        assert run(sample(prefix) + value) == 400


def test_contract_scope(routes):
    assert CONTRACT["version"] == 1 and re.fullmatch("[a-f0-9]{40}", CONTRACT["onboardingRevision"])
    expected = list(browser_requests())
    assert len({(method, path) for _, method, path in expected}) == len(expected)
    # Check every action inside the shared wildcards, including paths no longer linked.
    from tools.ths_browser import session_paths
    pages, reads, writes = session_paths(source=True, rows=True, csv=True, meanings=True,
                                        certificates=True, table=True)
    actual = {(method, "/trusted-human/" + path.replace(":id", "{}"))
              for method, paths in (("GET", pages + reads), ("POST", writes)) for path in paths}
    assert actual == {(method, canonical(path)) for name, method, path in expected
                      if name not in ("authorization", "oidc", "published-data", "codelist-doubts")}
    # Inspect every selector, even extra ones on a known route. No internal HUMAN bearer
    # surface may serve as a browser route, and no broader prefix may hide an orphan.
    prefixes = {"/trusted-human/" + root + "/*" for root in (
        "managed-files", "onboarding", "semantic", "resolution", "ingestion-run-recovery", "table-review",
        "authorization/api/proposals")}
    for route in routes:
        if route["labels"]["ouf-exposure"] != "public":
            continue
        paths = selectors(route)
        if not any(path.startswith(("/trusted-human/", "/api/trusted-human/", "/oauth2/", "/login/oauth2/"))
                   for path in paths):
            continue
        assert route["upstream"]["retries"] == 0
        assert route["upstream"]["nodes"][0]["host"] == {"$installation": "services.bindings.ouf-onboarding"}
        assert not {"openid-connect", "proxy-rewrite"} & route["plugins"].keys()
        assert route["plugins"]["client-control"]["max_body_size"] > 0
        for pattern in paths:
            matches = {(verb, path) for _, verb, path in expected
                       if covers(dict(route, uris=[pattern]), verb, path)}
            assert matches, (route["id"], pattern)
            if "*" in pattern:
                assert pattern in prefixes
                assert {m for m, _ in matches} == set(route["methods"])
                for method in route["methods"]:
                    assert guard(route, method, pattern[:-1] + "unexpected/extra/path")() in (400, 404, 405)
            else:
                for method in route["methods"]:
                    if (method, pattern) not in matches:
                        assert guard(route, method, pattern)() in (404, 405)


@pytest.mark.parametrize("surface,method,path", [
    pytest.param(*row, id=" ".join(row)) for row in browser_requests()
])
def test_browser_request_has_route(routes, surface, method, path):
    route, = (r for r in routes if covers(r, method, path))
    assert route["labels"]["ouf-exposure"] == "public"
    if surface == "oidc":
        return
    spec = CONTRACT["surfaces"][surface]
    uri = sample(path)
    base = spec.get("page") or spec["base"]
    suffix = path.removeprefix(base)
    if method == "GET" and (path == base or suffix in spec.get("pages", [])):
        run = guard(route, method, uri)
        for variant in spec.get("pageQueries", [""]):
            query = query_value(variant)
            assert run(query or None) is None
            assert run((query + "&" if query else "") + "__ths_login") is None
        return
    # The body guards on these POSTs run in their dedicated command suites.
    if method == "POST" and (suffix.endswith(("/access", "/meanings")) or
                             route["id"] == "authorization-ths-api"):
        return
    run = guard(route, method, uri)
    if suffix not in spec.get("api", {}).get(method, []):
        assert run() is None
        return
    queries = spec.get(method.lower() + "Queries", {})
    if method == "GET":
        assert set(queries) == set(spec["api"]["GET"])
    valid = {query_value(q) for q in queries.get(suffix, [""])}
    if suffix == "api/rows":
        # Dropping version=2 also produces a valid opaque v1 cursor.
        valid.add(query_value("practice={uuid}&cursor={linked}"))
    invalid = {"unknown=x", "refresh=true", "practice=item-1&refresh=false",
               "practice=item-1&cursor=next_1&version=1", "practice=item-1&cursor=next_1&groupCursor=item-1",
               "from=abc", "line=abc", "days=-1", "list=item-1&page=abc"}
    if suffix == "api/permissions":
        invalid.update({"policyRef=bad%&after=g", "policyRef=one&after=bad%xx"})
    if surface == "table-review":
        invalid.update({"cursor=bad%", "cursor=bad%xx"})
        if suffix == "api/{id}":
            assert run("cursor=a%2Bb%2Fc%3D") is None
    for query in valid:
        assert run(query or None) is None, query
        if query:
            parts = query.split("&")
            invalid.update([query + "&extra=1", query + "&", "&".join(reversed(parts))])
            for i, part in enumerate(parts):
                invalid.add(query + "&" + part)
                invalid.add("&".join(parts[:i] + parts[i+1:]))
                invalid.add("&".join(parts[:i] + [part.split("=")[0] + "="] + parts[i+1:]))
    assert run("") == 400
    for query in invalid - valid:
        assert run(query or None) == 400, query


@pytest.mark.parametrize("flag,enabled,disabled", [
    ("table_review", "table-review", "certificate-settings"),
    ("certificate_settings", "certificate-settings", "table-review"),
])
def test_independent_profile_switches(tmp_path, flag, enabled, disabled):
    selected = bundle(tmp_path, **{flag: True})
    expected = {"ths-table-review-" + action for action in ("read", "patch", "submit", "confirm")}
    assert {r["id"] for r in selected if r["id"].startswith("ths-table-review-")} == (
        expected if flag == "table_review" else set())
    for name, method, path in browser_requests():
        if name in (enabled, disabled):
            assert [r["id"] for r in selected if covers(r, method, path)] == (
                ["trusted-human-onboarding-review"] if name == enabled else [])
    with pytest.raises(ValueError, match="boolean"):
        bundle(tmp_path, **{flag: "false"})


def test_table_review_owner_contract(routes):
    owners = CONTRACT["surfaces"]["table-review"]["ownerRoutes"]
    assert len(owners) == 7
    for name, (method, path, scope) in owners.items():
        route, = (r for r in routes if covers(r, method, path))
        assert route["id"] == name
        assert route["labels"]["ouf-exposure"] == "internal"
        assert route["plugins"]["openid-connect"]["required_scopes"] == [scope]
        mcp = name.startswith("ths-table-review-")
        service = "ouf-mcp-server" if mcp else "ouf-semantic-registry"
        node, = route["upstream"]["nodes"]
        assert node["host"] == {"$installation": "services.bindings." + service}
        assert node["port"] == {"$installation": "services.ports." + service}
        if mcp or name == "semantic-human-proposal-read":
            assert route["labels"]["ouf-ths-client-id"] == {"$installation": "iam.thsClientId"}
        if mcp:
            assert "ouf-analysis-start-key-env" not in route["labels"]


@pytest.mark.parametrize("action", ["patch", "submit", "confirm", "semantic/decision"])
def test_table_review_browser_limits(routes, action):
    uri = sample("/trusted-human/table-review/api/{id}/" + action)
    page, = (r for r in routes if covers(r, "POST", uri))
    limit = 61440 if action == "semantic/decision" else 32768
    assert guard(page, "POST", uri, length=str(limit))() is None
    assert guard(page, "POST", uri, length=str(limit + 1))() == 413


def test_disabled_and_wrong_methods(routes, tmp_path):
    base = bundle(tmp_path)
    requests = {(m, path) for _, m, path in browser_requests()}
    for name, method, path in browser_requests():
        spec = CONTRACT["surfaces"].get(name, {})
        suffix = path.removeprefix(spec.get("page", ""))
        disabled = spec.get("profile") or any(suffix in group for group in spec.get("profiles", {}).values())
        if disabled:
            assert not any(covers(route, method, path) for route in base), path
        else:
            assert any(covers(route, method, path) for route in base), path
        for other in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"):
            if (other, path) in requests:
                continue
            for route in routes:
                if covers(route, other, path):
                    assert guard(route, other, sample(path))() in (400, 404, 405), (other, path)
    for path in ("/trusted-human/r2f", "/trusted-human/r2f/review.js", "/trusted-human/r2f/style.css",
                 "/api/udp/v1/governance/geometry/issues", "/api/udp/v1/governance/properties/conflicts"):
        assert not any(covers(r, "GET", path) for r in routes if r["labels"]["ouf-exposure"] == "public")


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


@pytest.fixture(scope="module")
def owner():
    checkout = os.environ.get("OUF_ONBOARDING_CHECKOUT")
    if not checkout:
        pytest.skip("Set OUF_ONBOARDING_CHECKOUT to compare Spring mappings, security, HTML and scripts")
    root = Path(checkout)
    assets = "src/main/resources/ths"
    java = "src/main/java"
    revision = os.environ.get("OUF_ONBOARDING_REVISION")
    if revision:
        # A concurrent lane may be changing the worktree. Read only the pinned Git objects.
        assert re.fullmatch("[0-9a-f]{7,40}", revision)

        def git(*args):
            return subprocess.check_output(["git", "-C", str(root), *args], encoding="utf-8")

        assert git("rev-parse", revision).strip() == CONTRACT["onboardingRevision"]
        paths = git("ls-tree", "-r", "--name-only", revision, assets).splitlines()
        java_files = git("grep", "-l", "-E", "/trusted-human/|RowModelService.THS|class ThsAssets", revision, "--", java)
        paths.extend(line.split(":", 1)[1] for line in java_files.splitlines() if line.endswith(".java"))
        return {Path(path).name: git("show", f"{revision}:{path}") for path in paths}
    files = {path.name: path.read_text(encoding="utf-8") for path in (root / assets).iterdir() if path.is_file()}
    for path in (root / java).rglob("*.java"):
        source = path.read_text(encoding="utf-8")
        if "/trusted-human/" in source or "RowModelService.THS" in source or path.name == "ThsAssets.java":
            files[path.name] = source
    return files


def test_assets_match_onboarding_html(owner):
    html = {"open-data.html", "r2f.html"}  # Embedded fragment, retired shell.
    styles = {"open-data.css", "r2f.css"}
    for spec in CONTRACT["surfaces"].values():
        if "html" not in spec:
            continue
        html.add(spec["html"])
        if spec["stylesheets"]:
            css = spec["html"].replace(".html", ".css")
            if css == "certificate-settings.css":
                assert '"file-expiry.css"' in owner["CertificateSettingsThsApi.java"]
                css = "file-expiry.css"
            styles.add(css)
        assets = PageAssets()
        assets.feed(owner[spec["html"]])
        assets.close()
        for actual, expected in ((assets.scripts, spec["scripts"]), (assets.stylesheets, spec["stylesheets"])):
            assert [urljoin(spec["page"], url) for url in actual] == [urljoin(spec["page"], url) for url in expected]
    assert html == {name for name in owner if name.endswith(".html")}
    assert styles == {name for name in owner if name.endswith(".css")}
    assert 'join(read("session.js"),body)' in owner["ThsAssets.java"]
    assert 'ThsAssets.read("reload.js")' in owner["ThsErrors.java"]
    assert 'ThsAssets.read("open-data.html")' in owner["PublishedDataThsApi.java"]
    # Neither the active controllers nor other resources should point back to the old UDP shell.
    assert not [name for name, body in owner.items() if "/trusted-human/r2f" in body
                and name not in ("R2fReviewSurface.java", "r2f.html", "r2f.js")]


def canonical(path):
    return re.sub(r"\{\w+\}", "{}", path)


def expand(path, source):
    """Expand Spring alternatives and the two controllers dispatching on a plain {action}."""
    choice = re.search(r"\{\w+:([a-z|]+)\}", path)
    if choice:
        for option in choice[1].split("|"):
            yield from expand(path.replace(choice[0], option), source)
    elif path.endswith("/{action}"):
        if path.startswith("/trusted-human/semantic/"):
            actions = re.findall(r'"semantic"\.equals\(flow\)\s*&&\s*"(\w+)"\.equals\(action\)', source)
        else:
            choices, = re.findall(r"Set\.of\(([^()]*)\)\.contains\(action\)", source)
            actions = re.findall(r'"(\w+)"', choices)
            if path.startswith("/trusted-human/onboarding/"):
                actions += re.findall(r'"(\w+)"\.equals\(action\)', source.split('if(body.length>')[0])
        assert actions, path
        for action in actions:
            yield path.replace("{action}", action)
    else:
        yield path


def controller_requests(owner):
    constants = {
        "RecoveriesThs.PATH": re.search(r'String PATH\s*=\s*"([^"]+)"', owner["RecoveriesThs.java"])[1],
        "IngestionRunRecoveryThs.PATH": re.search(r'String PATH\s*=\s*"([^"]+)"',
                                                    owner["IngestionRunRecoveryThs.java"])[1],
        "RowModelService.THS": re.search(r'String THS\s*=\s*"([^"]+)"', owner["RowModelService.java"])[1],
    }
    for name, source in owner.items():
        if not name.endswith(".java") or name == "R2fReviewSurface.java":
            continue
        # The second controller in CertificateSettingsThsApi is for internal reads only.
        for controller in re.split(r"@(?:Rest)?Controller\b", source)[1:]:
            base = ""
            for mapping in re.finditer(r"@(Request|Get|Post|Put|Delete|Patch)Mapping\b(?:\s*\(([^)]*)\))?", controller):
                kind, args = mapping[1], mapping[2] or ""
                for symbol, literal in constants.items():
                    args = args.replace(symbol, '"' + literal + '"')
                args = re.sub(r'"\s*\+\s*"', "", args)
                paths = re.findall(r'"([^"]*)"', re.split(r",\s*\w+\s*=", args)[0]) or [""]
                if kind == "Request":
                    base, = paths
                    continue
                for path in paths:
                    full = base + path
                    if full.startswith("/trusted-human/"):
                        for endpoint in expand(full, controller):
                            yield kind.upper(), canonical(endpoint)


def test_controller_and_security_inventory(owner):
    security = owner["PermissionThsSecurity.java"]
    namespaces = set(re.findall(r'"(/trusted-human/[^/]+/)\*\*"', security))
    expected = {(verb, canonical(path)) for name, verb, path in browser_requests() if name != "oidc"}
    for controller, condition in (
        ("TableReviewThsApi", "ouf.workflow.table-review.mcp-url"),
        ("CertificateSettingsThsApi", "ouf.onboarding.certificate-settings.enabled"),
        ("CodelistDoubtsThsApi", "ouf.onboarding.codelist-doubts.enabled"),
        ("PublishedDataThsApi", "ouf.onboarding.published-data.enabled"),
        ("OpenDataThsApi", "ouf.onboarding.open-data.enabled"),
        ("RowCsvRowsThsApi", "ouf.onboarding.row-model.v2-enabled"),
    ):
        assert condition in owner[controller + ".java"].split("class " + controller)[0]
    assert namespaces == {"/".join(path.split("/")[:3]) + "/" for _, path in expected}
    assert 'String CLIENT = "ouf-ths"' in security and '"/oauth2/**","/login/oauth2/**"' in security
    assert CONTRACT["oidc"] == {"GET": ["/oauth2/authorization/ouf-ths", "/login/oauth2/code/ouf-ths"]}
    logout = re.search(r'String logoutPath\s*=\s*"([^"]+)"', security)[1]
    assert "logoutUrl(logoutPath)" in security
    actual = set(controller_requests(owner)) | {("POST", logout)}
    assert actual == expected


def check_paging_script_parameters(owner):
    """Catch added parameters even when the previous builder is still present."""
    for surface in ("authorization", "managed-files", "recoveries", "table-review",
                    "onboarding", "published-data", "codelist-doubts"):
        spec = CONTRACT["surfaces"][surface]
        script = spec["html"].replace(".html", ".js")
        source = owner[script]
        groups = [spec.get("pageQueries", []), *spec["getQueries"].values(), *spec.get("postQueries", {}).values()]
        allowed = {pair.partition("=")[0] for variants in groups for variant in variants
                   for pair in variant.split("&") if pair}
        keys = re.findall(r"(?<!&)[?&]([\w.-]+)=(?!=)", source)
        keys += re.findall(r"""\.(?:set|append)\(\s*['"]([^'"]+)['"]\s*,""", source)
        for obj in re.findall(r"new\s+URLSearchParams\(\s*\{([^}]+)\}", source):
            keys.extend(field.split(":")[0].strip() for field in obj.split(","))
        assert not set(keys) - allowed, (script, set(keys) - allowed)


def test_paging_script_parameters(owner):
    check_paging_script_parameters(owner)
    script = owner["recoveries.js"].replace("?cursor=", "?limit=20&cursor=")
    with pytest.raises(AssertionError, match="limit"):
        check_paging_script_parameters({**owner, "recoveries.js": script})


def test_query_builders_match_onboarding_scripts(owner):
    def script(name):
        return re.sub(r"\s+", "", owner[name])

    published = CONTRACT["surfaces"]["published-data"]["getQueries"]
    source = script("open-data.js")
    assert "constendpoint='api/open-data';" in source
    assert "newURLSearchParams(force?{practice,refresh:'true'}:{practice});" in source
    assert "fetchPage(endpoint+(action?'/'+action:'?'+query)," in source
    assert "refresh(false,true)" in source and "request(null,null,force,afterWrite)" in source
    assert published["api/open-data"] == ["practice={value}", "practice={value}&refresh=true"]

    source = script("published-data.js")
    assert ["practice,groupCursor:next", "practice"] == re.findall(r"constquery=newURLSearchParams\(\{([^}]+)\}\);", source)
    assert source.count("ThsSession.fetch('api/rows?'+query,") == 2
    assert "if(cursor)query.set('cursor',cursor);if(cursor&&linkedPage)query.set('version','2');" in source
    first = "practice={uuid}"
    cursor = first + "&cursor={linked}"
    assert published["api/rows"] == [first, first + "&cursor={form}", cursor + "&version=2", first + "&groupCursor={linked}"]
    assert "constendpoint='api/visibility'" in source
    assert "ThsSession.read)(practice?endpoint+'?'+newURLSearchParams({practice}):'api/publications'," in source
    assert published["api/visibility"] == ["practice={value}"] and published["api/publications"] == [""]

    source = script("workflow-review.js")
    workflow = CONTRACT["surfaces"]["onboarding"]["getQueries"]
    assert "/values?from=${from}`," in source and workflow["api/{challengeId}/values"] == ["from={start}"]
    assert {"view.source+'?line='+value", "view.source+'/list'", "view.source"} == set(re.findall(r"(?<!function)askRows\(([^,)]+)", source))
    for path in ("api/{challengeId}/rows", "api/practices/{practiceId}/rows"):
        assert workflow[path] == ["", "line={line}"]

    source = script("codelist-doubts.js")
    assert "send('api/page'+query,{},render)" in source and "load(location.search)" in source
    assert "load('?'+newURLSearchParams({list:current.listId,page:current.page+1}))" in source
    assert CONTRACT["surfaces"]["codelist-doubts"]["getQueries"]["api/page"] == ["", "list={uuid}&page={page}"]

    surfaces = CONTRACT["surfaces"]
    source = script("permissions.js")
    assert "newURLSearchParams({policyRef,after})" in source and "refresh(page.policyRef,page.nextAfter)" in source
    assert "'/trusted-human/authorization/api/permissions'+query" in source
    assert "fetch('/trusted-human/authorization/api/revocations',{method:'POST'" in source
    assert surfaces["authorization"]["getQueries"]["api/permissions"] == ["", "policyRef={policy}&after={grant}"]

    source = script("recoveries.js")
    assert "consturl='api/'+panel.kind;" in source
    assert "constcursor=panel.kind==='materialization'?data.nextCursor:null;if(cursor==null)break;" in source
    assert "ThsSession.read(url+'?cursor='+encodeURIComponent(cursor),{" in source
    assert surfaces["recoveries"]["getQueries"]["api/materialization"] == ["", "cursor={opaque}"]

    source = script("table-review.js")
    assert "get('tableReviewId')" in source and "constapi='api/'+encodeURIComponent(id)" in source
    # The optional fetch settings do not change the URL built by the page.
    cursor_url = "request(api+(cursor?'?cursor='+encodeURIComponent(cursor):'')"
    assert any(cursor_url + suffix in source for suffix in (")", ",options)"))
    assert "request(api+'/semantic')" in source and "request(api+'/'+action,{" in source
    assert surfaces["table-review"]["getQueries"]["api/{id}"] == ["", "cursor={table}"]
    for path in surfaces["table-review"]["api"]["POST"]:
        assert "'" + path.removeprefix("api/{id}/") + "'" in source

    source = script("managed-file-picker.js")
    assert "handoff?'?handoff='+handoff:direct?'?receipt='+direct:''" in source
    assert "sessionUrl+'?isolations=1&'+selector+'&offset='+offset" in source
    assert "newURLSearchParams(handoff?{handoff}:{assetId})" in source
    assert 'newURLSearchParams({assetId:query.get("assetId"),pinned:query.get("profileId")})' in source
    assert "sessionUrl+selection" in source and "upload'+selection" in source
    assert "upload'+query+'&abandon=1&version='+uploadVersion" in source
    assert "newURLSearchParams({preview:'1'})" in source
    assert re.findall(r"params\.set\('(\w+)'", source) == ["handoff", "sheet", "header"]
    assert "send('api/preview?days='+value," in script("file-expiry.js")
    assert "send('preview',settings," in script("certificate-settings.js")
    assert "fetch(form.action," in script("source-api-credential.js")
    assert "get('expectedVersion')" in script("ingestion-run-recovery.js")
    assert "request(endpoint+'/ownership')" in script("profile-recovery.js")


def test_script_urls(owner):
    """Check all URL literals, including prefixes joined with variables, in every active script."""
    pages = {name.replace(".html", ".js"): [] for name in owner if name.endswith(".html") and name != "r2f.html"}
    for surface in CONTRACT["surfaces"].values():
        if "html" in surface:
            pages[surface["html"].replace(".html", ".js")].append(surface["page"])
    pages["open-data.js"] = pages["published-data.js"]
    pages["source-api-credential.js"] = [CONTRACT["surfaces"]["source-api"]["base"]]
    helpers = {"session.js", "transport.js", "reload.js"}
    assert set(pages) | helpers | {"r2f.js"} == {key for key in owner if key.endswith(".js")}
    expected = {canonical(path) for _, _, path in browser_requests()}
    for name in sorted(pages.keys() | helpers):
        # Keep template substitutions as one segment. For relative addresses in the shared
        # review script either flow may own the branch. R2F is intentionally disconnected.
        source = re.sub(r"\$\{[^}]*\}", "{}", owner[name].replace("${operation}", ""))
        for url in re.findall(r"""['"`]((?:/?api/|/trusted-human/|\.\./)[^'"`?\s]*)""", source):
            candidates = [urljoin(base, url) for base in pages.get(name, ["/"])]
            assert any(path in expected or path.endswith("/") and any(e.startswith(path) for e in expected)
                       for path in candidates), (name, url)
