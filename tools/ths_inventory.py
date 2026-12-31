"""Freeze observable Onboarding inputs. Run python -m tools.ths_inventory CHECKOUT [--write]."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
FILE = ROOT / "config/ths-owner-inventory-v1.json"
CONTRACT = ROOT / "config/ths-page-route-contract-v1.json"
BUDGETS = {
    "ExcelTables": r"run\(request,bytes,([0-9_]+)\)",
    "RowCsvReadings": r"Duration.ofSeconds\((\d+)\)",
    "SourceApiTransport": r"source-api.timeout:PT(\d+)S",
    "SourceApiRecovery": r"TURN=Duration.ofSeconds\((\d+)\)",
    "SourceApiService": r"SCHEMA_ATTEMPTS = (\d+)",
    "WorkflowThsApi": r"OWNER_TIMEOUT=Duration.ofSeconds\((\d+)\)",
}


def sources(root, revision=None):
    """Use normalized text so Windows checkouts and CI produce identical evidence."""
    root = Path(root)
    assets = "src/main/resources/ths"
    java = "src/main/java"
    if revision:
        if not re.fullmatch("[0-9a-f]{7,40}", revision):
            raise ValueError("invalid revision")

        def git(*args):
            return subprocess.check_output(["git", "-C", str(root), *args], encoding="utf-8")

        if git("rev-parse", revision).strip() != json.loads(CONTRACT.read_bytes())["onboardingRevision"]:
            raise ValueError("wrong Onboarding revision")
        # Read the pinned tree in a single process, never mix it with edited worktree files.
        raw = subprocess.check_output(["git", "-C", str(root), "archive", revision, assets, java])
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            entries = {item.name: archive.extractfile(item).read() for item in archive if item.isfile()}
        paths = entries.keys()

        def read(path):
            return entries[path].decode("utf-8").replace("\r\n", "\n")
    else:
        paths = [path.relative_to(root).as_posix() for folder in (assets, java)
                 for path in (root / folder).rglob("*") if path.is_file()]

        def read(path):
            return (root / path).read_text(encoding="utf-8")
    files = {}
    for path in sorted(paths):
        name = Path(path).name
        if not (path.startswith(assets + "/") or name.endswith(".java")):
            continue
        text = read(path)
        if (not name.endswith(".java") or "/trusted-human/" in text or "RowModelService.THS" in text
                or name[:-5] in BUDGETS or name in {"ThsAssets.java", "OwnerWindow.java", "CsvResponseTime.java",
                                                      "CsvHuman.java", "CsvDestinationSelection.java"}):
            if name in files:
                raise ValueError("ambiguous owner source: " + name)
            files[name] = text
    return files


def picker_seconds(owner):
    page = re.sub(r"\s+", "", owner["ManagedFilePickerPage.java"])
    # The servlet's remaining window and any active parent can only shorten this call.
    if ("setReadTimeout((int)Math.max(1,budget.toMillis()))" not in page
            or not re.search(r"sendUpload\([^;]+,budget\)", page)
            or ".remaining(limit)" not in owner["OwnerWindow.java"]
            or "Math.min(left,maximum.toNanos())" not in owner["CsvResponseTime.java"]):
        raise ValueError("unsupported picker deadline")
    (maximum, outer), = re.findall(r"budget=OwnerWindow\.nested\((?:java\.time\.)?Duration\.ofSeconds\((\d+)\),(\d+)\)", page)
    return min(int(maximum), int(outer))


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
        if not name.endswith(".java"):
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
                            yield kind.upper() + " " + endpoint


def script_parameters(source):
    keys = re.findall(r"(?<!&)[?&]([\w.-]+)=(?!=)", source)
    keys += re.findall(r"""\.(?:set|append)\(\s*['"]([^'"]+)['"]\s*,""", source)
    keys += re.findall(r"""(?:params|query|URLSearchParams\(location.search\))\.get\(['"]([\w.-]+)['"]\)""", source)
    # The open-data query has a conditional object initializer.
    for obj in re.findall(r"new\s+URLSearchParams\(\w+\?\{([^}]+)\}", source):
        keys.extend(field.split(":")[0].strip() for field in obj.split(","))
    for obj in re.findall(r"new\s+URLSearchParams\(\s*\{([^}]+)\}", source):
        keys.extend(field.split(":")[0].strip() for field in obj.split(","))
    return sorted(set(keys))


def script_urls(source):
    source = re.sub(r"\$\{[^}]*\}", "{}", source.replace("${operation}", ""))
    return sorted(set(re.findall(r"""['"`]((?:/?api/|/trusted-human/|\.\./)[^'"`?\s]*)""", source)))


def dynamic_calls(name, source):
    """Expand the finite dispatchers whose literals alone only give an API prefix."""
    text = re.sub(r"\s+", "", source)
    if name == "workflow-review.js":
        semantic, onboarding = re.search(r"constoperation=semantic\?\(([^;]+?)\):\(([^;]+?)\);", text).groups()
        for flow, branch in (("semantic", semantic), ("onboarding", onboarding)):
            for action in re.findall(r"[?:]'([\w-]+)'", branch):
                yield f"POST /trusted-human/{flow}/api/{{}}/{action}"
        for action in re.findall(r"csvRequest\(root\+'([^']+)'", text):
            yield "POST api/{}/csv-version/" + action
        for action in re.findall(r"csvRequest\(url\+'(/[^']+)'", text):
            yield "POST api/destinations/{}" + action
        for action in re.findall(r"request\('(/[^']*)',", text):
            yield "POST api/{}/term-plan" + action
    elif name == "discovery-offers.js":
        suffix, = re.findall(r"url='api/'\+id\+'(/[^']+)'", text)
        base = "api/{}" + suffix
        yield "GET " + base
        actions, = re.findall(r"ThsSession\.fetch\(url\+\(confirm\?'([^']+)':'([^']+)'\)", text)
        for action in actions:
            yield "POST " + base + action
    elif name == "recoveries.js":
        sections = source.split("const sections = {")[1].split("};")[0]
        for kind, body in re.findall(r"(\w+):\s*\{([^}]+)\}", sections):
            yield "GET api/" + kind
            if "action:" in body:
                yield "POST api/" + kind + "/{}"
    elif name == "certificate-settings.js":
        for path, data in re.findall(r"send\('([^']+)',(\w+),", text):
            yield ("GET" if data == "null" else "POST") + " api/" + path
    elif name == "ingestion-run-recovery.js":
        actions, = re.findall(r"\[([^]]+)\]\.includes\(action\)", text)
        for action in re.findall(r"'(\w+)'", actions):
            yield "POST api/{}/{}/" + action
    else:
        dispatchers = {
            "permissions.js": ("decide", "api/proposals/{}/"),
            "table-review.js": ("(?:apply|write)", "api/{}/"),
            "profile-recovery.js": ("send", "api/{}/{}/"),
            "open-data.js": ("(?:request|command)", "api/open-data/"),
            "published-data.js": ("send", "api/visibility"),
            "references.js": (r"ThsSession\.(?:fetch|observation)", "api/{}/references"),
        }
        if name in dispatchers:
            method, base = dispatchers[name]
            for suffix in re.findall(method + r"\((?:url\+)?'([^']*)'", text):
                yield "POST " + base + suffix


def inventory(owner):
    digest = hashlib.sha256()
    for name, source in sorted(owner.items()):
        digest.update((name + "\0" + source + "\0").encode())
    budgets = {name: max(map(int, re.findall(pattern, owner[name + ".java"]))) for name, pattern in BUDGETS.items()}
    budgets["ManagedFilePickerPage"] = picker_seconds(owner)
    picker = re.sub(r"\s+", "", owner["managed-file-picker.js"])
    keys = re.search(r"newURLSearchParams\(handoff\?\{(\w+)\}:\{(\w+)\}\)", picker)
    pinned, = re.findall(r"selector\.set\('([^']+)',data.profileId\)", picker)
    security = owner["PermissionThsSecurity.java"]
    logout = re.search(r'String logoutPath\s*=\s*"([^"]+)"', security)[1]
    return {
        "version": 1,
        "sourceSha256": digest.hexdigest(),
        "mappings": sorted(set(controller_requests(owner))),
        "logout": logout,
        "namespaces": sorted(set(re.findall(r'"(/trusted-human/[^/]+/)\*\*"', security))),
        "scripts": {name: {"parameters": script_parameters(src), "urls": script_urls(src),
                           "calls": sorted(set(dynamic_calls(name, src)))}
                    for name, src in owner.items() if name.endswith(".js")},
        "pickerSelectors": list(keys.groups()),
        "pickerPinned": pinned,
        "budgets": budgets,
    }


def load():
    return json.loads(FILE.read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="reject stale inventory (default)")
    mode.add_argument("--write", action="store_true", help="replace the reviewed inventory")
    args = parser.parse_args()
    current = inventory(sources(args.checkout))
    if args.write:
        FILE.write_text(json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    elif current != load():
        raise SystemExit("Stale THS inventory. Review Onboarding changes and regenerate with --write.")


if __name__ == "__main__":
    main()
