"""D-130. Preserve the original Gateway Actions ZIPs, never execute their contents."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import ZipFile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def gh(*args, output=None, missing_ok=False):
    result = subprocess.run(["gh", *args], stdout=output or subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        if missing_ok and b"(HTTP 404)" in result.stderr:
            return None
        raise RuntimeError(f"gh {args[0]} failed ({result.returncode})")
    return result.stdout


def digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def verify(path, expected):
    with path.open("rb") as stream:
        require(digest(stream) == expected, f"SHA-256 mismatch: {path.name}")


def inspect_zip(path, kind, repo, run, sha):
    with ZipFile(path) as archive:
        def checksum(name):
            with archive.open(name) as stream:
                return digest(stream)

        if kind == "quota-reader":
            files = ["gateway-quota-reader.tar", "gateway-quota-reader.zip"]
        elif kind == "release-bundle":
            files = ["bundle.json", "manifest.json"]
        else:
            files = ["image.tar.gz"]
        sums = {name: checksum(name) for name in files}
        expected = "".join(f"{value}  {name}\n" for name, value in sums.items())
        require(archive.read("SHA256SUMS") == expected.encode(), "invalid SHA256SUMS")
        if kind == "quota-reader":
            return None
        manifest = json.loads(archive.read("manifest.json"))
        if kind == "release-bundle":
            require(manifest["sourceRepository"] == repo and manifest["sourceCommit"] == sha
                    and manifest["workflowPath"] == ".github/workflows/ci.yml"
                    and manifest["runId"] == run and manifest["bundleSha256"] == sums["bundle.json"],
                    "wrong bundle provenance")
            return None
        require(manifest["schema"] == "ouf.gateway-authority-tested-image.v1"
                and manifest["repository"] == repo and manifest["workflowRunId"] == run
                and manifest["testedCommit"] == manifest["reviewedSourceCommit"]
                == manifest["imageRevisionLabel"] == sha
                and manifest["archiveSha256"] == sums["image.tar.gz"]
                and re.fullmatch(r"sha256:[0-9a-f]{64}", manifest["imageId"]),
                "wrong authority provenance")
        return manifest["imageId"]


def publish(repo, run, sha, work):
    require(run.isdecimal() and re.fullmatch("[0-9a-f]{40}", sha), "invalid run or commit")
    base = f"repos/{repo}"
    endpoint = f"{base}/actions/runs/{run}"
    source = json.loads(gh("api", endpoint))
    require(source["head_sha"] == sha and source["head_repository"]["full_name"] == repo
            and source["head_branch"] == "main" and source["event"] == "push"
            and source["path"] == ".github/workflows/ci.yml" and source["conclusion"] == "success",
            "unqualified Gateway run")
    pages = json.loads(gh("api", "--paginate", "--slurp", endpoint + "/artifacts?per_page=100"))
    artifacts = [a for page in pages for a in page["artifacts"]]
    tag = f"predecessor/gateway-{sha[:7]}"
    notes = [f"Gateway D-130\n\n- commit: {sha}\n- run: {run}"]
    assets = {}
    for kind in ("release-bundle", "quota-reader", "authority-image"):
        name = f"gateway-{kind}-{run}"
        matches = [a for a in artifacts if a["name"] == name]
        # The authority producer is not present on all Gateway revisions.
        if not matches and kind == "authority-image":
            continue
        require(len(matches) == 1, f"expected one {name}")
        artifact_id = matches[0]["id"]
        artifact_url = f"{base}/actions/artifacts/{artifact_id}"
        artifact = json.loads(gh("api", artifact_url))
        require(artifact["id"] == artifact_id and artifact["name"] == name, "artifact identity changed")
        origin = artifact["workflow_run"]
        require(not artifact["expired"] and str(origin["id"]) == run and origin["head_sha"] == sha,
                f"expired or unrelated artifact: {name}")
        value = artifact["digest"] or ""
        require(re.fullmatch("sha256:[0-9a-f]{64}", value), f"invalid Actions digest: {name}")
        path = work / (name + ".zip")
        with path.open("wb") as stream:
            gh("api", artifact_url + "/zip", output=stream)
        assets[path] = value[7:]
        verify(path, assets[path])
        image = inspect_zip(path, kind, repo, run, sha)
        notes.append(f"- artefatto: {artifact['id']} ({name})\n- SHA-256 zip: {assets[path]}\n"
                     f"- digest Actions: {value}")
        if image:
            notes.append(f"- image ID: {image}")

    def readback(path):
        with tempfile.TemporaryDirectory(dir=work) as directory:
            gh("release", "download", tag, "-R", repo, "-p", path.name, "-D", directory)
            verify(Path(directory) / path.name, assets[path])

    raw = gh("api", f"{base}/releases/tags/{tag}", missing_ok=True)
    ref = gh("api", f"{base}/git/ref/tags/{tag}", missing_ok=True)
    if ref is not None:
        require(json.loads(ref)["object"]["sha"] == sha, "tag collision")
    pending = []
    if raw is not None:
        release = json.loads(raw)
        require(ref and release["prerelease"] and not release["draft"], "unexpected release")
        names = {a["name"] for a in release["assets"]}
        for path in assets:
            if path.name in names:
                readback(path)
                print("GIA_PRESENTE", tag, path.name, assets[path])
            else:
                pending.append(path)
    else:
        note = work / "notes.md"
        note.write_text("\n".join(notes) + "\n", encoding="utf-8")
        gh("release", "create", tag, "-R", repo, "--target", sha, "--prerelease",
           "--latest=false", "--title", tag, "--notes-file", str(note))
        pending = list(assets)
    for path in pending:
        gh("release", "upload", tag, str(path), "-R", repo)
        readback(path)
        print("CONSERVATO", tag, path.name, assets[path])


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        publish(*sys.argv[1:], Path(directory))
