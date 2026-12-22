import hashlib
from io import BytesIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts import publish_predecessor as publisher


REPO = "GioNob/ouf-api-gateway"
SHA = "a" * 40
TAG = "predecessor/gateway-aaaaaaa"
CI = ".github/workflows/ci.yml"


def checksum(data):
    return hashlib.sha256(data).hexdigest()


class Publication(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.source = dict(head_sha=SHA, head_branch="main", event="push", path=CI,
                           conclusion="success", head_repository={"full_name": REPO})
        self.assets = {}
        self.notes = None
        self.downloads = []
        self.uploads = []
        self.corrupt = False
        self.artifacts = []
        self.zips = {}
        bundle = dict(sourceRepository=REPO, sourceCommit=SHA, workflowPath=CI,
                      runId="7", bundleSha256=checksum(b"{}"))
        self.add_zip("release-bundle", {"bundle.json": b"{}", "manifest.json": json.dumps(bundle).encode()})
        self.add_zip("quota-reader", {"gateway-quota-reader.tar": b"tar", "gateway-quota-reader.zip": b"zip"})
        mock = patch.object(publisher.subprocess, "run", side_effect=self.fake_gh)
        mock.start()
        self.addCleanup(mock.stop)

    def add_zip(self, kind, files, extra=None):
        data = BytesIO()
        with ZipFile(data, "w") as archive:
            for name, body in {**files, **(extra or {})}.items():
                archive.writestr(name, body)
            archive.writestr("SHA256SUMS", "".join(f"{checksum(b)}  {n}\n" for n, b in files.items()))
        index = len(self.zips) + 1
        self.zips[index] = data.getvalue()
        self.artifacts.append(dict(name=f"gateway-{kind}-7", id=index, expired=False,
                                   digest="sha256:" + checksum(data.getvalue()),
                                   workflow_run=dict(id=7, head_sha=SHA)))

    def fake_gh(self, args, *, stdout, stderr):
        self.assertEqual(args[0], "gh")
        url = args[-1]
        result = {}
        if args[1] == "api":
            if url.endswith("/runs/7"):
                result = self.source
            elif url.endswith("/artifacts?per_page=100"):
                result = [{"artifacts": self.artifacts}]
            elif url.endswith("/zip"):
                stdout.write(self.zips[int(url.split("/")[-2])])
            elif "/actions/artifacts/" in url:
                result = self.artifacts[int(url.split("/")[-1]) - 1]
            elif url.endswith(TAG):
                if self.notes is None:
                    return subprocess.CompletedProcess(args, 1, b"", b"gh: Not Found (HTTP 404)")
                result = dict(object={"sha": SHA}, prerelease=True, draft=False,
                              assets=[{"name": name} for name in self.assets])
            else:
                self.fail(args)
        else:
            self.assertEqual(args[3], TAG)
            if args[2] == "create":
                self.assertIsNone(self.notes)
                self.assertIn("--prerelease", args)
                self.assertIn("--latest=false", args)
                self.assertEqual(args[args.index("--target") + 1], SHA)
                self.notes = Path(url).read_text(encoding="utf-8")
            elif args[2] == "upload":
                path = Path(args[4])
                self.assertNotIn(path.name, self.assets)
                self.assets[path.name] = path.read_bytes()
                self.uploads.append(path.name)
            elif args[2] == "download":
                name = args[args.index("-p") + 1]
                self.downloads.append(name)
                (Path(url) / name).write_bytes(b"bad" if self.corrupt else self.assets[name])
            else:
                self.fail(args)
        return subprocess.CompletedProcess(args, 0, json.dumps(result).encode(), b"")

    def publish(self):
        publisher.publish(REPO, "7", SHA, self.work)

    def test_exact_bytes_readback_and_idempotence(self):
        self.publish()
        self.assertEqual(list(self.assets.values()), list(self.zips.values()))
        self.assertEqual(self.downloads, self.uploads)
        self.publish()
        self.assertEqual(self.downloads, self.uploads * 2)
        self.assertIn(checksum(self.zips[1]), self.notes)

    def test_collision(self):
        self.publish()
        self.assets[self.uploads[0]] = b"collision"
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.publish()
        self.assertEqual(len(self.uploads), 2)

    def test_bad_digest_before_creation(self):
        self.artifacts[1]["digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.publish()
        self.assertIsNone(self.notes)

    def test_interrupted_readback_reconciles(self):
        self.corrupt = True
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.publish()
        self.corrupt = False
        self.publish()
        self.assertEqual(len(self.uploads), 2)
        self.assertEqual(self.downloads, self.uploads[:1] + self.uploads)

    def test_release_lookup_failure_is_not_absence(self):
        def unavailable(args, **kwargs):
            if "/releases/tags/" in args[-1]:
                return subprocess.CompletedProcess(args, 1, b"", b"gh: unavailable (HTTP 503)")
            return self.fake_gh(args, **kwargs)

        with patch.object(publisher.subprocess, "run", side_effect=unavailable):
            with self.assertRaises(RuntimeError):
                self.publish()
        self.assertIsNone(self.notes)

    def test_reject_other_run(self):
        self.artifacts[0]["workflow_run"]["id"] = 8
        with self.assertRaisesRegex(ValueError, "unrelated"):
            self.publish()

    def test_authority_when_produced(self):
        image = "sha256:" + "b" * 64
        manifest = dict(schema="ouf.gateway-authority-tested-image.v1", repository=REPO,
                        workflowRunId="7", testedCommit=SHA, reviewedSourceCommit=SHA,
                        imageRevisionLabel=SHA, archiveSha256=checksum(b"archive"), imageId=image)
        self.add_zip("authority-image", {"image.tar.gz": b"archive"},
                     {"manifest.json": json.dumps(manifest).encode()})
        self.publish()
        self.assertIn(image, self.notes)
        self.assertEqual(len(self.downloads), 3)

    def test_workflow_matches_producer(self):
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
        ci = (workflows / "ci.yml").read_text(encoding="utf-8")
        workflow = (workflows / "publish-predecessor.yml").read_text(encoding="utf-8")
        self.assertIn("workflows: ['" + ci.splitlines()[0][6:] + "']", workflow)
        self.assertIn("branches: [main]", workflow)
        self.assertIn("workflow_run.conclusion == 'success'", workflow)
        self.assertIn("workflow_run.event == 'push'", workflow)
        self.assertIn("permissions: {}", workflow)
        self.assertIn("runs-on: ubuntu-24.04", workflow)
        self.assertRegex(workflow, r"actions/checkout@[a-f0-9]{40}")
        self.assertIn("github.ref == 'refs/heads/main'", ci)
