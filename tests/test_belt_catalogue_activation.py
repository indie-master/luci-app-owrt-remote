"""Signed local catalogue delivery, atomic publication and interrupted retry."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

# The installed Docker image already has these modules in /opt/owrt-remote.
SOURCE = Path(__file__).resolve().parents[1]
for directory in (SOURCE / "tools", SOURCE / "docker/hub"):
    if directory.is_dir():
        sys.path.insert(0, str(directory))
from belt_release import ASSETS, COMPATIBILITY, file_info, fingerprint
from belt_catalogue_activation import activate
from fetch_belt_release import publish_pointer


class CatalogueActivationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "data"
        self.state.mkdir(mode=0o700)
        private = self.root / "fixture-identity"
        self.public = self.state / "belt-agent-public-key.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", private], check=True)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", self.public], check=True)
        self.private = private
        env = patch.dict(os.environ, {"RO_TRUST_SHA256": fingerprint(self.public)})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("RO_TRUST_DIR", None)
        self.cache = self.state / "belt-release-cache"
        self.cache.mkdir(mode=0o700)
        old = self.cache / "belt-12"
        self.release(old, 12)
        self.pointer = self.state / "belt-release-current"
        self.pointer.write_text("12\n")
        self.pointer.chmod(0o600)
        self.signed = self.root / "signed"
        self.digest = self.release(self.signed, 13)
        (self.state / "belt-hub-release.json").write_text(json.dumps({"sequence": 13, "sha256": self.digest}))

    def release(self, path, sequence):
        path.mkdir()
        for name in ASSETS:
            (path / name).write_bytes(name.encode() + b" fixture")
        data = {"schema": 1, "sequence": sequence, "upstream_version": 126,
                "upstream_release": 10, "upstream_tag": "v126-r10", "upstream_commit": "a" * 40,
                "channel": "stable", "revision": "b" * 40, "docker_image_id": "sha256:" + "c" * 64,
                "compatibility": COMPATIBILITY, "assets": {name: file_info(path / name) for name in ASSETS}}
        manifest = path / "belt-release.json"
        manifest.write_text(json.dumps(data))
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", self.private,
                        "-rawin", "-in", manifest, "-out", path / "belt-release.json.sig"], check=True)
        return hashlib.sha256(manifest.read_bytes()).hexdigest()

    def delivery(self, *, missing=None, duplicate=None, link=False):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for path in sorted(self.signed.iterdir()):
                if path.name == missing:
                    continue
                archive.add(path, arcname=path.name)
                if path.name == duplicate:
                    archive.add(path, arcname=path.name)
            if link:
                info = tarfile.TarInfo("../escape")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                archive.addfile(info)
        stream.seek(0)
        return stream

    def check_old(self):
        self.assertEqual(self.pointer.read_text(), "12\n")
        self.assertFalse((self.cache / "belt-13").exists())
        self.assertTrue((self.cache / "belt-12/belt-release.json").is_file())
        self.assertEqual(list(self.cache.glob(".ro-activation-*")), [])

    def test_activate_and_repeat_without_replacing_previous_catalogue(self):
        old = (self.cache / "belt-12/belt-release.json").read_bytes()
        for _ in range(2):
            result = activate(self.state, self.delivery(), 13, self.digest)
            self.assertEqual(result, {"sequence": 13, "sha256": self.digest, "status": "verified"})
            self.assertEqual(self.pointer.read_text(), "13\n")
            self.assertEqual(self.pointer.stat().st_mode & 0o777, 0o600)
            self.assertEqual((self.cache / "belt-12/belt-release.json").read_bytes(), old)
            self.assertEqual(list(self.cache.glob(".ro-activation-*")), [])

    def test_bad_delivery_never_changes_pointer(self):
        for request in ({"missing": "belt-hub.tar.gz"}, {"duplicate": "belt-agent.tar.gz"}, {"link": True}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                activate(self.state, self.delivery(**request), 13, self.digest)
            self.check_old()
        agent = self.signed / "belt-agent.tar.gz"
        original = agent.read_bytes()
        agent.write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            activate(self.state, self.delivery(), 13, self.digest)
        self.check_old()
        agent.write_bytes(original)
        self.assertEqual(activate(self.state, self.delivery(), 13, self.digest)["status"], "verified")

    def test_marker_mismatch_and_cache_conflict_fail_closed(self):
        with self.assertRaises(ValueError):
            activate(self.state, self.delivery(), 13, "0" * 64)
        self.check_old()
        self.release(self.cache / "belt-13", 14)
        with self.assertRaises(ValueError):
            activate(self.state, self.delivery(), 13, self.digest)
        self.assertEqual(self.pointer.read_text(), "12\n")

    @unittest.skipIf(os.getuid() == 0, "root bypasses ancestor permissions")
    def test_pointer_publish_with_unsearchable_ancestor(self):
        outer = self.root / "outer"
        state = outer / "state"
        state.mkdir(parents=True)
        previous = os.open(".", os.O_RDONLY)
        try:
            os.chdir(state)
            outer.chmod(0o000)
            publish_pointer(Path("."), 13)
            self.assertEqual(Path("belt-release-current").read_text(), "13\n")
        finally:
            os.fchdir(previous)
            os.close(previous)
            outer.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
