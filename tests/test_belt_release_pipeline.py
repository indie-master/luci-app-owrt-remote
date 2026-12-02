"""Belt catalog, upstream intake, package identity and host inspection."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docker/hub"))
from belt_release import ASSETS, COMPATIBILITY, file_info, fingerprint, verify, verify_asset
import belt_fleet_update


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


pipeline = module("belt_candidate", "scripts/belt-release.py")
sync = module("belt_sync", "scripts/belt-upstream-sync.py")
host = module("belt_host", "tools/belt_host_preflight.py")


class BeltReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.private = self.root / "private"
        self.key = self.root / "public"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.private], check=True)
        subprocess.run(["openssl", "pkey", "-in", self.private, "-pubout", "-out", self.key], check=True)
        self.data = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
        self.data.update(schema=1, revision="a" * 40, docker_image_id="sha256:" + "a" * 64,
                         compatibility=COMPATIBILITY, assets={})
        for name in ASSETS:
            asset = self.root / name
            asset.write_text(name)
            self.data["assets"][name] = file_info(asset)

    def verify(self, **kwargs):
        path = self.root / "catalog"
        raw = json.dumps(self.data).encode()
        path.write_bytes(raw)
        pipeline.builder.sign(self.private, path)
        return verify(raw, (self.root / "catalog.sig").read_bytes(), self.key, **kwargs)

    def test_signature_asset_tamper_and_replay(self):
        key = fingerprint(self.key)
        self.assertEqual(self.verify(expected_key=key)["sequence"], 1)
        with self.assertRaisesRegex(ValueError, "signing key"):
            self.verify()
        with self.assertRaisesRegex(ValueError, "rolled back"):
            self.verify(expected_key=key, minimum=2)
        with self.assertRaisesRegex(ValueError, "reused"):
            self.verify(expected_key=key, minimum=1, previous_digest="b" * 64)
        payload = self.root / "belt-agent.tar.gz"
        payload.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "differs"):
            verify_asset(self.data, payload)

    def test_incompatible_protocol(self):
        self.data["compatibility"] = {**COMPATIBILITY, "hub_protocol": 2}
        with self.assertRaisesRegex(ValueError, "Incompatible"):
            self.verify(expected_key=fingerprint(self.key))

    def test_repeatable_fork_bundle_and_context_failure(self):
        first, second = self.root / "first", self.root / "second"
        pipeline.builder.prepare_bundle(first, 1, self.data["revision"])
        pipeline.builder.prepare_bundle(second, 1, self.data["revision"])
        self.assertEqual(pipeline.inventory(first), pipeline.inventory(second))
        for source in (first, second):
            pipeline.archive(source, source.with_suffix(".tar.gz"))
        self.assertEqual(first.with_suffix(".tar.gz").read_bytes(), second.with_suffix(".tar.gz").read_bytes())
        self.assertIn(b"1 " + b"a" * 40, (first / "files/usr/share/owrt-remote/belt-agent-build").read_bytes())
        self.assertNotIn(b"raw.githubusercontent.com", (first / "files/usr/lib/owrt-remote/panel-update.sh").read_bytes())
        self.assertNotIn("Сообщество", (first / "files/www/cgi-bin/owrt-remote").read_text())
        with self.assertRaises(ValueError):
            pipeline.builder.agent_source("# Incoming incompatible script")

    def test_signed_recovery_and_downgrade_on_temporary_router(self):
        from tests import test_v126_router_patch as stock

        fixture = stock.V126RouterPatchTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        public = fixture.device / "etc/owrt-remote/belt-agent-public-key.pem"
        public.write_bytes(self.key.read_bytes())

        def use_release(sequence):
            fixture.stage = self.root / str(sequence)
            pipeline.builder.prepare_bundle(fixture.stage, sequence, "a" * 40)
            for name in ("local.manifest", "router-update.manifest"):
                pipeline.builder.sign(self.private, fixture.stage / name)

        use_release(2)
        result = fixture.action("install")
        self.assertEqual(result.returncode, 0, result.stderr)
        backup = fixture.device / "etc/owrt-remote/belt-fork-2-backup"
        (backup / "complete").rename(backup / "pending")
        result = fixture.action("recover")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((fixture.device / "usr/sbin/owrt-remote").read_bytes(),
                         fixture.previous["usr/sbin/owrt-remote"])
        fixture.preserved()
        self.assertFalse((backup / "pending").exists())
        self.assertIn("2 ", (fixture.device / "etc/owrt-remote/belt-release-sequence").read_text())
        use_release(1)
        result = fixture.action("install")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"downgrade", result.stderr)
        fixture.preserved()

    def test_fleet_pin_is_required_and_package_is_verified_before_execution(self):
        args = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"]
        with self.assertRaisesRegex(ValueError, "known_hosts"):
            belt_fleet_update.strict_ssh(args, self.root)
        (self.root / "belt-known_hosts").write_text("trusted fixture\n")
        pinned = belt_fleet_update.strict_ssh(args, self.root)
        self.assertIn("StrictHostKeyChecking=yes", pinned)
        self.assertNotIn("UserKnownHostsFile=/dev/null", pinned)
        agent = self.root / "agent"
        pipeline.builder.prepare_bundle(agent, 1, self.data["revision"])
        for name in ("local.manifest", "router-update.manifest"):
            pipeline.builder.sign(self.private, agent / name)
        archive = self.root / "bundle.tar.gz"
        pipeline.archive(agent, archive)
        _, script = belt_fleet_update.prepare_script({
            "id": "test", "vless_uuid": "fake-a", "ssh_vless_uuid": "fake-b"
        }, "123def-0", self.data, archive.read_bytes())
        self.assertLess(script.index("Insufficient Flash"), script.index('mkdir "$stage"'))
        self.assertLess(script.index("sha256sum -c"), script.index("tar -x"))
        self.assertLess(script.index("openssl pkeyutl -verify"), script.index("sh ./install.sh"))
        self.assertEqual(subprocess.run(["sh", "-n"], input=script, text=True).returncode, 0)


class SyncAndHostTests(unittest.TestCase):
    def test_same_release_downgrade_and_changed_ref(self):
        known = json.loads((ROOT / "deploy/belt/upstream-lock.json").read_text())
        self.assertEqual(sync.classify(known, known), "unchanged")
        self.assertEqual(sync.classify(dict(known, tag="v127-r1"), known), "new")
        with self.assertRaisesRegex(ValueError, "downgrade"):
            sync.classify(dict(known, tag="v125-r2"), known)
        with self.assertRaisesRegex(ValueError, "changed"):
            sync.classify(dict(known, commit="9" * 40), known)

    def test_synthetic_source_delta_and_conflict(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            sync.git("init", "-q", cwd=path)
            def commit(text):
                (path / "source").write_text(text)
                sync.git("add", "source", cwd=path)
                sync.git("-c", "user.name=Test", "-c", "user.email=test@example.test",
                         "commit", "-qm", "snapshot", cwd=path)
                return sync.git("rev-parse", "HEAD", cwd=path).decode().strip()
            base = commit("old upstream\n")
            newer = commit("new upstream\n")
            delta = sync.git("diff", "--binary", base, newer, cwd=path)
            sync.git("checkout", "-q", "--detach", base, cwd=path)
            sync.apply_delta(path, delta)
            self.assertEqual((path / "source").read_text(), "new upstream\n")
            sync.git("reset", "--hard", base, cwd=path)
            commit("fork changed same line\n")
            with self.assertRaisesRegex(ValueError, "conflict"):
                sync.apply_delta(path, delta)

    def test_versions_preserve_default_python_floor(self):
        self.assertFalse(host.version_ok("3.8.10", "3.10"))
        self.assertTrue(host.version_ok("3.10.12", "3.10"))
        self.assertTrue(host.version_ok("containerd github.com/containerd/containerd v2.1.5", "1.6"))
        self.assertTrue(host.version_ok("OpenSSH_8.2p1 Ubuntu", "8.2"))
        self.assertFalse(host.version_ok("OpenSSL 1.1.1f", "3.0"))
