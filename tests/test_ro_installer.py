"""Shared installer planning, signed public inventory and transaction guards."""
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from tests import test_host_policy as shell
from tools import ro_retention

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "scripts/belt-agent"


class InstallerTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.shell = shlex.split(os.environ.get("RO_TEST_ASH", "sh"))

    def test_public_signer_binds_a_separate_key_and_exact_ci_inventory(self):
        release = runpy.run_path(str(ROOT / "scripts/ro-release.py"))
        stage = self.root / "agent"
        revision = "a" * 40
        release["builder"].prepare_bundle(stage, 10, revision)
        signer = Ed25519PrivateKey.generate()
        pin = hashlib.sha256(signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        output = self.root / "distribution"
        output.mkdir()
        with self.assertRaisesRegex(ValueError, "independently pinned"):
            release["public_distribution"](stage, {"revision": revision, "sequence": 10}, signer, "0" * 64, output)
        release["public_distribution"](stage, {"revision": revision, "sequence": 10}, signer, pin, output)
        proof = (output / "ro-distribution.manifest").read_bytes()
        signer.public_key().verify((output / "ro-distribution.manifest.sig").read_bytes(), proof)
        archive = output / "ro-agent.tar.gz"
        self.assertEqual(proof.decode().splitlines(), [f"10 {revision}", ro_retention.checksum(archive)])
        with tarfile.open(archive, "r:gz") as bundle:
            inventory = bundle.extractfile("router-update.manifest").read()
            signer.public_key().verify(bundle.extractfile("router-update.manifest.sig").read(), inventory)
            self.assertIn(b"0755 usr/bin/ro", inventory)
            self.assertIn(pin.encode(), bundle.extractfile("install.sh").read())
            self.assertIn(pin.encode(), bundle.extractfile("recovery.sh").read())
        subprocess.run(self.shell + ["-n", output / "public-install.sh"], check=True)
        help_text = subprocess.check_output(self.shell + [stage / "files/usr/bin/ro", "help"], text=True)
        for word in ("status", "doctor", "connect", "update", "logs", "restart"):
            self.assertIn(word, help_text)

    def test_preflight_validates_feeds_and_refuses_destructive_package_plan(self):
        conf = self.root / "opkg.conf"
        conf.write_text("option check_signature\nsrc/gz core https://downloads.openwrt.org/releases/24.10.5/packages/mipsel_24kc/base\n")
        source = (ASSETS / "installer-preflight.sh").read_text().replace("/etc/opkg", str(self.root / "opkg"))
        script = source + """
ro_release=24.10.5; ro_abi=mipsel_24kc; ro_target=ramips/mt7621
command() {
    case "$2" in openssl) [ -e "$FIXTURE/installed" ];; *) return 0;; esac
}
opkg() {
    printf '%s\n' "$*" >>"$FIXTURE/events"
    case "$1" in
      update) [ "$CASE" != fetch_failed ];;
      install) : >"$FIXTURE/installed";;
      --noaction)
        if [ "$CASE" = destructive ]; then echo 'Upgrading an-existing-package'; else echo 'Installing openssl-util (1.0)'; fi;;
    esac
}
ro_dependencies "$FIXTURE"
"""
        def run(mode):
            events = self.root / "events"
            events.write_text("")
            (self.root / "installed").unlink(missing_ok=True)
            result = subprocess.run(self.shell, input=script, text=True, capture_output=True,
                                    env={**os.environ, "FIXTURE": str(self.root), "CASE": mode})
            return result, events.read_text().splitlines()

        okay, events = run("good")
        self.assertEqual(okay.returncode, 0, okay.stderr)
        self.assertEqual(events, ["update", "--noaction install openssl-util", "install openssl-util"])
        self.assertIn("INFO [RO_PACKAGE_PLAN] openssl-util", okay.stdout)
        failed, events = run("destructive")
        self.assertIn("RO_PACKAGE_PLAN", failed.stderr)
        self.assertNotIn("install openssl-util", events)
        failed, events = run("fetch_failed")
        self.assertIn("RO_FEEDS", failed.stderr)
        self.assertEqual(events, ["update"])
        conf.write_text(conf.read_text().replace("/releases/24.10.5/", "/releases/23.05.6/"))
        failed, events = run("good")
        self.assertIn("RO_FEEDS", failed.stderr)
        self.assertEqual(events, [])

    def test_retention_accepts_only_archive_bound_historical_image(self):
        archive = self.root / "bridge-image.tar"
        config = b'{"os":"linux","architecture":"amd64"}'
        digest = hashlib.sha256(config).hexdigest()
        image = "sha256:" + digest
        with tarfile.open(archive, "w") as tar:
            for name, content in ((digest + ".json", config),
                                  ("manifest.json", json.dumps([{"Config": digest + ".json"}]).encode())):
                entry = tarfile.TarInfo(name)
                entry.size = len(content)
                tar.addfile(entry, io.BytesIO(content))
        for i in range(2):
            checkpoint = self.root / f"v126-checkpoint.test{i}"
            checkpoint.mkdir()
            (checkpoint / "phase").write_text("committed")
            (checkpoint / "upgrade.json").write_text(json.dumps({
                "candidate": "sha256:" + "a" * 64, "previous": "sha256:" + "b" * 64,
                "rollback": image if i == 0 else "sha256:" + "c" * 64,
            }))
            if i == 0:
                archive.rename(checkpoint / archive.name)
                archive = checkpoint / archive.name
                os.utime(checkpoint / "upgrade.json", (1, 1))
                (checkpoint / "archives.json").write_text(json.dumps({archive.name: ro_retention.checksum(archive)}))

        def docker(*args):
            if args[:2] == ("image", "ls"):
                return image if len(args) == 4 else ""
            return json.dumps([{"Size": 17}])

        with patch.object(ro_retention, "container_references", return_value=(set(), set())), \
                patch.object(ro_retention, "docker", side_effect=docker):
            policy = ro_retention.plan(self.root, 1, 1)
            self.assertEqual(policy["images"], [(image, 17)])
            self.assertEqual(policy["files"][0][0], "v126-checkpoint.test0/bridge-image.tar")


@unittest.skipUnless(shell.SH, "POSIX shell required")
class SignedTransactionTests(unittest.TestCase):
    config = shell.RouterShellTests.config
    run_shell = shell.RouterShellTests.run_shell

    def setUp(self):
        shell.RouterShellTests.setUp(self)
        module = runpy.run_path(str(ROOT / "scripts/prepare-belt-v126-agent.py"))
        upstream = (ROOT / "files/usr/sbin/owrt-remote").read_text()
        source = module["transaction_agent_source"](module["agent_source"](upstream))
        self.agent = source.split('cmd="${1:-help}"')[0]
        self.agent = self.agent.replace("/etc/owrt-remote", str(self.directory / "etc/owrt-remote"))
        self.agent = self.agent.replace("/tmp/owrt-remote-panel-update", str(self.directory / "update"))

    def test_trial_heartbeat_does_not_restart_or_dispatch_commands(self):
        self.config(hub_url="https://hub.example", hub_token="fixture-token", wan_direct="1")
        result = self.run_shell(r"""
mkdir -p "$TEST_ROOT/update/lock"
wan_prepare() { return 0; }
wan_recover_xray() { touch "$TEST_ROOT/competition"; }
tachyon_reconcile_xray() { touch "$TEST_ROOT/competition"; }
xray_control_dispatch() { touch "$TEST_ROOT/competition"; }
heartbeat_json() { printf '{}'; }
post_json() { printf '{"ok":true}'; }
send_heartbeat >/dev/null || exit 11
heartbeat_self_heal || exit 12
test ! -e "$TEST_ROOT/competition" || exit 13
test ! -e "$TEST_ROOT/owrt-remote-heartbeat.fail" || exit 14
""")
        self.assertEqual(result.returncode, 0, result.stderr)
