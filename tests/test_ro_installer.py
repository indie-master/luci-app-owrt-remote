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
        source = (ASSETS / "session.sh").read_text() + (ASSETS / "installer-preflight.sh").read_text().replace("/etc/opkg", str(self.root / "opkg"))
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

    def test_broken_busybox_applet_uses_verified_session_backend(self):
        # Exercise argv and inherited descriptors, even with a false-positive command -v.
        script = (ASSETS / "session.sh").read_text().replace("/bin/busybox", "/missing/busybox")
        native = self.root / "setsid"
        native.write_text("#!/bin/sh\necho 'setsid: applet not found' >&2\nexit 127\n")
        native.chmod(0o700)
        helper = self.root / "lua"
        script = script.replace("/usr/bin/lua", str(helper))
        probe = 'set -eu\n' + script + '\nro_session_select || exit 3; echo "$ro_backend"\n'
        env = {**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}"}
        def run():
            return subprocess.run(self.shell, input=probe, text=True, env=env, capture_output=True, timeout=5)
        self.assertEqual(run().returncode, 3)
        helper.write_text("#!/bin/sh\nshift\nexec /bin/sh \"$@\"\n")
        helper.chmod(0o700)
        self.assertEqual(run().returncode, 3)  # No actual session isolation.
        helper.write_text("#!/bin/sh\nshift\nexec python3 -c 'import os,sys; os.setsid(); os.execv(\"/bin/sh\", [\"sh\", *sys.argv[1:]])' \"$@\"\n")
        self.assertEqual(run().stdout.strip(), "nixio")

    def test_fresh_panel_key_rollback_preserves_existing_credentials(self):
        hooks = (ASSETS / "fresh.sh").read_text().split("fresh_panel_key() {", 1)[1].split("fresh_apply() {")[0]
        script = """set -eu
safe() { [ ! -L "$1" ] || exit 1; }
die() { exit 1; }
digest() { sha256sum "$1" | cut -d' ' -f1; }
backup=$FIXTURE
fresh_panel_key() {""" + hooks.replace("/etc/owrt-remote/web.key", "$FIXTURE/web.key")
        key = self.root / "web.key"
        def run(action):
            return subprocess.run(self.shell, input=script + action, text=True, capture_output=True,
                                  env={**os.environ, "FIXTURE": str(self.root)}, timeout=10)
        self.assertEqual(run("fresh_panel_key").returncode, 0)
        self.assertRegex(key.read_text().strip(), r"^[a-f0-9]{32}$")
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(run("fresh_restore_panel_key").returncode, 0)
        self.assertFalse(key.exists())
        key.write_text("existing")
        key.chmod(0o600)
        # A non-root test account stands in for device root.
        script = script.replace('$3=="0"', f'$3=="{os.getuid()}"')
        self.assertNotIn("stat -c", script)
        key.chmod(0o644)
        self.assertNotEqual(run("fresh_panel_key").returncode, 0)
        self.assertEqual(key.read_text(), "existing")
        key.chmod(0o600)
        self.assertEqual(run("fresh_panel_key; fresh_restore_panel_key").returncode, 0)
        self.assertEqual(key.read_text(), "existing")
        key.unlink()
        key.symlink_to(self.root / "missing")
        self.assertNotEqual(run("fresh_panel_key").returncode, 0)

    def test_mobile_observer_reports_only_terminal_result_and_keeps_worker_alive(self):
        observer = (ASSETS / "install-progress.sh").read_text().replace('[ ! -t 1 ]', 'false')
        script = """set -eu
root=$FIXTURE; tmp=$root/scratch; mkdir -p "$tmp"
exec 8</dev/null 9</dev/null
""" + observer + """
printf '%s\\n' "$STATE" >"$root/result"
sleep 5 &
child=$!
rc=0
ro_follow_install "$child" || rc=$?
kill -0 "$child" || exit 11
kill "$child"
exit "$rc"
"""
        for state, code in [("PASS. confirmed", 0), ("FAIL bad", 1), ("HOLD. verify", 1)]:
            proc = subprocess.run(self.shell, input=script, text=True, capture_output=True, timeout=8,
                                  env={**os.environ, "FIXTURE": str(self.root), "STATE": state,
                                       "RO_INSTALL_DETACH": "0"})
            self.assertEqual(proc.returncode, code)
            self.assertIn(state, proc.stdout + proc.stderr)

    def test_post_acceptance_catalog_is_advisory_and_redacted(self):
        worker = (ASSETS / "mobile-worker.sh").read_text()
        self.assertLess(worker.index('if post finish'), worker.index('$(catalog_summary)'))
        source = worker[worker.index("catalog_summary() {"):worker.index("post() {")]
        for status, expected in (("current", "актуальна"), ("available", "обновление"),
                                 ("unexpected-details", "WARN"), ("", "WARN")):
            script = """set -eu
sh() { echo private >&2; [ "$2" = check ] || exit 1; echo "$STATE"; }
jsonfilter() { cat; }
""" + source + 'catalog_summary\n'
            proc = subprocess.run(self.shell, input=script, text=True, capture_output=True,
                                  env={**os.environ, "STATE": status}, timeout=5, check=True)
            self.assertIn(expected, proc.stdout)
            self.assertNotIn("unexpected-details", proc.stdout)
            self.assertEqual(proc.stderr, "")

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
