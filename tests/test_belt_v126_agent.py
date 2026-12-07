"""Router Orchestrator fork signing and rendering on an isolated local filesystem."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import unittest

from tests import test_host_policy as shell
from tests import test_v126_router_patch as stock

ROOT = shell.ROOT
spec = importlib.util.spec_from_file_location("belt_agent_builder", ROOT / "scripts/prepare-belt-v126-agent.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class SignedAgentTests(unittest.TestCase):
    # Reuse the stock updater's installation/rollback filesystem fixture.
    setUp = stock.V126RouterPatchTests.setUp
    action = stock.V126RouterPatchTests.action
    preserved = stock.V126RouterPatchTests.preserved

    def bundle(self):
        self.stage = self.base / "belt-bundle"
        key = self.base / "fork.key"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
        trust = self.device / "etc/owrt-remote/belt-agent-public-key.pem"
        subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", trust], check=True)
        builder.build(self.stage, key)
        return trust

    def test_signed_bundle_updates_and_rolls_back_without_touching_state(self):
        self.bundle()
        old_agent = subprocess.check_output(
            ["git", "show", f"{builder.BELT_BASE}:files/usr/sbin/owrt-remote"], cwd=ROOT)
        (self.device / "usr/sbin/owrt-remote").write_bytes(old_agent)
        journal = self.device / "etc/owrt-remote/logs"
        journal.mkdir()
        (journal / "existing").write_bytes(b"old GLOBAL LOGS")
        logs = journal / "existing"
        upstream = self.device / "etc/owrt-remote/panel-update-public-key.pem"
        pin = upstream.read_bytes()
        result = self.action("install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.preserved()
        self.assertEqual(logs.read_bytes(), b"old GLOBAL LOGS")
        updated = self.device / "usr/sbin/owrt-remote"
        self.assertIn(b"sync_global_logs()", updated.read_bytes())
        result = self.action("rollback")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(updated.read_bytes(), old_agent)
        self.assertEqual(upstream.read_bytes(), pin)
        self.assertEqual(logs.read_bytes(), b"old GLOBAL LOGS")
        self.preserved()

    def test_pilot_without_new_profile_or_operator_approval_expires(self):
        hooks = (ROOT / "scripts/belt-agent/pilot.sh").read_text()
        script = hooks + r"""
sleep() { :; }
die() { echo "$1" >&2; exit 23; }
pilot_check_heartbeat() { :; }
digest() { printf checksum; }
jsonfilter() { printf wrong; }
uci_sha=checksum
xray_sha=checksum
xray_bin=fixture
pilot_confirm
"""
        result = subprocess.run(["sh", "-s"], input=script, text=True, capture_output=True,
                                env={**os.environ, "lock": str(self.device)}, timeout=10)
        self.assertEqual(result.returncode, 23)
        self.assertIn("restoring old agent", result.stderr)
        # Confirmation without the new live profile must also expire.
        result = subprocess.run(["sh", "-s"], input=script.replace(
            "sleep() { :; }", 'sleep() { touch "$lock/approve"; }'), text=True,
            capture_output=True, env={**os.environ, "lock": str(self.device)}, timeout=10)
        self.assertEqual(result.returncode, 23)

    def test_signature_from_different_key_and_tampered_agent_are_rejected(self):
        trust = self.bundle()
        public = trust.read_bytes()
        trust.write_bytes((self.device / "etc/owrt-remote/panel-update-public-key.pem").read_bytes())
        self.assertNotEqual(self.action("install").returncode, 0)
        trust.write_bytes(public)
        (self.stage / "files/usr/sbin/owrt-remote").write_bytes(b"untrusted bytes")
        self.assertNotEqual(self.action("install").returncode, 0)
        self.assertEqual((self.device / "usr/sbin/owrt-remote").read_bytes(), self.previous["usr/sbin/owrt-remote"])


class BeltRenderingTests(unittest.TestCase):
    setUp = shell.RouterShellTests.setUp
    config = shell.RouterShellTests.config
    run_shell = shell.RouterShellTests.run_shell

    def render(self, transport, enroll=False):
        self.agent = builder.agent_source((ROOT / "files/usr/sbin/owrt-remote").read_text()).split('cmd="${1:-help}"')[0]
        self.config(vps_host="belt.example.test", vps_sni="belt.example.test", vps_port="443",
                    vps_ws_path="/owrt-ws/", vps_transport=transport, wan_direct="0",
                    vless_uuid="11111111-1111-4111-8111-111111111111", reverse_tag="reverse-in",
                    ssh_vless_uuid="22222222-2222-4222-8222-222222222222", ssh_reverse_tag="reverse-in-ssh")
        return self.run_shell(('belt_tcp_enrolled() { return 0; }\n' if enroll else '') + 'render_client_config --preview')

    def test_wss_and_enrolled_tcp_keep_distinct_reverse_identities(self):
        for transport, enroll, security in (("ws", False, "tls"), ("tcp", True, "none"),
                                            ("tcp", False, "tls")):
            result = self.render(transport, enroll)
            self.assertEqual(result.returncode, 0, result.stderr)
            config = json.loads(result.stdout)
            a, b = [item for item in config["outbounds"] if item["protocol"] == "vless"]
            self.assertNotEqual(a["settings"]["id"], b["settings"]["id"])
            self.assertNotEqual(a["settings"]["reverse"]["tag"], b["settings"]["reverse"]["tag"])
            for out in (a, b):
                stream = out["streamSettings"]
                self.assertEqual(stream["network"], transport)
                self.assertEqual(stream["security"], security)
                if transport == "ws":
                    self.assertEqual(stream["wsSettings"]["path"], "/owrt-ws/")
                    self.assertIs(stream["tlsSettings"]["allowInsecure"], False)
            binary = os.environ.get("BELT_AGENT_TEST_XRAY_LEGACY" if security == "none" else "BELT_AGENT_TEST_XRAY")
            if binary:
                config_file = self.directory / "belt.json"
                config_file.write_text(result.stdout)
                checked = subprocess.run([binary, "run", "-test", "-config", config_file],
                                         capture_output=True, timeout=10)
                self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
