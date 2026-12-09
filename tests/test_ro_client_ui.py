"""Client status and release discovery without any live router or HUB."""
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import runpy
import shlex
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.parse import urlencode
from unittest import mock
from urllib.error import HTTPError

from tests.hub_http_fixture import HubHttpFixture, hub

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "scripts/belt-agent"


class ClientOverviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for directory in ("tmp", "etc/init.d", "etc/owrt-remote", "usr/share/owrt-remote", "bin"):
            (self.root / directory).mkdir(parents=True)
        self.write("usr/share/owrt-remote/belt-agent-build", "9 " + "a" * 40 + "\n")
        self.write("usr/share/owrt-remote/panel-version", "126 10\n")
        self.write("usr/share/owrt-remote/product-versions.json",
                   '{"product_version":"0.1.0-preview.4","agent_version":"0.1.1"}')
        self.write("etc/init.d/owrt-remote", "#!/bin/sh\nexit 0\n", executable=True)
        configured_jsonfilter = os.environ.get("RO_TEST_JSONFILTER")
        if configured_jsonfilter:
            self.write("bin/jsonfilter", '#!/bin/sh\nexec ' + shlex.quote(configured_jsonfilter) + ' "$@"\n', executable=True)
        else:
            self.write("bin/jsonfilter", """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
obj = json.load(open(args[1]) if args[0] == '-i' else sys.stdin)
path = args[-1][2:]
wildcard = path.endswith('[*]')
for part in path.removesuffix('[*]').split('.'):
    obj = obj[part]
print(*obj, sep='\\n') if wildcard else print(json.dumps(obj) if isinstance(obj, bool) else obj)
""", executable=True)
        self.write("bin/curl", "#!/bin/sh\n: > " + shlex.quote(str(self.root / "network-called")) + "\nexit 1\n",
                   executable=True)
        self.env = {**os.environ, "PATH": f"{self.root}/bin:{os.environ['PATH']}", "OWRT_PANEL_ROOT": str(self.root)}
        self.shell = shlex.split(os.environ.get("RO_TEST_ASH", "sh"))

    def write(self, name, data, *, executable=False):
        target = self.root / name
        target.write_text(data)
        if executable:
            target.chmod(0o700)
        return target

    def test_local_status_preserves_distinct_versions_and_does_not_infer_reverse(self):
        heartbeat = self.write("tmp/owrt-remote-heartbeat-last",
                               "endpoint=https://hub.example; attempt=1/3; rc=0; reason=ok; elapsed_ms=2;\n")
        self.write("bin/agent", """#!/bin/sh
case "$1" in xray-status) echo running;; xray-version) echo 'Xray 26.10.21 Custom';; esac
""", executable=True)
        command = (f'AGENT={self.root}/bin/agent; uci_get() {{ echo https://hub.example; }}\n'
                   "http_json() { printf 'Content-Type: application/json\\r\\n\\r\\n'; }\n")
        source = (ASSETS / "client-overview.sh").read_text()
        for path in ("/usr/share/owrt-remote", "/etc/init.d/owrt-remote", "/tmp/owrt-remote"):
            source = source.replace(path, f"{self.root}{path}")
        def status():
            raw = subprocess.check_output(self.shell + ["-c", command + source + "\nclient_overview_json"],
                                          text=True, env=self.env)
            return json.loads(raw.split("\n\n", 1)[1])
        actual = status()
        self.assertEqual((actual["product"], actual["agent_version"], actual["upstream"], actual["sequence"],
                          actual["xray_version"]), ("0.1.0-preview.4", "0.1.1", "v126-r10", "9", "26.10.21"))
        self.assertEqual((actual["agent"], actual["xray"], actual["hub"]), ("running", "running", "acknowledged"))
        self.assertNotIn("reverse", actual)
        self.assertNotIn("hub.example", str(actual))
        heartbeat.write_text("endpoint=https://hub.example; attempt=1/3; rc=60; reason=tls_verification_failed; elapsed_ms=2;\n")
        self.assertEqual(status()["hub"], "tls")
        heartbeat.unlink()
        self.assertEqual(status()["hub"], "unknown")

    def test_reverse_observations_roundtrip_through_local_cgi(self):
        stage = self.root / "stage"
        build = runpy.run_path(str(ROOT / "scripts/prepare-belt-v126-agent.py"))["prepare_bundle"]
        build(stage, 10, "a" * 40)
        cgi = (stage / "files/www/cgi-bin/owrt-remote").read_text()
        agent = (stage / "files/usr/sbin/owrt-remote").read_text()
        self.assertIn('"reverse_observations": true', agent)
        self.assertIn("reverse_ssh", cgi)
        self.assertIn("reverseCard", (stage / "files/www/luci-static/resources/view/owrt_remote.js").read_text())
        key = self.write("etc/owrt-remote/web.key", "synthetic-web-key")
        binary = self.write("bin/agent", "#!/bin/sh\necho running\n", executable=True)
        self.write("bin/uci", """#!/bin/sh
for field; do :; done
case "$field" in
*.hub_url) echo https://hub.example ;;
*.router_id) echo synthetic-router ;;
*.heartbeat_interval) echo 30 ;;
*) exit 1 ;;
esac
""", executable=True)
        clock = self.write("uptime", "100.00 0.00\n")
        heartbeat = self.write("tmp/owrt-remote-heartbeat-last",
                               "endpoint=https://hub.example; attempt=1/2; rc=0; reason=ok; elapsed_ms=2;\n")

        def fixture_paths(source):
            return (source.replace("/proc/uptime", str(clock))
                    .replace("/tmp/owrt-remote", str(self.root / "tmp/owrt-remote"))
                    .replace("/usr/share/owrt-remote", str(self.root / "usr/share/owrt-remote"))
                    .replace("/etc/init.d/owrt-remote", str(self.root / "etc/init.d/owrt-remote")))

        panel = self.write("bin/cgi", fixture_paths(cgi))
        receipt = self.root / "response"
        request = self.write("request", json.dumps({
            "id": "synthetic-router", "agent_identity": hashlib.sha256(b"").hexdigest()
        }))
        writer = agent[agent.index("client_heartbeat_binding()"):agent.index("send_heartbeat()")]
        writer = fixture_paths(writer)

        def record(observation, *, endpoint="https", ignored=False):
            receipt.write_text(json.dumps({"ok": True, "reverse_observations": observation,
                                           "heartbeat_ignored": ignored}))
            command = ('uci_get() { echo synthetic-router; }\n' + writer +
                       '\nclient_heartbeat_record "$1" "$2" "$3" https://hub.example "$4"')
            subprocess.run(self.shell + ["-c", command, "fixture", receipt, self.root / "tmp",
                                         endpoint + "://hub.example", request], env=self.env, check=True)

        def render(action=None):
            query = urlencode({"key": key.read_text(), **({"action": action} if action else {})})
            raw = subprocess.check_output(self.shell + [panel], text=True,
                                          env={**self.env, "QUERY_STRING": query, "KEY_FILE": str(key),
                                               "AGENT": str(binary)})
            return raw.split("\n\n", 1)[1]

        def channels(state):
            return state["reverse_luci"], state["reverse_ssh"]

        pairs = (("available", "available"), ("failed", "available"), ("available", "failed"), ("failed", "failed"))
        for luci, ssh in pairs:
            record({"checked_at": 1760000000, "age": 1, "luci": luci, "ssh": ssh})
            result = json.loads(render("overview"))
            self.assertEqual(channels(result), (luci, ssh))
            self.assertEqual(result["reverse_checked_at"], "2025-10-09 08:53:20 UTC")
            rendered = render()
            for channel, state in (("LuCI", luci), ("SSH", ssh)):
                tone, label = ("good", "Доступен") if state == "available" else ("bad", "Ошибка проверки")
                self.assertIn(f'class="metric {tone}"><span>{channel} (обратный канал)</span><strong>{label}',
                              rendered)
            self.assertIn(result["reverse_checked_at"], rendered)

        sample = {"checked_at": 1760000000, "age": 1, "luci": "available", "ssh": "available"}
        record(sample, endpoint="http")
        self.assertEqual(channels(json.loads(render("overview"))), ("unknown", "unknown"))
        record(sample, ignored=True)
        self.assertEqual(channels(json.loads(render("overview"))), ("unknown", "unknown"))
        record(sample)
        heartbeat.write_text("endpoint=https://hub.example; attempt=1/2; rc=7; reason=connect_failed; elapsed_ms=2;\n")
        offline = json.loads(render("overview"))
        self.assertEqual((offline["hub"], channels(offline)), ("network", ("unknown", "unknown")))
        self.assertTrue(offline["reverse_checked_at"])
        self.assertTrue(offline["heartbeat_at"])
        heartbeat.write_text("endpoint=https://hub.example; attempt=1/2; rc=0; reason=ok; elapsed_ms=2;\n")
        record({**sample, "age": 120})
        stale = json.loads(render("overview"))
        self.assertEqual((stale["hub"], channels(stale)), ("acknowledged", ("unknown", "unknown")))
        self.assertEqual(stale["reverse_checked_at"], offline["reverse_checked_at"])
        clock.write_text("220.00 0.00\n")
        stale = json.loads(render("overview"))
        self.assertEqual((stale["hub"], channels(stale)), ("stale", ("unknown", "unknown")))
        self.assertEqual(stale["reverse_checked_at"], offline["reverse_checked_at"])
        record(None)
        legacy_hub = json.loads(render("overview"))
        self.assertEqual((legacy_hub["hub"], channels(legacy_hub)), ("acknowledged", ("unknown", "unknown")))
        self.assertFalse(legacy_hub["reverse_checked_at"])
        request.write_text(json.dumps({"id": "synthetic-router", "agent_identity": "previous-registration"}))
        record(sample)
        previous_identity = json.loads(render("overview"))
        self.assertEqual(channels(previous_identity), ("unknown", "unknown"))
        self.assertFalse(previous_identity["reverse_checked_at"])
        self.assertFalse((self.root / "network-called").exists())

    def test_hub_probes_http_and_ssh_without_authentication(self):
        from belt_fleet_update import ReverseObservations

        class LuCI(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(self.server.code)
                self.end_headers()

        class SSH(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.sendall(self.server.banner)

        with http.server.HTTPServer(("127.0.0.1", 0), LuCI) as httpd, \
                socketserver.TCPServer(("127.0.0.1", 0), SSH) as sshd:
            servers = (httpd, sshd)
            threads = [threading.Thread(target=server.serve_forever) for server in servers]
            for thread in threads:
                thread.start()
            try:
                row = {"id": "test", "vless_uuid": "test-luci", "ssh_vless_uuid": "test-ssh",
                       "entry_port": httpd.server_port, "ssh_entry_port": sshd.server_address[1]}
                for status, banner in ((403, b"SSH-2.0-fixture\r\n"), (503, b"SSH-2.0-fixture\r\n"),
                                       (200, b"invalid\r\n"), (503, b"invalid\r\n")):
                    httpd.code, sshd.banner = status, banner
                    observations = ReverseObservations()
                    self.assertIsNone(observations.observe(row))
                    deadline = time.monotonic() + 3
                    while (sample := observations.observe(row)) is None and time.monotonic() < deadline:
                        time.sleep(.01)
                    self.assertIsNotNone(sample)
                    self.assertEqual(sample["luci"], "available" if status in (200, 403) else "failed")
                    self.assertEqual(sample["ssh"], "available" if banner.startswith(b"SSH") else "failed")
                    self.assertGreater(sample["checked_at"], 0)
                    self.assertIsNone(observations.observe({**row, "ssh_vless_uuid": "replaced"}))
            finally:
                for server, thread in zip(servers, threads):
                    server.shutdown()
                    thread.join()

    def test_offer_requires_signature_pin_version_and_compatible_platform(self):
        private = self.root / "test-key"
        public = self.root / "etc/owrt-remote/belt-agent-public-key.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", private], check=True)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True)
        der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", public, "-outform", "DER"])
        updater = self.write("bin/updater", (ASSETS / "panel-update.sh").read_text()
                             .replace("@RO_TRUST_SHA256@", hashlib.sha256(der).hexdigest()))
        def offer():
            raw = subprocess.check_output(self.shell + [updater, "cached"], env=self.env)
            self.assertFalse((self.root / "network-called").exists())
            return json.loads(raw)
        self.assertEqual(offer()["status"], "idle")
        catalog = self.write("catalog", json.dumps({
            "schema": 1, "channel": "stable", "sequence": 10, "revision": "b" * 40, "upstream_tag": "v126-r10",
            "compatibility": {"package_format": 1, "hub_protocol": 1, "openwrt": ["23.05", "24.10"]},
        }))

        def cache(*, tamper=False):
            signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-inkey", private,
                                                 "-rawin", "-in", catalog])
            self.write("tmp/owrt-remote-belt-catalog", json.dumps({
                "catalog": base64.b64encode(catalog.read_bytes() + (b" " if tamper else b"")).decode(),
                "signature": base64.b64encode(signature).decode(),
            }))
        cache()
        for version in ("23.05.5", "24.10.5"):
            for abi in ("aarch64_cortex-a53", "mipsel_24kc"):
                self.write("etc/openwrt_release", f"DISTRIB_RELEASE='{version}'\nDISTRIB_ARCH='{abi}'\n")
                self.assertEqual(offer()["available_sequence"], "10")
        self.write("etc/openwrt_release", "DISTRIB_RELEASE='24.10.5'\nDISTRIB_ARCH='x86_64'\n")
        self.assertEqual(offer()["available_sequence"], "")
        self.write("etc/openwrt_release", "DISTRIB_RELEASE='24.10.5'\nDISTRIB_ARCH='mipsel_24kc'\n")
        cache(tamper=True)
        self.assertEqual(offer()["available_sequence"], "")
        cache()
        self.write("usr/share/owrt-remote/belt-agent-build", "11 " + "b" * 40 + "\n")
        self.assertEqual(offer()["status"], "local_newer")
        self.write("usr/share/owrt-remote/belt-agent-build", "10 " + "b" * 40 + "\n")
        self.assertEqual(offer()["status"], "current")
        self.write("tmp/owrt-remote-belt-catalog.failed", "")
        self.assertEqual(offer()["status"], "failed")

    def test_built_panel_and_default_removal_preserve_configuration(self):
        stage = self.root / "stage"
        runpy.run_path(str(ROOT / "scripts/prepare-belt-v126-agent.py"))["prepare_bundle"](stage, 9, "a" * 40)
        cgi = stage / "files/www/cgi-bin/owrt-remote"
        subprocess.run(self.shell + ["-n", cgi], check=True)
        source = cgi.read_text()
        self.assertNotIn("render_donate_page", source)
        self.assertLess(source.index('if ! authorized; then'), source.index('if [ "$action" = overview ]'))
        agent = (stage / "files/usr/sbin/owrt-remote").read_text()
        # The normal process selector also sees other command lines that mention
        # Xray and its profile. The UI must verify the executable before saying running.
        agent = agent.replace('cmd="${1:-help}"', 'xray_pids() { echo "$$"; }\n'
                              'xray_bin_path() { echo /nonexistent/fixture-xray; }\n'
                              'cmd="${1:-help}"')
        fixture_agent = self.write("bin/fixture-agent", agent)
        self.assertEqual(subprocess.check_output(self.shell + [fixture_agent, "xray-status"],
                                                 env=self.env, text=True).strip(), "stopped")
        config = self.root / "etc/config"
        config.mkdir()
        protected = [self.write(f"etc/config/{name}", f"fixture for {name}")
                     for name in ("owrtremote", "network", "firewall")]
        self.write("etc/config/owrtremote", "config main main\n option hub_token 'fixture-token'\n")
        protected.append(self.write("etc/owrt-remote/web.key", "synthetic-web-key"))
        before = {path: path.read_bytes() for path in protected}
        self.write("etc/init.d/owrt-remote", "#!/bin/sh\nexit 0\n", executable=True)
        (self.root / "www/cgi-bin").mkdir(parents=True)
        self.write("www/cgi-bin/owrt-remote", source)
        subprocess.run(self.shell + [ROOT / "uninstall.sh"], env={**self.env, "ROOT": str(self.root)},
                       stdout=subprocess.DEVNULL, check=True)
        self.assertFalse((self.root / "www/cgi-bin/owrt-remote").exists())
        self.assertFalse((self.root / "etc/init.d/owrt-remote").exists())
        self.assertEqual({path: path.read_bytes() for path in protected}, before)


class ReverseHeartbeatTests(HubHttpFixture):
    def setUp(self):
        docker_mode = mock.patch.object(hub, "DOCKER_RUNTIME", True)
        docker_mode.start()
        self.addCleanup(docker_mode.stop)
        super().setUp()
        from belt_token_bridge import ensure_roster
        with self.app.conn() as conn:
            ensure_roster(conn)

    def test_only_opted_in_accepted_and_individually_authenticated_heartbeats_report(self):
        sample = {"luci": "available", "ssh": "failed", "checked_at": 1760000000, "age": 1}
        observe = mock.Mock(return_value=sample)
        test_agent = {"id": "main", "xray": "running", "agent_boot_id": "00000000-0000-4000-8000-000000000001",
                      "sample_uptime_ms": 1000}

        def reply(payload, agent=True):
            try:
                raw, _ = self.request("/api/heartbeat", payload, agent=agent, cookie=False)
            except HTTPError as exc:
                if exc.code != 401:
                    self.fail(exc.read().decode())
                raise
            return json.loads(raw)

        with (mock.patch.object(self.app.reverse_observations, "observe", observe),
              mock.patch.object(hub.Handler, "request_scheme", return_value="https")):
            old = reply(test_agent)
            self.assertTrue(old["ok"])
            self.assertNotIn("reverse_observations", old)
            observe.assert_not_called()
            self.assertTrue(reply({**test_agent, "reverse_observations": True})["heartbeat_ignored"])
            observe.assert_not_called()
            new = {**test_agent, "sample_uptime_ms": 2000, "reverse_observations": True}
            with self.assertRaises(HTTPError) as error:
                reply(new, False)
            self.assertEqual(error.exception.code, 401)
            observe.assert_not_called()
            self.assertEqual(reply(new)["reverse_observations"], sample)
            self.assertEqual(observe.call_args.args[0]["id"], "main")


if __name__ == "__main__":
    unittest.main()
