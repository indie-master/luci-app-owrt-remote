"""Client status and release discovery without any live router or HUB."""
import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import tempfile
import unittest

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
print(*obj, sep='\\n') if wildcard else print(obj)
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


if __name__ == "__main__":
    unittest.main()
