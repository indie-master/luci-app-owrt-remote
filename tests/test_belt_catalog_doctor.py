"""Exercise ro doctor after a Fleet update with real Ed25519 proof and empty /tmp."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "scripts/belt-agent"


class CatalogDoctorTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.shell = shlex.split(os.environ.get("RO_TEST_ASH", "sh"))
        for d in ("bin", "tmp", "etc/init.d", "etc/owrt-remote",
                  "usr/sbin", "usr/share/owrt-remote", "usr/lib/owrt-remote"):
            (self.root / d).mkdir(parents=True)
        self.env = dict(os.environ, PATH=f"{self.root}/bin:{os.environ['PATH']}",
                        OWRT_PANEL_ROOT=str(self.root), FIXTURE=str(self.root))
        self.write("usr/share/owrt-remote/belt-agent-build", "12 " + "a" * 40 + "\n")
        self.write("etc/openwrt_release", "DISTRIB_RELEASE='24.10.5'\nDISTRIB_ARCH='aarch64_cortex-a53'\n")
        self.write("etc/init.d/owrt-remote", "#!/bin/sh\nexit 0\n", executable=True)
        self.write("usr/sbin/owrt-remote", "#!/bin/sh\necho running\n", executable=True)
        self.write("bin/uci", "#!/bin/sh\necho https://hub.example\n", executable=True)
        self.write("bin/jsonfilter", """#!/usr/bin/env python3
import json,sys
args = sys.argv[1:]
try:
    obj = json.load(open(args[1]) if args[0] == '-i' else sys.stdin)
    path = args[-1][2:]
    for field in path.removesuffix('[*]').split('.'):
        obj = obj[field]
except (ValueError, KeyError, TypeError):
    sys.exit(1)
print(*obj, sep='\\n') if path.endswith('[*]') else print(obj)
""", executable=True)
        self.write("bin/curl", """#!/bin/sh
set -eu
out=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift ;;
        https://hub.example/health) exit 0 ;;
        https://hub.example/api/belt-release/catalog)
            echo catalog >>"$FIXTURE/requests"
            [ ! -e "$FIXTURE/offline" ] || exit 22
            cp "$FIXTURE/proof" "$out"
            exit 0 ;;
    esac
    shift
done
exit 99
""", executable=True)
        private = self.root / "fixture-key"
        public = self.root / "etc/owrt-remote/belt-agent-public-key.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", private], check=True)
        subprocess.run(["openssl", "pkey", "-in", private, "-pubout", "-out", public], check=True)
        pin = hashlib.sha256(subprocess.check_output(
            ["openssl", "pkey", "-pubin", "-in", public, "-outform", "DER"])).hexdigest()
        self.updater = self.write("usr/lib/owrt-remote/panel-update.sh",
                                  (ASSETS / "panel-update.sh").read_text().replace("@RO_TRUST_SHA256@", pin))
        source = (ASSETS / "ro.sh").read_text().replace("# RO_SESSION", "ro_session_select() { ro_backend=native; }")
        for path in ("/usr/sbin/owrt-remote", "/etc/init.d/owrt-remote", "/etc/owrt-remote",
                     "/usr/share/owrt-remote", "/usr/lib/owrt-remote", "/etc/openwrt_release",
                     "/tmp/owrt-remote", "/root /tmp"):
            source = source.replace(path, str(self.root) + path if path != "/root /tmp" else f"{self.root} {self.root}/tmp")
        self.ro = self.write("bin/ro", source)
        self.private = private
        self.cache = self.root / "tmp/owrt-remote-belt-catalog"
        self.attempt = self.root / "tmp/owrt-remote-belt-catalog.failed"
        self.proof()

    def write(self, name, data, executable=False):
        p = self.root / name
        p.write_text(data)
        if executable:
            p.chmod(0o700)
        return p

    def proof(self, sequence=12, tamper=False):
        manifest = self.write("manifest", json.dumps({
            "schema": 1, "channel": "stable", "sequence": sequence, "revision": "a" * 40,
            "upstream_tag": "v126-r10", "compatibility": {
                "package_format": 1, "hub_protocol": 1, "openwrt": ["23.05", "24.10"]}}))
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-inkey", self.private,
                                             "-rawin", "-in", manifest])
        return self.write("proof", json.dumps({
            "catalog": base64.b64encode(manifest.read_bytes() + (b" " if tamper else b"")).decode(),
            "signature": base64.b64encode(signature).decode()}))

    def status(self, script, mode):
        raw = subprocess.check_output(self.shell + [str(script), mode], env=self.env, text=True)
        return json.loads(raw.splitlines()[-1])

    def test_doctor_checks_cold_cache_and_reports_current(self):
        # The same state exists after a Fleet update or after reboot.
        self.assertFalse(self.cache.exists())
        self.assertEqual(self.status(self.updater, "cached")["status"], "idle")
        self.assertFalse((self.root / "requests").exists())
        result = self.status(self.ro, "doctor")
        self.assertEqual((result["status"], result["available_sequence"]), ("current", ""))
        self.assertTrue(self.cache.exists())
        self.assertFalse(self.attempt.exists())
        self.assertEqual((self.root / "requests").read_text().splitlines(), ["catalog"])

    def test_doctor_never_reports_current_on_failed_or_tampered_refresh(self):
        self.assertEqual(self.status(self.ro, "doctor")["status"], "current")
        original = self.cache.read_bytes()
        self.write("offline", "")
        self.assertEqual(self.status(self.ro, "doctor")["status"], "failed")
        self.assertEqual(self.cache.read_bytes(), original)
        (self.root / "offline").unlink()
        self.proof(tamper=True)
        self.assertEqual(self.status(self.ro, "doctor")["status"], "failed")
        self.assertEqual(self.cache.read_bytes(), original)
        self.proof()
        self.assertEqual(self.status(self.ro, "doctor")["status"], "current")
        self.assertFalse(self.attempt.exists())

    def test_cached_corruption_is_distinct_from_unchecked(self):
        self.cache.write_text("invalid")
        self.assertEqual(self.status(self.updater, "cached")["status"], "failed")
        self.assertFalse((self.root / "requests").exists())


if __name__ == "__main__":
    unittest.main()
