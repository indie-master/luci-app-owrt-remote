"""Exercise the actual opkg source allowlist without accessing a package feed."""
import os
from pathlib import Path
import subprocess
import shlex
import tempfile
import unittest

ASSET = Path(__file__).resolve().parents[1] / "scripts/belt-agent/installer-preflight.sh"
ROOT = "https://downloads.openwrt.org/releases/24.10.4/"
KMOD = ROOT + "targets/mediatek/filogic/kmods/6.6.110-1-6a9e125268c43e0bae8cecb014c8ab03"


class OfficialFeedsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "opkg").mkdir()
        (self.root / "opkg.conf").write_text("option check_signature\n")
        self.feeds = self.root / "opkg/distfeeds.conf"
        self.source = ASSET.read_text().replace("/etc/opkg", str(self.root / "opkg"))
        self.script = self.source + r"""
ro_release=24.10.4; ro_abi=aarch64_cortex-a53; ro_target=mediatek/filogic
uname() { [ "$1" = -r ] && printf '%s\n' 6.6.110; }
ro_session_select() { return 0; }
command() {
    case "$2" in openssl) [ -e "$FIXTURE/installed" ];; *) return 0;; esac
}
opkg() {
    printf '%s\n' "$*" >>"$FIXTURE/events"
    case "$1" in
      update) return 0;;
      install) : >"$FIXTURE/installed";;
      --noaction) echo 'Installing openssl-util (3.0)';;
    esac
}
ro_dependencies "$FIXTURE"
"""

    def run_feeds(self, urls, signed=True):
        self.feeds.write_text("".join(f"src/gz repo{i} {url}\n" for i, url in enumerate(urls)))
        (self.root / "opkg.conf").write_text("option check_signature" + ("" if signed else " 0") + "\n")
        (self.root / "installed").unlink(missing_ok=True)
        events = self.root / "events"
        events.write_text("")
        result = subprocess.run(shlex.split(os.environ.get("RO_TEST_ASH", "sh")), input=self.script, text=True, capture_output=True,
                                env={**os.environ, "FIXTURE": str(self.root)}, timeout=10)
        return result, events.read_text().splitlines()

    def test_exact_ax3000t_feeds(self):
        urls = [ROOT + "targets/mediatek/filogic/packages", KMOD] + [
            ROOT + "packages/aarch64_cortex-a53/" + feed
            for feed in ("base", "luci", "packages", "routing", "telephony")]
        result, calls = self.run_feeds(urls)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ["update", "--noaction install openssl-util", "install openssl-util"])
        self.assertIn("OK [RO_PACKAGES]", result.stdout)

    def test_foreign_or_malformed_kmods_rejected_before_opkg(self):
        for bad in (
            KMOD.replace("24.10.4", "24.10.5"),
            KMOD.replace("mediatek/filogic", "ramips/mt7621"),
            KMOD.replace("6.6.110", "6.6.119"),
            KMOD.replace("-1-", "-bad-"),
            KMOD[:-1], KMOD[:-1] + "z", KMOD + "/extra",
            KMOD.replace("/kmods/", "/kmods/../"),
            KMOD.replace("https://", "http://"),
            KMOD.replace("downloads.openwrt.org", "example.invalid"),
            KMOD + "?x=1",
            ROOT + "packages/mipsel_24kc/base",
        ):
            with self.subTest(feed=bad):
                result, calls = self.run_feeds([bad])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("RO_FEEDS", result.stderr)
                self.assertEqual(calls, [])

    def test_signature_policy_never_weakened(self):
        result, calls = self.run_feeds([KMOD], signed=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RO_FEEDS", result.stderr)
        self.assertEqual(calls, [])
        (self.root / "opkg/customfeeds.conf").write_text("option check_signature 0\n")
        result, calls = self.run_feeds([KMOD])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RO_FEEDS", result.stderr)
        self.assertEqual(calls, [])

    def test_existing_package_and_target_feeds_still_work(self):
        for release, abi, target, kernel in (
            ("23.05.5", "aarch64_cortex-a53", "mediatek/filogic", "5.15.167"),
            ("24.10.5", "mipsel_24kc", "ramips/mt7621", "6.6.119"),
        ):
            with self.subTest(release=release, abi=abi):
                original = self.script
                self.script = (original.replace("ro_release=24.10.4", "ro_release=" + release)
                               .replace("ro_abi=aarch64_cortex-a53", "ro_abi=" + abi)
                               .replace("ro_target=mediatek/filogic", "ro_target=" + target)
                               .replace("printf '%s\\n' 6.6.110", "printf '%s\\n' " + kernel))
                try:
                    prefix = f"https://downloads.openwrt.org/releases/{release}/"
                    result, calls = self.run_feeds([prefix + f"targets/{target}/packages",
                                                    prefix + f"packages/{abi}/base"])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(calls[-1], "install openssl-util")
                finally:
                    self.script = original


if __name__ == "__main__":
    unittest.main()
