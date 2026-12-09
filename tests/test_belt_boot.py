"""Simulate a power cycle by discarding the *entire* router tmpfs."""
import hashlib
import os
from pathlib import Path
import resource
import runpy
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUSY = os.environ.get("OWRT_TEST_BUSYBOX")
UCI = os.environ.get("BELT_AGENT_TEST_UCI")
XRAY = os.environ.get("BELT_AGENT_TEST_XRAY")


@unittest.skipUnless(BUSY and UCI and XRAY, "requires BusyBox, UCI and a real Xray binary")
class ColdBoot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        builder = runpy.run_path(str(ROOT / "scripts/prepare-belt-v126-agent.py"))
        cls.source = builder["agent_source"]((ROOT / "files/usr/sbin/owrt-remote").read_text()).split('cmd="${1:-help}"')[0]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.flash = self.root / "etc"
        self.ram = self.root / "tmp"
        self.flash.mkdir()
        self.ram.mkdir()
        self.bin = self.ram / "owrt-xray/xray"
        self.bin.parent.mkdir()
        shutil.copy2(XRAY, self.bin)
        self.config = self.flash / "client.json"
        self.config.write_text('{"inbounds":[],"outbounds":[{"protocol":"freedom"}]}')
        self.store = self.flash / "xray-cache"
        self.store.mkdir()
        self.pin = self.flash / "owrt-remote/belt-xray-boot.identity"
        self.pin.parent.mkdir()
        cfg = self.flash / "owrtremote"
        cfg.write_text(f"config owrtremote 'main'\n option xray_bin '{self.bin}'\n"
                       f" option xray_config '{self.config}'\n option enabled '1'\n")
        for name in ("firewall", "network", "podkop"):
            (self.flash / name).write_text("unchanged " + name)
        self.proc = subprocess.Popen([self.bin, "run", "-config", self.config],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(self.stop)
        self.addCleanup(self.proc.stderr.close)
        self.env = dict(os.environ, OWRT_REMOTE_CONFIG_DIR=str(self.flash), TEST_PID=str(self.proc.pid))
        self.base = self.source.replace("/tmp/", str(self.ram) + "/").replace("/etc/", str(self.flash) + "/")
        self.base += f"""
uci() {{ {shlex.quote(UCI)} "$@"; }}
ubus() {{ echo "$TEST_PID"; }}
jsonfilter() {{ cat; }}
xray_cache_dir() {{ echo {shlex.quote(str(self.store))}; }}
xray_cache_mount() {{ echo '/ ext4 rw'; }}
xray_control_stopped() {{ test -f "$belt_pin.stopped"; }}
sync() {{ :; }}
# No package acquisition is allowed during any of these paths.
install_xray_tmp_locked() {{ exit 95; }}
"""
        self.snap = {p: p.read_bytes() for p in (cfg, self.config, *(self.flash / n for n in ("network", "firewall", "podkop")))}

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=5)

    def call(self, cmd, *, ok=True):
        result = subprocess.run([BUSY, "ash", "-c", self.base + "\n" + cmd], env=self.env,
                                text=True, capture_output=True, timeout=100)
        self.assertEqual(result.returncode == 0, ok, result.stderr + result.stdout)
        return result

    def cold(self):
        self.stop()
        shutil.rmtree(self.ram)
        self.ram.mkdir()

    def test_exact_restore_repeated_and_trial_refuses_missing_or_foreign_bytes(self):
        sha = hashlib.sha256(self.bin.read_bytes()).hexdigest()
        self.assertIn("BELT_BOOT_COPY=planned", self.call("belt_boot_prepare check").stdout)
        self.call("belt_boot_prepare verify", ok=False)
        self.assertFalse(self.pin.exists())
        self.call("belt_boot_prepare seal")
        gz, = self.store.glob("*.gz")
        self.assertIn(sha, gz.name)
        saved = gz.stat().st_mtime_ns
        self.assertIn("BELT_BOOT_COPY=compressed", self.call("belt_boot_prepare verify").stdout)
        gz.rename(gz.with_suffix(".held"))
        gz.write_bytes(b"corrupt")
        self.call("belt_boot_prepare verify", ok=False)
        self.assertEqual(gz.read_bytes(), b"corrupt")
        gz.unlink()
        self.call("belt_boot_prepare verify", ok=False)
        self.assertFalse(gz.exists())
        gz.with_suffix(".held").rename(gz)
        for _ in range(2):
            self.cold()
            self.call("belt_boot_ready trial", ok=False)
            self.call("belt_boot_ready restore")
            self.assertEqual(hashlib.sha256(self.bin.read_bytes()).hexdigest(), sha)
            subprocess.run([self.bin, "run", "-test", "-config", self.config], check=True, stdout=subprocess.DEVNULL)
            self.assertEqual(gz.stat().st_mtime_ns, saved)
        self.bin.write_bytes(b"bad")
        self.call("belt_boot_ready restore", ok=False)
        self.assertEqual(self.bin.read_bytes(), b"bad")
        self.bin.unlink()
        gz.rename(gz.with_suffix(".old"))
        self.call("belt_boot_ready restore", ok=False)
        gz.write_bytes(b"damaged")
        self.call("belt_boot_ready restore", ok=False)
        self.assertFalse(self.bin.exists())
        self.assertEqual(self.snap, {p: p.read_bytes() for p in self.snap})

    def test_verified_cache_under_real_address_space_limit(self):
        self.call("belt_boot_prepare seal")
        gib = next(self.store.glob("*.gz"))
        original = self.pin.read_text()
        # Real per-process allocation cap inherited by ash, gzip and sha256sum.
        # The reported headroom is a separate fixture for the admission policy,
        # since /proc/meminfo does not account for a process address-space cap.
        cap = 32 * 1024**2
        policy = """
awk() {
    case "$*" in */proc/meminfo) echo 32768 ;; *) command awk "$@" ;; esac
}
"""
        need = (self.bin.stat().st_size + 1023) // 1024 + 4096
        with tempfile.TemporaryFile() as logs:
            cmd = "belt_boot_prepare check && belt_boot_prepare seal && belt_boot_prepare verify"
            def limit():
                resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
            result = subprocess.run([BUSY, "ash", "-c", self.base + policy + "\n" + cmd],
                                    env=self.env, stdout=logs, stderr=logs, preexec_fn=limit, timeout=100)
            logs.seek(0)
            self.assertEqual(result.returncode, 0, logs.read().decode())
        self.assertEqual(self.pin.read_text(), original)
        self.assertTrue(gib.is_file())
        if need > 32768:
            self.cold()
            self.base += policy
            failed = self.call("belt_boot_ready restore", ok=False)
            self.assertIn(f"32768/{need}", failed.stderr)
            self.assertFalse(self.bin.exists())

    def test_flash_binary_and_low_resources(self):
        permanent = self.flash / "xray"
        shutil.copy2(self.bin, permanent)
        self.base += f"\nxray_bin_path() {{ echo {permanent}; }}\n"
        self.call("belt_boot_prepare seal")
        self.cold()
        self.call("belt_boot_ready restore")
        self.assertFalse(list(self.store.iterdir()))
        self.pin.unlink()
        self.call("belt_boot_ready restore", ok=False)

    def test_insufficient_ram_flash_and_interrupted_publish(self):
        self.call("df() { echo 'a b c 0'; }; belt_boot_prepare check", ok=False)
        self.call("belt_boot_capacity() { return 0; }; df() { echo 'a b c 0'; }; belt_boot_prepare seal", ok=False)
        self.assertFalse(self.pin.exists())
        earlier = self.store / "old.gz"
        earlier.write_bytes(b"previous")
        # Kill the actual ash writer immediately before the cache rename.
        self.call('mv() { read -r me rest </proc/self/stat; kill -KILL "$me"; }; belt_boot_prepare seal', ok=False)
        self.assertEqual(earlier.read_bytes(), b"previous")
        self.assertFalse(self.pin.exists())
        self.call("belt_boot_prepare seal")
        self.assertEqual(earlier.read_bytes(), b"previous")

    def test_unchanged_historical_json_is_used_at_cold_start(self):
        # Keep the actual UCI config and the historical JSON byte-for-byte.
        cfg = self.flash / "owrtremote"
        (self.flash / "config").mkdir()
        (self.flash / "config/owrtremote").symlink_to(cfg)
        hashes = " ".join(hashlib.sha256(p.read_bytes()).hexdigest() for p in (cfg, self.config))
        self.base += "\nbelt_profile_value() { echo tls; }\n"
        self.call("belt_boot_prepare seal && belt_boot_profile remember " + hashes)
        self.cold()
        self.assertIn(str(self.config), self.call("belt_boot_ready restore && belt_boot_profile current").stdout)
        self.assertEqual(self.config.read_bytes(), self.snap[self.config])
        self.config.write_bytes(self.snap[self.config] + b"\n")
        self.call("belt_boot_profile current", ok=False)
        self.config.write_bytes(self.snap[self.config])
        cfg.write_bytes(self.snap[cfg] + b" option vps_host 'changed.test'\n")
        self.call("belt_boot_profile current", ok=False)

    def test_managed_wait_manual_stop_and_late_dns(self):
        self.call("belt_boot_prepare seal")
        self.cold()
        # Run the actual supervisor entry point. WAN availability and JSON render
        # are controlled here; package selection and boot recovery are real.
        for mode in ("", "0", "1"):
            with self.subTest(mode=mode):
                cfg = self.flash / "owrtremote"
                cfg.write_bytes(self.snap[cfg] + (f" option wan_direct '{mode}'\n".encode() if mode else b""))
                for flag in ("wan", "dns", "ready"):
                    (self.root / flag).unlink(missing_ok=True)
                stub = f"""
wan_select_interface() {{ test -e {self.root}/wan; }}
render_client_config() {{ [ -f {self.root}/dns ] && echo {self.config}; }}
sleep() {{ {BUSY} sleep 0.1; }}
log() {{ :; }}
OWRT_REMOTE_SERVICE_LOG=1
run_xray
"""
                proc = subprocess.Popen([BUSY, "ash", "-c", self.base + stub], env=self.env,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    time.sleep(.25)
                    self.assertIsNone(proc.poll())
                    (self.root / "wan").touch()
                    time.sleep(.2)
                    self.assertIsNone(proc.poll())
                    (self.root / "dns").touch()
                    for _ in range(200):
                        if os.readlink(f"/proc/{proc.pid}/exe") == str(self.bin):
                            break
                        time.sleep(.05)
                    else:
                        self.fail("supervised process did not exec the recovered Xray")
                finally:
                    proc.terminate()
                    proc.wait(timeout=3)
        Path(str(self.pin) + ".stopped").touch()
        self.call("run_xray")
