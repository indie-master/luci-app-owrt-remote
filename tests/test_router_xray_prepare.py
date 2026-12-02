"""Synthetic fixtures for preparation. No live paths, downloads or router processes."""
import fcntl
import hashlib
import io
import os
from pathlib import Path
import shutil
import shlex
import stat
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.error
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "docker")]
import router_xray_prepare as stage
import xray_releases as releases

TAG = "v26.10.21"
ASSET = releases.ASSET_BASE + TAG + "/Xray-linux-64.zip"


def elf(machine=62, bits=64, endian="little", flags=0, float_abi=None, dynamic=False):
    wide = bits == 64
    order = "<" if endian == "little" else ">"
    eh, ph = (64, 56) if wide else (52, 32)
    kinds = [1]
    if dynamic:
        kinds.append(3)
    if float_abi is not None:
        kinds.append(0x70000003)
    size = eh + ph * len(kinds)
    result = bytearray(size + 24)
    result[:7] = b"\x7fELF" + bytes((2 if wide else 1, 1 if order == "<" else 2, 1))
    struct.pack_into(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), result, 16,
                     2, machine, 1, 0, eh, 0, flags, eh, ph, len(kinds), 0, 0, 0)
    for index, kind in enumerate(kinds):
        start = eh + index * ph
        struct.pack_into(order + "I", result, start, kind)
        if kind == 0x70000003:
            struct.pack_into(order + "I", result, start + 4, size)
            struct.pack_into(order + "I", result, start + 16, 24)
            revision = 1 if flags & 0xf0000000 == 0x50000000 else 2
            result[size + 2:size + 8] = bytes((32, revision, 1, float_abi != 3, 0, float_abi))
    return bytes(result)


def zip_bytes(binary=None, extra=None):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_DEFLATED) as package:
        package.writestr("xray", elf() if binary is None else binary)
        package.writestr("geosite.dat", b"geo fixture")
        if extra is not None:
            package.writestr(extra, b"unsafe")
    return data.getvalue()


class ArchitectureTests(unittest.TestCase):
    def test_match_native_width_and_float_abi(self):
        for endian in ("little", "big"):
            fw = "mipsel_24kc" if endian == "little" else "mips_24kc"
            name = "mips32le" if endian == "little" else "mips32"
            for code, fpu, selected in [(3, False, name + "-softfloat"), (1, True, name)]:
                with self.subTest(endian=endian, float_code=code):
                    user = stage.elf_identity(io.BytesIO(elf(8, 32, endian, 0x70001005, code)))
                    candidate = stage.elf_identity(io.BytesIO(elf(8, 32, endian, 0x50001005, code)))
                    self.assertEqual(stage.platform_asset(user, fw, "mips", mips_fpu=fpu), selected)
                    stage.check_candidate(user, candidate)
                    with self.assertRaisesRegex(stage.GateError, "MIPS ABI"):
                        stage.check_candidate(user, stage.elf_identity(io.BytesIO(elf(8, 32, endian, 0x50001005, 5))))
                    if code == 1:
                        with self.assertRaises(stage.GateError):
                            stage.platform_asset(user, fw, "mips")

    def test_known_architectures_and_unknown_abi(self):
        fixtures = [
            (elf(), "x86_64", "x86_64", "64"),
            (elf(3, 32), "i386_pentium4", "i686", "32"),
            (elf(183), "aarch64_cortex-a53", "aarch64", "arm64-v8a"),
            (elf(40, 32, flags=0x5000200), "arm_arm926ej-s", "armv5tel", "arm32-v5"),
            (elf(40, 32, flags=0x5000400), "arm_arm1176jzf-s_vfp", "armv6l", "arm32-v6"),
            (elf(40, 32, flags=0x5000400), "arm_cortex-a7_neon-vfpv4", "armv7l", "arm32-v7a"),
            (elf(243, flags=5), "riscv64_riscv64", "riscv64", "riscv64"),
        ]
        for binary, fw, cpu, asset in fixtures:
            with self.subTest(asset=asset):
                user = stage.elf_identity(io.BytesIO(binary))
                self.assertEqual(stage.platform_asset(user, fw, cpu, x86_sse2=True,
                                                      arm_features={"vfp", "vfpv4"}), asset)
                with self.assertRaises(stage.GateError):
                    stage.platform_asset(user, fw, "unknown")
        with self.assertRaises(stage.GateError):
            stage.platform_asset(stage.elf_identity(io.BytesIO(elf(8, 32, flags=0x70001005))),
                                 "mipsel_24kc", "mips")
        with self.assertRaises(stage.GateError):
            stage.platform_asset(stage.elf_identity(io.BytesIO(elf(3, 32))), "i386_pentium4", "i686")
        with self.assertRaisesRegex(stage.GateError, "platform mismatch"):
            stage.check_candidate(stage.elf_identity(io.BytesIO(elf())),
                                  stage.elf_identity(io.BytesIO(elf(dynamic=True))))
        with self.assertRaisesRegex(stage.GateError, "ARM EABI"):
            stage.check_candidate(stage.elf_identity(io.BytesIO(elf(40, 32, flags=0x5000400))),
                                  stage.elf_identity(io.BytesIO(elf(40, 32, flags=0x5000200))))


class ReleaseTests(unittest.TestCase):
    def test_pinned_version_and_official_asset_metadata(self):
        archive = {"name": "Xray-linux-64.zip", "size": 42, "browser_download_url": ASSET,
                   "digest": "sha256:" + "a" * 64}
        metadata = {"tag_name": TAG, "published_at": "2026-10-21T00:00:00Z",
                    "prerelease": True, "draft": False, "assets": [archive]}
        with patch.object(releases, "read_release_document", return_value=metadata) as request:
            release = releases.release_for_tag(TAG)
            self.assertTrue(release["testing"])
            self.assertEqual(stage.release_archive(release, "64")[1], "a" * 64)
            request.assert_called_once_with(releases.TAG_RELEASE + TAG, strict=True)
            self.assertRaises(RuntimeError, releases.release_for_tag, "v1/../2")
        archive["browser_download_url"] = "https://example.invalid/" + archive["name"]
        with self.assertRaisesRegex(RuntimeError, "official"):
            releases.release_assets(metadata, TAG)

    def test_official_sidecar_and_ambiguous_checksum(self):
        release = {"version": TAG, "assets": {
            "Xray-linux-64.zip": {"url": ASSET, "size": 42},
            "Xray-linux-64.zip.dgst": {"url": ASSET + ".dgst", "size": 256},
        }}
        line = b"SHA2-256(Xray-linux-64.zip)= " + b"a" * 64 + b"\n"
        for data in (line, line + line):
            with patch.object(stage, "download", side_effect=lambda _, target, _limit: target.write(data)):
                if data == line:
                    self.assertEqual(stage.release_archive(release, "64")[1:], ("a" * 64, ASSET + ".dgst"))
                else:
                    with self.assertRaisesRegex(stage.GateError, "ambiguous"):
                        stage.release_archive(release, "64")

    def test_download_is_bounded_and_rejects_untrusted_redirects(self):
        source = b"fixture"
        metadata = {"url": ASSET, "size": len(source)}

        class Response(io.BytesIO):
            status = 200
            headers = {}

        target = io.BytesIO()
        with patch.object(stage.urllib.request, "build_opener") as opener:
            opener.return_value.open.return_value = Response(source)
            self.assertEqual(stage.download(metadata, target, 64), hashlib.sha256(source).hexdigest())
            self.assertEqual(target.getvalue(), source)
            opener.return_value.open.assert_called_once_with(ASSET, timeout=8)
            for altered, error in ((source[:-1], "incomplete"), (source + b"x", "size mismatch")):
                opener.return_value.open.return_value = Response(altered)
                with self.assertRaisesRegex(stage.GateError, error):
                    stage.download(metadata, io.BytesIO(), 64)
            with self.assertRaisesRegex(stage.GateError, "exceeds"):
                stage.download(metadata, io.BytesIO(), 1)

        request = stage.urllib.request.Request(ASSET)
        for url in ("http://release-assets.githubusercontent.com/file", "https://example.invalid/file"):
            with self.assertRaisesRegex(stage.GateError, "redirect"):
                stage.AssetRedirect().redirect_request(request, None, 302, "", {}, url)


class ArchiveAndResourceTests(unittest.TestCase):
    def test_zip_rejects_traversal_duplicate_symlink_and_size(self):
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        for member in ("../xray", "subdir/xray", "bad\\path", link):
            with self.subTest(member=member), zipfile.ZipFile(io.BytesIO(zip_bytes(extra=member))) as package:
                with self.assertRaises(stage.GateError):
                    stage.archive_members(package)
        with zipfile.ZipFile(io.BytesIO(zip_bytes())) as package:
            package.infolist().append(package.getinfo("xray"))
            with self.assertRaisesRegex(stage.GateError, "member name"):
                stage.archive_members(package)
        with zipfile.ZipFile(io.BytesIO(zip_bytes())) as package, patch.object(stage, "MAX_EXPANDED", 10):
            with self.assertRaisesRegex(stage.GateError, "expansion"):
                stage.archive_members(package)

    def test_independent_storage_and_ram_gates(self):
        runtime, flash = Path("/tmp/runtime-fixture"), Path("/flash-fixture")
        for ram, scratch, space, expected in [
            ("", 80, 80, "RAM unknown"), ("10", 80, 80, "insufficient available RAM"),
            ("81920", 2, 80, "insufficient tmpfs"), ("81920", 80, 2, "insufficient flash"),
            ("81920", 80, 80, None),
        ]:
            with self.subTest(expected=expected), patch.object(stage, "mount_type", side_effect=["tmpfs", "ubifs"]), \
                    patch.object(stage, "available", side_effect=lambda path, **_: (
                        scratch if path == runtime else space) * stage.MIB), \
                    patch.object(Path, "read_text", return_value=f"MemAvailable: {ram} kB\n"):
                if expected:
                    with self.assertRaisesRegex(stage.GateError, expected):
                        stage.preflight(runtime, flash, stage.MIB, 4 * stage.MIB)
                else:
                    stage.preflight(runtime, flash, stage.MIB, 4 * stage.MIB)


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.context = SimpleNamespace(action="prepare", version=TAG, channel="stable",
                                       cache=root / "xray-cache", runtime=root / "runtime",
                                       active=root / "active", config=root / "active.json", pid=42)
        self.context.runtime.mkdir()
        self.context.active.write_bytes(b"current executable")
        self.context.config.write_bytes(b'{"fixture": true}')
        self.active = (self.context.active.stat(), "1000", self.context.config.read_bytes())
        self.store = root / "xray-candidates"
        self.store.mkdir(mode=0o700)
        self.destination = self.store / (TAG + "-64")
        self.user = stage.elf_identity(io.BytesIO(elf()))
        self.package = zip_bytes()
        self.digest = hashlib.sha256(self.package).hexdigest()
        self.release = {"version": TAG, "testing": False, "assets": {"Xray-linux-64.zip": {
            "url": ASSET, "size": len(self.package), "digest": "sha256:" + self.digest,
        }}}
        for name, options in (
            ("release_for_tag", {"return_value": self.release}),
            ("preflight", {}),
            ("active_snapshot", {"return_value": self.active}),
            ("download", {"side_effect": self.download}),
            ("sandbox_test", {"side_effect": self.sandbox}),
            ("check_agent_locks", {}),
        ):
            mocked = patch.object(stage, name, **options)
            setattr(self, name + "_mock", mocked.start())
            self.addCleanup(mocked.stop)

    def download(self, meta, target, limit):
        target.write(self.package)
        return hashlib.sha256(self.package).hexdigest()

    def sandbox(self, root, args, timeout, *, version=False):
        self.assertEqual((root / "config.json").read_bytes(), self.context.config.read_bytes())
        self.assertEqual(args, ["version"] if version else ["run", "-test", "-config", "/config.json"])
        return b"Xray 26.10.21 (Xray, Penetrates Everything.)"

    def prepare(self):
        # Production establishes a restrictive umask before creating files.
        saved = os.umask(0o077)
        try:
            with patch.object(stage.os, "geteuid", return_value=0), \
                    patch.object(stage, "selection", return_value=(self.user, "64")), \
                    patch.object(stage, "TRUSTED_UID", os.getuid()), \
                    patch.object(stage, "identity", side_effect=Path.lstat):
                return stage.run(self.context)
        finally:
            os.umask(saved)

    def test_repeated_prepare_validates_without_replacing_and_status_verifies(self):
        self.addCleanup(self.assertEqual, self.context.active.read_bytes(), b"current executable")
        doc = self.prepare()
        before = (self.destination / "manifest.json").stat().st_ino
        self.assertEqual(doc, self.prepare())
        self.assertEqual(before, (self.destination / "manifest.json").stat().st_ino)
        self.assertEqual(self.download_mock.call_count, 1)
        self.assertEqual(self.sandbox_test_mock.call_count, 4)
        self.assertEqual(self.context.active.read_bytes(), b"current executable")
        self.assertEqual(self.context.config.read_bytes(), self.active[2])
        self.context.action = "validate"
        self.assertEqual(doc, self.prepare())
        self.assertEqual(self.download_mock.call_count, 1)
        self.context.action = "status"
        self.assertEqual(doc, self.prepare())
        (self.destination / "xray").write_bytes(b"changed")
        with self.assertRaisesRegex(stage.GateError, "integrity"):
            self.prepare()

    def test_rejects_checksum_wrong_version_config_and_network_failures(self):
        cases = [
            (self.download_mock, {"return_value": "0" * 64}, "SHA256"),
            (self.sandbox_test_mock, {"return_value": b"Xray 26.10.21-beta"}, "version mismatch"),
            (self.sandbox_test_mock, {"side_effect": [b"Xray 26.10.21", stage.GateError("rejected config")]}, "rejected config"),
            (self.download_mock, {"side_effect": urllib.error.URLError("fixture offline")}, "fixture offline"),
        ]
        for mocked, options, reason in cases:
            with self.subTest(reason=reason), patch.object(stage, mocked._mock_name, **options):
                with self.assertRaisesRegex((stage.GateError, urllib.error.URLError), reason):
                    self.prepare()
                self.assertEqual(list(self.store.iterdir()), [])
                self.assertEqual(list(self.context.runtime.iterdir()), [])

    def test_version_channel_and_active_instance_changes_block_publication(self):
        self.release["testing"] = True
        with self.assertRaisesRegex(stage.GateError, "different channel"):
            self.prepare()
        self.download_mock.assert_not_called()
        self.release["testing"] = False
        self.active_snapshot_mock.side_effect = [self.active, (*self.active[:2], b"new config")]
        with self.assertRaisesRegex(stage.GateError, "active instance changed"):
            self.prepare()
        self.assertFalse(self.destination.exists())

    def test_low_resources_block_download_and_leave_existing_files(self):
        existing = self.store / "previous-candidate"
        existing.write_bytes(b"retain")
        self.preflight_mock.side_effect = stage.GateError("insufficient flash")
        with self.assertRaisesRegex(stage.GateError, "insufficient flash"):
            self.prepare()
        self.download_mock.assert_not_called()
        self.assertEqual(existing.read_bytes(), b"retain")

    def test_symlink_candidate_is_never_followed(self):
        self.destination.symlink_to(self.context.runtime, target_is_directory=True)
        self.context.action = "status"
        with self.assertRaisesRegex(stage.GateError, "unsafe candidate"):
            self.prepare()


@unittest.skipUnless(shutil.which("flock"), "kernel flock utility required")
class ShellLockTests(unittest.TestCase):
    def fixture_source(self, root):
        source = (ROOT / "files/usr/sbin/owrt-remote").read_text().split('cmd="${1:-help}"')[0]
        (root / "upgrade").mkdir(mode=0o700)
        (root / "openwrt_release").touch()
        for src, dest in (("/tmp/owrt-xray", "runtime"), ("/etc/router-orchestrator/upgrade", "upgrade"),
                          ("/etc/openwrt_release", "openwrt_release"), ("/etc/router-orchestrator/transport", "transport")):
            source = source.replace(src, str(root / dest))
        return source + """
id() { echo 0; }
logger() { :; }
stat() { if [ "$2" = '%u' ]; then echo 0; else command stat "$@"; fi; }
core_stage_available() { return 0; }
xray_cache_dir() { echo /unused/xray-cache; }
"""

    def test_agent_update_flock_blocks_worker(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = self.fixture_source(root)
            fixture = """
xray_bootstrap_lock() { echo 'unexpected lock acquisition'; return 1; }
core_stage prepare --version v26.10.21
"""
            with (root / "upgrade/client.lock").open("wb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                result = subprocess.run(shlex.split(os.environ.get("RO_TEST_SHELL", "/bin/sh")), input=source + fixture, capture_output=True,
                                        text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Agent update or boot trial busy", result.stderr)
            self.assertNotIn("unexpected", result.stdout)

    def test_bootstrap_contention_releases_only_transport_lock(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = self.fixture_source(root)
            bootstrap = root / "runtime" / "bootstrap-lock"
            bootstrap.parent.mkdir(mode=0o700)
            bootstrap.mkdir(mode=0o700)
            record = Path("/proc/self/stat").read_text()
            owner = record.split()[0] + " " + record.rsplit(")", 1)[1].split()[19] + "\n"
            (bootstrap / "owner").write_text(owner)
            result = subprocess.run(shlex.split(os.environ.get("RO_TEST_SHELL", "/bin/sh")), input=source + "core_stage prepare --version v26.10.21\n",
                                    capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Bootstrap busy", result.stderr)
            self.assertFalse((root / "runtime" / "transport-lock").exists())
            self.assertEqual((bootstrap / "owner").read_text(), owner)

    def test_shell_holds_both_flocks_and_directory_locks(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = self.fixture_source(root)
            fixture = """
core_active_snapshot() {
    flock -nx "$TEST_ROOT/upgrade/boot-trial.lock" && return 1
    flock -nx "$TEST_ROOT/upgrade/client.lock" && return 1
    [ -s "$TEST_ROOT/runtime/bootstrap-lock/owner" ] &&
        [ -s "$TEST_ROOT/runtime/transport-lock/owner" ] &&
        printf 'shell verified locks'
}
core_secure_transport() { return 1; }
core_stage catalog
"""
            result = subprocess.run(shlex.split(os.environ.get("RO_TEST_SHELL", "/bin/sh")),
                                    input=source + fixture, capture_output=True, text=True, timeout=10,
                                    env={**os.environ, "TEST_ROOT": str(root)})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Secure transport required", result.stderr)
            self.assertEqual(list((root / "runtime").iterdir()), [])


class HubArtifactTests(unittest.TestCase):
    def test_reuses_verified_zip_and_guards_channel_digest_and_abi(self):
        payload = zip_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        release = {"version": TAG, "testing": False, "assets": {
            "Xray-linux-64.zip": {"size": len(payload), "url": ASSET, "digest": "sha256:" + digest},
        }}
        user = stage.elf_identity(io.BytesIO(elf()))

        def download(_archive, stream, _maximum):
            stream.write(payload)
            return digest

        with TemporaryDirectory() as tmp, patch.object(stage, "download", side_effect=download) as dl, \
                patch.object(stage, "release_for_tag", return_value=release):
            cache = stage.HubArtifactCache(tmp)
            self.addCleanup(lambda: [entry[0].cleanup() for entry in cache.entries.values()])
            with cache.operation():
                manifest = cache.manifest(user, "64", TAG, "stable")
                self.assertEqual(cache.manifest(user, "64", TAG, "stable"), manifest)
                self.assertEqual(dl.call_count, 1)
                self.assertEqual(list(Path(tmp).glob("*/*"))[0].name, "xray")
                stream, size = cache.artifact(user, "64", TAG, "stable", digest, manifest["xray"]["sha256"])
                with stream:
                    self.assertEqual(stream.read(), elf())
                    self.assertEqual(size, len(elf()))
                for args in ((user, "64", TAG, "stable", digest, "0" * 64),
                             (user, "64", TAG, "testing", digest, manifest["xray"]["sha256"]),
                             (stage.elf_identity(io.BytesIO(elf(machine=183))), "64", TAG, "stable",
                              digest, manifest["xray"]["sha256"])):
                    with self.assertRaises(stage.GateError):
                        cache.artifact(*args)
                with self.assertRaisesRegex(stage.GateError, "channel"):
                    cache.manifest(user, "64", TAG, "testing")
                with self.assertRaisesRegex(stage.GateError, "busy"), cache.operation():
                    pass

            binary = manifest["xray"]["sha256"]
            with patch.object(stage, "release_for_tag", side_effect=AssertionError("pinned cache hit needs no fetch")):
                with cache.operation():
                    self.assertEqual(cache.manifest(user, "64", TAG, "stable", pinned=binary), manifest)
            with cache.transfer(user, "64", TAG, "stable", digest, binary) as (first, _):
                with cache.transfer(user, "64", TAG, "stable", digest, binary) as (second, _):
                    self.assertEqual(second.read(), elf())
                with cache.operation():
                    key, (old, _) = cache.entries.popitem()
                    self.assertEqual(key[-1], digest)
                    old.cleanup()
                self.assertEqual(first.read(), elf())
            # A verified grant survives eviction only if the same official archive and binary return.
            with self.assertRaisesRegex(stage.GateError, "pinned archive digest changed"):
                with cache.transfer(user, "64", TAG, "stable", "1" * 64, binary):
                    pass
            self.assertEqual(dl.call_count, 1)
            with cache.transfer(user, "64", TAG, "stable", digest, binary) as (stream, size):
                self.assertEqual(stream.read(), elf())
                self.assertEqual(size, len(elf()))
            self.assertEqual(dl.call_count, 2)


if __name__ == "__main__":
    unittest.main()
