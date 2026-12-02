"""Offline fixtures for the authenticated HUB API and the BusyBox-compatible agent."""
import hashlib
from email.message import Message
from io import BytesIO
import json
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_host_policy import hub
import test_router_xray_prepare as worker_tests
from test_router_xray_prepare import ASSET, ROOT, TAG, elf, stage


class ArtifactAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
            create table routers (id text, deleted_at int, vps_transport text, vps_allow_legacy int,
                                  last_seen int, status_json text);
            create table transport_router_identity (router_id text, active_hash text, pending_hash text);
        """)
        hub.init_core_campaigns(self.conn)
        self.platform = {"machine": "x86_64", "openwrt_arch": "x86_64", "openwrt_release": "24.10.0",
                         "userspace_elf": {"class": 64, "endian": "little", "machine": 62,
                                           "flags": 0, "float_abi": "unknown"}}
        inventory = {"schema": 1, "state": "running", "transport": "ws", **self.platform}
        for router, token in [("one", "a"), ("two", "b")]:
            self.conn.execute("insert into routers values (?,0,'ws',0,?,?)",
                              (router, hub.now_ts(), json.dumps({"core_inventory": inventory})))
            self.conn.execute("insert into transport_router_identity values (?,?,null)",
                              (router, hashlib.sha256((token * 43).encode()).hexdigest()))
        self.conn.commit()
        self.payload = {**self.platform, "id": "one", "features": "", "version": TAG, "channel": "stable"}
        self.binary = elf()
        self.manifest = {"schema": 1, "version": TAG, "channel": "stable", "architecture": "64",
                         "archive_sha256": "a" * 64, "xray": {
                             "size": len(self.binary), "sha256": hashlib.sha256(self.binary).hexdigest()}}
        self.cache = stage.HubArtifactCache(None)

    def call(self, operation, payload, token="a", proto="https", addr="127.0.0.1"):
        handler = hub.Handler.__new__(hub.Handler)
        handler.client_address = (addr, 0)
        handler.request = None
        handler.connection = SimpleNamespace(settimeout=lambda _: None)
        handler.headers = Message()
        handler.headers["Authorization"] = "Bearer " + token * 43
        handler.headers["X-Forwarded-Proto"] = proto
        handler.read_payload = lambda **_: payload
        handler.wfile = BytesIO()
        replies = []
        handler.send_json = lambda status, value: replies.append((status, value))
        handler.send_response = lambda status: replies.append((status, handler.wfile))
        handler.send_header = lambda *_: None
        handler.end_headers = lambda: None
        handler.server = SimpleNamespace(app=SimpleNamespace(
            conn=lambda: self.conn, router_core_cache=self.cache, router_core_init=threading.Lock()))
        with patch.object(hub, "unified_xray_enabled", return_value=True), \
                patch.object(self.cache, "manifest", return_value=self.manifest), \
                patch.object(self.cache, "artifact", return_value=(BytesIO(self.binary), len(self.binary))):
            handler.router_core_api(operation)
        return replies[0]

    def test_grant_is_bound_to_router_platform_channel_and_digests(self):
        status, result = self.call("manifest", self.payload)
        self.assertEqual(status, 200)
        artifact = {**self.payload, "architecture": "64", "archive_sha256": "a" * 64,
                    "sha256": self.manifest["xray"]["sha256"], "grant": result["grant"],
                    "expires": result["expires"]}
        self.assertEqual(self.call("artifact", artifact)[0], 200)
        for field, value in (("architecture", "arm64-v8a"), ("archive_sha256", "c" * 64),
                             ("sha256", "c" * 64), ("channel", "testing"),
                             ("version", "v26.10.22"), ("expires", 1), ("grant", "0" * 64)):
            with self.subTest(field=field):
                self.assertEqual(self.call("artifact", {**artifact, field: value})[0], 403)
        self.assertEqual(self.call("artifact", {**artifact, "id": "two"}, token="b")[0], 403)
        self.assertEqual(self.call("manifest", {**self.payload, "id": "two"})[0], 403)
        self.assertEqual(self.call("manifest", {**self.payload, "openwrt_arch": "i386_pentium4"})[0], 409)

    def test_legacy_and_untrusted_https_assertion_rejected(self):
        self.assertEqual(self.call("manifest", self.payload, proto="http")[0], 403)
        self.assertEqual(self.call("manifest", self.payload, addr="192.0.2.1")[0], 403)
        self.conn.execute("update routers set vps_allow_legacy=1 where id='one'")
        self.assertEqual(self.call("manifest", self.payload)[0], 409)
        self.conn.execute("update routers set vps_allow_legacy=0, vps_transport='tcp' where id='one'")
        self.assertEqual(self.call("manifest", self.payload)[0], 409)
        self.conn.execute("update routers set deleted_at=1 where id='one'")
        self.assertEqual(self.call("manifest", self.payload)[0], 403)


class LightweightShellTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = (ROOT / "files/usr/sbin/owrt-remote").read_text().split('cmd="${1:-help}"')[0]
        self.sh = shlex.split(os.environ.get("RO_TEST_SHELL", "/bin/sh"))
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("od", "awk", "head", "timeout", "env", "stat", "sha256sum", "wc", "tr", "grep", "cat",
                     "flock", "chmod", "mkdir", "rmdir", "cp", "mv", "rm", "sed", "dirname", "uname", "mktemp", "sync"):
            tool = shutil.which(name)
            if not tool:
                self.skipTest(f"{name} unavailable")
            (self.bin / name).symlink_to(tool)

    def run_shell(self, fixture, **env):
        return subprocess.run(self.sh, input=self.source + '\nPATH="$FIXTURE_PATH"\n' + fixture, text=True, capture_output=True,
                              env={"FIXTURE_PATH": str(self.bin), "TEST_ROOT": str(self.root), **env}, timeout=10)

    def test_static_elf_mips_abi_and_exact_checksum_without_python(self):
        for endian in ("little", "big"):
            native = elf(8, 32, endian, 0x70001005, 3)
            (self.root / "native").write_bytes(native)
            for binary, valid in ((native, True), (elf(8, 32, endian, 0x70001005, 1), False),
                                  (elf(8, 32, endian, 0x70001005, 5), False),
                                  (elf(8, 32, endian, 0x70001005, 3, dynamic=True), False)):
                (self.root / "candidate").write_bytes(binary)
                result = self.run_shell("""
! command -v python3 || exit 90
elf="$(core_elf_identity "$TEST_ROOT/native" platform)" || exit 91
size="$SIZE"; digest="$DIGEST"
core_verify_file "$TEST_ROOT/candidate"
""", SIZE=str(len(binary)), DIGEST=hashlib.sha256(binary).hexdigest())
                self.assertEqual(result.returncode == 0, valid, result.stderr)
            (self.root / "candidate").write_bytes(native)
            result = self.run_shell("""
elf="$(core_elf_identity "$TEST_ROOT/native" platform)"
size="$SIZE"; digest="$DIGEST"
core_verify_file "$TEST_ROOT/candidate"
""", SIZE=str(len(native)), DIGEST="0" * 64)
            self.assertNotEqual(result.returncode, 0)

    def test_resource_shortfall_fails_closed(self):
        (self.root / "active").write_bytes(b"x")
        result = self.run_shell("""
binary="$TEST_ROOT/active"; runtime="$TEST_ROOT"; store="$TEST_ROOT"; size=1024
df() { printf 'header\nx x x 1\n'; }
core_preflight "$size"
""")
        self.assertNotEqual(result.returncode, 0)

    def test_authenticated_download_never_follows_redirects(self):
        (self.root / "auth").write_text("Authorization: Bearer fixture\n")
        (self.root / "request").write_text("{}\n")
        result = self.run_shell("""
remote_clock_ms() { printf 0; }
uci_get() { printf 0; }
curl() {
    auth=''; target=''
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -H) case "$2" in @"$TEST_ROOT/auth") auth=yes;; esac; shift;;
            -o) target="$2"; shift;;
            https://hub.invalid/api/agent/core-artifact) url=approved;;
            https://elsewhere.invalid/*) return 99;;
        esac
        shift
    done
    [ "$auth:$url" = yes:approved ] || return 98
    printf body >"$target"
    printf '307 https://elsewhere.invalid/redirect\n'
}
TMPDIR="$TEST_ROOT"
fetch_file https://hub.invalid/api/agent/core-artifact "$TEST_ROOT/payload" "$TEST_ROOT" 32
rc=$?
[ "$rc" = 47 ] && [ ! -e "$TEST_ROOT/payload" ]
""")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_prepare_retains_candidate_and_detects_manifest_tampering(self):
        # Exercise the CLI transaction with a synthetic signed-response shape.
        # jsonfilter is represented by literal fixture fields, with no Python in PATH.
        self.source = worker_tests.ShellLockTests.fixture_source(self, self.root)
        self.source += '\nxray_cache_dir() { printf "%s/xray-cache" "$TEST_ROOT"; }\n'
        binary = elf()
        (self.root / "candidate").write_bytes(binary)
        config = self.root / "config.json"
        config.write_text("{}\n")
        manifest = {"schema": 1, "id": "one", "version": TAG, "channel": "stable", "architecture": "64",
                    "source": ASSET, "checksum_source": ASSET + ".dgst", "archive_size": len(binary),
                    "archive_sha256": "a" * 64,
                    "xray": {"size": len(binary), "sha256": hashlib.sha256(binary).hexdigest()}}
        (self.root / "hub-manifest").write_text(json.dumps(manifest, sort_keys=True))
        fixture = """
uci_get() {
    case "$1" in router_id) echo one;; xray_config) echo "$TEST_ROOT/config.json";;
        hub_url) echo https://hub.invalid;; esac
}
core_active_snapshot() { printf '%s 1 1 1 %s' "$PROC_PID" "$(xray_digest "$config")"; }
core_secure_transport() { :; }
core_preflight() { :; }
core_hub_url() { echo https://hub.invalid; }
transport_active_identity() { printf '%s' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; }
xray_bin_path() { printf '%s/candidate' "$TEST_ROOT"; }
xray_cache_mount() { echo '/ ext4 rw'; }
core_test_candidate() {
    [ "$(xray_digest "$1")" = "$EXPECTED" ] || return 1
    [ "${CHANGED:-0}" = 0 ] || printf 'changed\n' >"$config"
}
fetch_file() {
    case "$1" in
        */core-manifest) cp "$TEST_ROOT/hub-manifest" "$2";;
        */core-artifact) cp "$TEST_ROOT/candidate" "$2";;
        *) return 1;;
    esac
}
jsonfilter() {
    case "$4" in
        @.manifest) cat "$2";;
        @.schema) echo 1;;
        @.id) echo one;;
        @.version) echo v26.10.21;;
        @.channel) echo stable;;
        @.architecture) echo 64;;
        @.source) echo "$ASSET_URL";;
        @.checksum_source) echo "$ASSET_URL.dgst";;
        @.archive_size|@.xray.size) wc -c <"$TEST_ROOT/candidate";;
        @.xray.sha256) echo "$EXPECTED";;
        @.archive_sha256|@.grant) echo 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';;
        @.expires) echo 1234567890;;
        *) return 1;;
    esac
}
core_stage "$ACTION" --version v26.10.21
"""
        env = {"ASSET_URL": ASSET, "EXPECTED": manifest["xray"]["sha256"],
               "PROC_PID": Path("/proc/self/stat").read_text().split()[0]}
        for action in ("prepare", "status", "validate"):
            with self.subTest(action=action):
                result = self.run_shell(fixture, ACTION=action, **env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), manifest)
        destination = self.root / "xray-cache/candidates/stable-v26.10.21"
        result = self.run_shell(fixture, ACTION="validate", CHANGED="1", **env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Active Xray or config changed", result.stderr)
        config.write_text("{}\n")
        retained = next(destination.glob("manifest-*.json"))
        retained.write_text(retained.read_text().replace('"architecture": "64"', '"architecture": "32"'))
        result = self.run_shell(fixture, ACTION="validate", **env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Retained manifest integrity check failed", result.stderr)
        self.assertEqual((destination / "xray").read_bytes(), binary)
        self.assertEqual(config.read_text(), "{}\n")

    def test_candidate_test_mode_exact_version_timeout_and_active_identity(self):
        (self.root / "run").write_text(
            'read -r pid fields </proc/self/stat; printf "%s\\n" "$pid"; read -r wait_for_parent\n')
        config = self.root / "config.json"
        config.write_text('{"log":{"access":"none","error":""}}\n')
        active = subprocess.Popen(["xray", "run", "-config", str(config)], executable="/bin/sh",
                                  cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        active_pid = active.stdout.readline().strip()
        self.addCleanup(active.stdout.close)
        self.addCleanup(active.stdin.close)
        self.addCleanup(active.wait, 5)
        self.addCleanup(active.terminate)
        candidate = self.root / "candidate"
        candidate.write_text("""#!/bin/sh
case "$*" in
version) printf 'Xray 26.10.21\n';;
"run -test -config $PWD/config.json") exit 0;;
*) exit 91;;
esac
""")
        candidate.chmod(0o700)
        fixture = """
# Use a shell-readable fixture on hosts where /tmp is mounted noexec.
timeout() {
    kill_grace="$2"; duration="${TIMEOUT_OVERRIDE:-$3}"; shift 3
    while [ "$#" -gt 0 ]; do
        case "$1" in env|-i|*=*) shift;; *) break;; esac
    done
    command timeout -k "$kill_grace" "$duration" /bin/sh "$@"
}
ubus() { printf '{}'; }
jsonfilter() { case "$*" in *instances.xray.pid*) printf '%s' "$ACTIVE_PID";; *) return 1;; esac; }
binary=/bin/sh; config="$TEST_ROOT/config.json"; scratch_dir="$TEST_ROOT"; version="$TAG"
active="$(core_active_snapshot)" || exit 90
core_test_candidate "$TEST_ROOT/candidate" "$TEST_ROOT" || exit 1
[ "$(core_active_snapshot)" = "$active" ] || exit 91
"""
        for tag, expected in ((TAG, 0), ("v26.10.210", 1)):
            result = self.run_shell(fixture, ACTIVE_PID=active_pid, TAG=tag)
            self.assertEqual(result.returncode, expected, result.stderr)
        candidate.write_text("#!/bin/sh\nwhile :; do :; done\n")
        result = self.run_shell(fixture, ACTIVE_PID=active_pid, TAG=TAG, TIMEOUT_OVERRIDE="1")
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(active.poll())
        self.assertEqual(config.read_text(), '{"log":{"access":"none","error":""}}\n')


if __name__ == "__main__":
    unittest.main()
