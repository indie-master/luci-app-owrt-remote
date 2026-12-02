"""Execute Transport Manager's POSIX functions without touching host services."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
AGENT = (ROOT / "files/usr/sbin/owrt-remote").read_text()
sys.path.insert(0, str(ROOT / "docker"))
from transport_profiles import REALITY_PROFILES, SECURE_PROFILES


class TransportManagerAgentTest(unittest.TestCase):
    def shell(self, code, directory, **env):
        shell = ["sh"]
        if os.getenv("RO_TEST_BUSYBOX"):
            shell = ["busybox", "ash"]
            self.assertIsNotNone(shutil.which(shell[0]))
        return subprocess.run(
            [*shell, "-c", code, "transport-test", str(directory)],
            env={**os.environ, **env}, capture_output=True, text=True, timeout=15,
        )

    def test_assignment_snapshot_replacement_revocation_and_corruption(self):
        store = AGENT.split("transport_store() (", 1)[1].split("\ntransport_profile_target()", 1)[0]
        cache = AGENT.split("transport_cache_assignments() (", 1)[1].split("\ntransport_wait()", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            code = r'''
transport_dir="$1/state"
transport_work="$1"
mkdir "$transport_dir"
jsonfilter() {
    case "$4" in
        '@.profiles') cat "$2" ;;
        '@.profiles[0]') ! grep -qx '\[\]' "$2" ;;
        *) return 1 ;;
    esac
}
transport_assignment_target() { printf 'profile:1'; }
transport_render_assignment() { printf 'profile:1'; }
transport_ref() { cat "$1"; }
validate_xray_config() { [ "${INCOMPATIBLE:-0}" = 0 ]; }
''' + "transport_store() (" + store + "transport_cache_assignments() (" + cache + r'''
set -e
source="$1/assignments.json"
snapshot="$transport_dir/assignments.snapshot"
printf '[1]\n' >"$source"
transport_cache_assignments
transport_read_cached_assignments "$1/read.json"
cmp "$source" "$1/read.json"
[ "$(stat -c %a "$snapshot")" = 600 ]
printf 'damage\n' >>"$snapshot"
if transport_read_cached_assignments "$1/read.json"; then exit 1; fi
printf '[2]\n' >"$source"
if INCOMPATIBLE=1 transport_cache_assignments; then exit 1; fi
if transport_read_cached_assignments "$1/read.json"; then exit 1; fi
printf '[]\n' >"$source"
transport_cache_assignments
transport_read_cached_assignments "$1/read.json"
cmp "$source" "$1/read.json"
'''
            result = self.shell(code, directory)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_saved_secure_assignments_preserve_network_and_security(self):
        functions = AGENT.split("transport_render_assignment() (", 1)[1].split("\ntransport_stage()", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parser = root / "field.py"
            parser.write_text(r"""
import json, sys
try:
    expr = sys.argv[2][1:].replace('[', '.').replace(']', '')
    value = json.load(open(sys.argv[1]))
    for part in expr.strip('.').split('.'):
        value = value[int(part)] if isinstance(value, list) else value[part]
except (KeyError, IndexError):
    sys.exit(1)
print(value)
""")
            for kind in (*SECURE_PROFILES, "tcp"):
                with self.subTest(kind=kind):
                    network = {"wss": "ws", "tcp-tls": "tcp"}.get(kind, kind.removeprefix("reality-"))
                    security = "reality" if kind in REALITY_PROFILES else "none" if kind == "tcp" else "tls"
                    pair = [
                        {"settings": {"address": "dial.example.invalid", "port": 443, "id": f"uuid-{role}",
                                      "reverse": {"tag": f"reverse-{role}"}},
                         "streamSettings": {"network": network, "security": security,
                                            "tlsSettings": {"serverName": "tls.example.invalid"},
                                            "realitySettings": {"serverName": "reality.example.invalid",
                                                                "publicKey": "fixture", "shortId": "abcd"},
                                            "wsSettings": {"path": "/ws/"},
                                            "xhttpSettings": {"path": "/xhttp/"},
                                            "grpcSettings": {"serviceName": "service"}}}
                        for role in ("admin", "ssh")
                    ]
                    if security == "reality":
                        for item in pair:
                            del item["streamSettings"]["tlsSettings"]
                    (root / "saved.json").write_text(json.dumps({
                        "remarks": "ro-profile:example:1|original.example.invalid",
                        "outbounds": [{}, {}, *pair],
                    }))
                    (root / "assignments.json").write_text(json.dumps({
                        "profiles": [{"profile_id": "example", "revision": 1, "transport": kind,
                                      "outbounds": pair}],
                    }))
                    for source, address in (("saved.json", "original"), ("", "dial")):
                        code = r'''
jsonfilter() { python3 "$transport_work/field.py" "$2" "$4"; }
render_client_config() {
    printf '%s %s %s %s %s %s\n' "$OWRT_REMOTE_CANDIDATE_TRANSPORT" \
        "$OWRT_REMOTE_CANDIDATE_SNI" "$OWRT_REMOTE_CANDIDATE_HOST" \
        "$OWRT_REMOTE_CANDIDATE_UUID" "$OWRT_REMOTE_CANDIDATE_SSH_UUID" \
        "${OWRT_REMOTE_CANDIDATE_REALITY_SHORT_ID:-none}"
}
transport_work="$1"
''' + "transport_render_assignment() (" + functions + r'''
if [ -n "$SOURCE" ]; then
    transport_render_assignment 0 "$1/$SOURCE"
else
    transport_render_assignment 0
fi
'''
                        result = self.shell(code, root, SOURCE=source)
                        if kind == "tcp":
                            self.assertNotEqual(result.returncode, 0)
                            continue
                        self.assertEqual(result.returncode, 0, result.stderr)
                        sni = "reality" if security == "reality" else "tls"
                        short_id = "abcd" if sni == "reality" else "none"
                        agent_kind = "ws" if kind == "wss" else kind
                        self.assertEqual(result.stdout.strip(),
                                         f'{agent_kind} {sni}.example.invalid '
                                         f'{address}.example.invalid uuid-admin uuid-ssh {short_id}')

    def test_interrupted_trial_boots_previous_config_offline(self):
        functions = AGENT.split("transport_active_config() (", 1)[1].split("\n# Report the userspace", 1)[0]
        code = r'''
transport_dir="$1"
transport_ref() { printf '%s' verified; }
uci_get() { printf '%s' "$transport_dir/running.json"; }
core_pending() { return 1; }
transport_render_assignment() { cat "$2"; }
validate_xray_config() { [ -s "$1" ]; }
transport_store() { cp "$1" "$2"; }
transport_active_config
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "active.json").write_text("candidate")
            (root / "pending.json").write_text("previous")
            (root / "trial-boot").write_text("a-different-boot-id")
            launch = "transport_active_config() (" + functions + code
            result = self.shell(launch, root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "running.json").read_text(), "previous")
            (root / "trial-boot").write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
            result = self.shell(launch, root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "running.json").read_text(), "candidate")

    def test_offline_trial_reboot_and_unavailable_verifier_restore_local_config(self):
        recovery = AGENT.split("\ntransport_offline_journal()", 1)[1].split("\ntransport_recover()", 1)[0]
        active = AGENT.split("\ntransport_active_config()", 1)[1].split("\n# Report the userspace", 1)[0]
        code = "transport_offline_journal()" + recovery + "\ntransport_active_config()" + active + r'''
transport_dir="$1"
transport_work="$1"
transport_ref() { cat "$1"; }
uci_get() { printf '%s' "$1" | sed "s|xray_config|$transport_dir/running.json|"; }
core_pending() { return 1; }
core_boot_id() { printf '%s' "$BOOT"; }
core_now() { printf 15; }
transport_render_assignment() { cat "$2"; }
validate_xray_config() { [ -s "$1" ]; }
transport_store() { cp "$1" "$2"; }
xray_running() { [ -s "$transport_dir/running.json" ]; }
transport_restart_instance() { transport_active_config >/dev/null; }
transport_request() { return 1; }
transport_history_record() { :; }
case "$ACTION" in
    boot) transport_active_config >/dev/null ;;
    recover) ! transport_offline_recover ;;
esac
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "active.json").write_text("primary")
            (root / "offline-candidate.json").write_text("reserve")
            (root / "offline-journal").write_text("id trial old-boot 60 primary reserve loss\n")
            for boot, action, expected in (("old-boot", "boot", "reserve"),
                                           ("new-boot", "boot", "primary"),
                                           ("old-boot", "boot", "reserve"),
                                           ("old-boot", "recover", "primary")):
                with self.subTest(boot=boot, action=action):
                    result = self.shell(code, root, BOOT=boot, ACTION=action)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual((root / "running.json").read_text(), expected)
            self.assertIn(" rolled_back ", (root / "offline-journal").read_text())

    def test_manual_pilot_respects_transport_lock_and_offline_journal(self):
        function = AGENT.split("\ncore_guarded_pilot()", 1)[1].split("\ncore_mutation_lock()", 1)[0]
        code = "core_guarded_pilot()" + function + r'''
transport_dir="$1"
xray_bootstrap_lock() { [ "$1" = transport ] && [ "$AVAILABLE" = yes ]; }
xray_bootstrap_unlock() { touch "$transport_dir/unlocked"; }
core_mutation_lock() { :; }
core_pending() { return 1; }
pilot_start() { touch "$transport_dir/pilot-started"; }
core_guarded_pilot
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertNotEqual(self.shell(code, root, AVAILABLE="no").returncode, 0)
            self.assertFalse((root / "pilot-started").exists())
            (root / "offline-journal").touch()
            self.assertNotEqual(self.shell(code, root, AVAILABLE="yes").returncode, 0)
            self.assertTrue((root / "unlocked").exists())
            self.assertFalse((root / "pilot-started").exists())
            (root / "offline-journal").unlink()
            self.assertEqual(self.shell(code, root, AVAILABLE="yes").returncode, 0)
            self.assertTrue((root / "pilot-started").exists())

    def test_agent_reports_effective_fallback_policy_and_allowlisted_reason(self):
        functions = AGENT.split("transport_threshold() {", 1)[1].split("\ntransport_tick()", 1)[0]
        code = r'''
transport_dir="$1"
truthy() { [ "$1" = 1 ]; }
safe_num() { printf '%s' "$1"; }
uci_get() {
    case "$1" in
        transport_fallback_enabled) printf 1 ;;
        transport_loss_seconds) printf 0090 ;;
        transport_failed_percent) printf 9999 ;;
        heartbeat_interval) printf 0045 ;;
        *) printf '%s' "$2" ;;
    esac
}
''' + "transport_threshold() {" + functions + "\ntransport_health_report"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "last-reason").write_text("latency")
            result = self.shell(code, root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {
                "enabled": True, "reason": "latency", "loss_seconds": 90, "critical_latency_ms": 1500,
                "failed_percent": 50, "primary_stable_seconds": 180, "cooldown_seconds": 120,
                "heartbeat_seconds": 45,
            })
            (root / "last-reason").write_text('unexpected"field')
            result = self.shell(code, root)
            self.assertEqual(json.loads(result.stdout)["reason"], "")

    def test_valid_policy_is_persisted_and_malformed_update_keeps_last_policy(self):
        functions = AGENT.split("transport_policy_apply() (", 1)[1].split("\ntransport_tick()", 1)[0]
        code = r'''
transport_dir="$1"
transport_store() { cp "$1" "$2"; }
jsonfilter() {
    case "$4" in
        *.enabled) printf true ;;
        *.loss_seconds) printf "%s" "$LOSS" ;;
        *.critical_latency_ms) printf 1700 ;;
        *.failed_percent) printf 75 ;;
        *.primary_stable_seconds) printf 240 ;;
        *.cooldown_seconds) printf 150 ;;
        *.heartbeat_seconds) printf 45 ;;
        *) return 1 ;;
    esac
}
''' + "transport_policy_apply() (" + functions + '\ntransport_policy_apply "$1/hub.json" "$1/temp.json"'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = self.shell(code, root, LOSS="90")
            self.assertEqual(result.returncode, 0, result.stderr)
            policy = (root / "policy.json").read_text()
            self.assertEqual(json.loads(policy)["loss_seconds"], 90)
            for invalid in ("9999", "false", "090"):
                self.assertNotEqual(self.shell(code, root, LOSS=invalid).returncode, 0)
                self.assertEqual((root / "policy.json").read_text(), policy)

    def test_history_persists_revisions_without_assignment_ids(self):
        functions = AGENT.split("transport_history_record() (", 1)[1].split("\ntransport_verify_activation()", 1)[0]
        code = r'''
transport_dir="$1"
transport_work="$1"
transport_store() { cp "$1" "$2"; }
date() { printf 50000; }
''' + "transport_history_record() (" + functions + r'''
transport_history_record null '{"profile_id":"fallback","revision":7,"assignment_id":"1234"}' loss failed pending
transport_history_confirm_rollback
transport_history_recent
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "history").write_text('{"time":1,"source":null}\n')
            result = self.shell(code, root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {
                "time": 50000, "source": None, "target": {"profile_id": "fallback", "revision": 7},
                "reason": "loss", "result": "failed", "rollback": "restored",
            })
            self.assertEqual((root / "history").read_text(), result.stdout)

    def test_offline_check_requires_matching_cache_and_explicit_verifier_result(self):
        function = AGENT.split("transport_offline_check() {", 1)[1].split("\ntransport_tick()", 1)[0]
        code = r'''
transport_work="$1"
transport_read_cached_assignments() { [ "$CACHE" = valid ]; }
transport_assignment_target() { printf '%s' "$CACHED_REF"; }
transport_request() {
    [ "$1:$2" = health-check:primary ] || exit 2
    touch "$transport_work/queried"
    [ "$RESPONSE" != unavailable ] && printf '%s' "$RESPONSE"
}
jsonfilter() { cat; }
''' + "transport_offline_check() {" + function + "\ntransport_offline_check primary"
        for cache, ref, response, queried, success in (
            ("invalid", "primary", "true", False, False),
            ("valid", "revoked", "true", False, False),
            ("valid", "primary", "false", True, True),
            ("valid", "primary", "unexpected", True, False),
            ("valid", "primary", "unavailable", True, False),
            ("valid", "primary", "true", True, True),
        ):
            with self.subTest(cache=cache, ref=ref, response=response), tempfile.TemporaryDirectory() as directory:
                result = self.shell(code, directory, CACHE=cache, CACHED_REF=ref, RESPONSE=response)
                self.assertEqual(result.returncode == 0, success, result.stderr)
                self.assertEqual((Path(directory) / "queried").exists(), queried)

    def test_loss_preserves_running_channel_and_limits_failed_trial_retries(self):
        functions = AGENT.split("transport_tick() {", 1)[1].split("\ntransport_active_config()", 1)[0]
        code = r'''
transport_dir="$1"
transport_work="$1"
xray_runtime_dir() { printf '%s' "$transport_dir"; }
awk() { printf '%s\n' "$NOW"; }
uci_get() { printf '%s\n' "$2"; }
safe_num() { printf '%s\n' "$1"; }
transport_threshold() { printf '%s\n' "$2"; }
transport_ref() { basename "$1"; }
transport_heartbeat_interval() { printf 30; }
transport_request() {
    case "$1" in
        probe) printf '{"ok":false}' ;;
        profiles) [ "$REACHABLE" = yes ] ;;
    esac
}
jsonfilter() { printf false; }
transport_offline_check() { return 1; }
transport_assignment_target() { printf primary; }
transport_stage() {
    printf '%s\n' "$1" >>"$transport_dir/trials"
    return 1
}
stop_xray() { touch "$transport_dir/stopped"; }
xray_running() { [ "$RUNNING" = yes ]; }
wan_recover_xray() { touch "$transport_dir/recovered"; }
''' + "transport_tick() {" + functions + "\ntransport_stage_file=\"$1/staged.json\"\ntransport_tick || :"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "transport-health").write_text("1 0 1100 30 primary 55\n")
            for now, reachable, running in ((62, "no", "no"), (92, "yes", "yes"), (122, "yes", "yes")):
                result = self.shell(code, root, NOW=str(now), REACHABLE=reachable, RUNNING=running)
                self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((root / "recovered").exists())
            self.assertFalse((root / "stopped").exists())
            self.assertEqual((root / "trials").read_text().splitlines(), ["0", "1", "2"])
            self.assertEqual((root / "transport-health").read_text().split()[3:6], ["0", "none", "0"])
