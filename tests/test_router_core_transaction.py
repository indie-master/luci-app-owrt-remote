"""Local fault-injection fixtures. No router, HUB, procd or network access."""
from email.message import Message
import hashlib
import json
import os
from pathlib import Path
import shlex
import sqlite3
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_host_policy import hub


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "files/usr/sbin/owrt-remote"
BOOT = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
OP = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


class CoreJournalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.functions = self.directory / "agent-functions"
        self.functions.write_text(SCRIPT.read_text().split('\ncmd="${1:-help}"', 1)[0]
                                  .replace("/tmp/owrt-xray", str(self.directory / "runtime")))
        self.shell = shlex.split(os.environ.get("RO_TEST_SHELL", "sh"))

    def call(self, body, expected=0):
        result = subprocess.run(
            self.shell + ["-c", '. "$1"; cd "$2";\n' + body,
                          "core-fixture", str(self.functions), str(self.directory)],
            text=True, capture_output=True, timeout=25,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result.stdout

    def setup_shell(self):
        return f'''
umask 077
mkdir -p "$PWD/runtime" "$PWD/cache/core" "$PWD/update"
core_update_dir="$PWD/update"
core_journal="$core_update_dir/core.journal"
# Map the fixture owner's UID to simulated root, only for this disposable tree.
# Keep the real mode, symlink, mount and lock checks in the agent under test.
stat() {{
    if [ "$#" = 3 ] && [ "$1:$2" = '-c:%u' ]; then
        case "$3" in
            "$PWD"|"$PWD"/*)
                if [ "$(command stat "$@")" = "{os.geteuid()}" ]; then
                    printf '0\\n'; return 0
                fi ;;
        esac
    fi
    command stat "$@"
}}
xray_runtime_dir() {{ printf '%s/runtime' "$PWD"; }}
xray_cache_dir() {{ printf '%s/cache' "$PWD"; }}
xray_cache_mount() {{ printf '%s %s rw\n' "$1" "${{test_filesystem:-ext4}}"; }}
core_tx_config() {{ printf '%s/live-config' "$PWD"; }}
core_boot_id() {{ printf '%s' "${{test_boot:-{BOOT}}}"; }}
core_now() {{ printf '%s' "${{test_time:-20}}"; }}
xray_process_start() {{ printf '%s' "${{test_birth:-9}}"; }}
core_version() {{ printf v1.2.3; }}
ubus() {{ printf '{{}}'; }}
jsonfilter() {{ cat >/dev/null; return 1; }}
core_procd() {{ printf '%s\\n' "$1" >>"$PWD/procd"; }}
printf old-core > "$PWD/binary"
printf new-core > "$PWD/candidate"
printf '{{"config":"before"}}' >"$PWD/live-config"
from="$(xray_digest "$PWD/binary")"
target="$(xray_digest "$PWD/candidate")"
config_hash="$(xray_digest "$PWD/live-config")"
store="$(core_store)" || exit 49
core_save_archive "$PWD/binary" "$from" && core_save_archive "$PWD/candidate" "$target" || exit 50
core_snapshot_config "$PWD/live-config" "$store/config-$config_hash" "$config_hash" || exit 51
from_version=v1.2.3; target_version=v1.2.4
older=-; older_version=-; oldest=-; oldest_version=-
phase=TRIAL; generation=4; owner=123; birth=9; deadline=80
operation={OP}; boot={BOOT}; reason=pending; receipt=-; assets=/tmp/owrt-xray
'''

    def test_bounded_commands_do_not_leak_transaction_locks(self):
        # BusyBox timeout's monitor can outlive the foreground command.
        # The holder must retain its locks until the operation returns;
        # after it exits, even the still-living monitor must not own them.
        self.call(r'''
(
    exec 4>"$PWD/l4" 5>"$PWD/l5" 6>"$PWD/l6" 7>"$PWD/l7" 8>"$PWD/l8" 9>"$PWD/l9"
    for fd in 4 5 6 7 8 9; do flock -nx "$fd" || exit 91; done
    core_timeout -k 2 20 true || exit 92
    core_timeout -k 2 20 sh -c 'exit 7'
    [ "$?" = 7 ] || exit 93
    for fd in 4 5 6 7 8 9; do
        if flock -nx "$PWD/l$fd" true; then exit 94; fi
    done
) || exit 95
for fd in 4 5 6 7 8 9; do flock -nx "$PWD/l$fd" true || exit 96; done
if core_timeout -s KILL 1 sleep 5; then exit 97; fi
''')

    def test_timeout_children_cannot_inherit_transaction_fds(self):
        self.call(r'''
(
    exec 4>lock-4 5>lock-5 6>lock-6 7>lock-7 8>lock-8 9>lock-9
    for fd in 4 5 6 7 8 9; do flock -nx "$fd" || exit 60; done
    core_timeout -k 1 2 sh -c '
        for fd in 4 5 6 7 8 9; do
            [ ! -e "/proc/self/fd/$fd" ] || exit 61
        done
    ' || exit 62
    core_timeout -k 1 1 sh -c 'while :; do :; done' 2>/dev/null && exit 63
    for fd in 4 5 6 7 8 9; do
        flock -nx "lock-$fd" true && exit 64
    done
    exit 0
) || exit "$?"
for fd in 4 5 6 7 8 9; do flock -nx "lock-$fd" true || exit 65; done
''')

    def test_unmodified_private_dir_requires_root_and_safe_mode(self):
        self.call('core_private_dir "$PWD"', expected=0 if os.geteuid() == 0 else 1)
        self.call('mkdir -m 0777 unsafe; chmod 0777 unsafe; ! core_private_dir "$PWD/unsafe"')
        self.call('ln -s "$PWD" alias; ! core_private_dir "$PWD/alias"')

    def test_power_loss_restores_previous_selection_in_each_pending_phase(self):
        for phase in ("SWITCHING", "TRIAL", "RESTORING"):
            with self.subTest(phase=phase):
                body = self.setup_shell() + f'''
phase={phase}
[ "$phase" != RESTORING ] || reason=failed
core_write || exit 51
printf modified >"$PWD/live-config"
test_boot=cccccccc-cccc-cccc-cccc-cccccccccccc
prepare_xray_tmp() {{ exit 99; }}
core_recover boot && ensure_xray_available || exit 52
[ "$(cat "$(xray_bin_path)")" = old-core ] || exit 53
[ "$(xray_digest "$PWD/live-config")" = "$config_hash" ] || exit 54
[ ! -e "$PWD/procd" ] || exit 55
inode="$(stat -c '%d:%i' "$PWD/live-config")"
core_recover boot && [ "$inode" = "$(stat -c '%d:%i' "$PWD/live-config")" ] || exit 56
core_tx_status
'''
                state = json.loads(self.call(body))
                self.assertEqual(state["phase"], "RESTORING")
                self.assertEqual(state["generation"], 4)
                self.assertEqual(state["remote_channels"], "unverified")

    def test_watchdog_bounds_live_trial_and_recovers_interruption(self):
        for mode, values, reason in (
            ("watchdog", "test_time=81", "timeout"),
            ("watchdog", "test_birth=10", "interrupted"),
            ("failed", ":", "failed"),
        ):
            with self.subTest(reason=reason):
                (self.directory / "procd").unlink(missing_ok=True)
                (self.directory / "runtime/core-recovery-retry").unlink(missing_ok=True)
                body = self.setup_shell() + f'''
core_write || exit 54
core_recover watchdog && core_pending || exit 55
{values}
core_recover {mode} && core_recover {mode} || exit 56
[ "$(cat "$PWD/procd")" = start ] || exit 57
[ "$(cat "$(xray_bin_path)")" = old-core ] || exit 58
core_tx_status
'''
                state = json.loads(self.call(body))
                self.assertEqual((state["phase"], state["reason"]), ("RESTORING", reason))

    def test_recovery_retries_failed_exec_and_exhausted_respawn_with_backoff(self):
        self.call(self.setup_shell() + r'''
core_write || exit 100
test_time=81
transport_active_config() { printf changed >"$PWD/live-config"; return 1; }
core_procd() {
	# A launch must be able to acquire bootstrap synchronously.
	xray_bootstrap_lock bootstrap 1 && xray_bootstrap_unlock || return 1
	printf '%s\n' "$1" >>"$PWD/procd"
	[ "$1:$test_time" != start:126 ]
}
state=missing
jsonfilter() {
	cat >/dev/null
	[ "$state" = exhausted ] || return 1
	case "$2" in
		*.command\[0\]) printf /usr/sbin/owrt-remote ;;
		*.command\[1\]) printf run ;;
		*.running) printf false ;;
	esac
}
core_recover watchdog && core_pending || exit 101
state=exhausted
for test_time in 82 90 110 125; do
	[ "$(core_run_config)" = "$PWD/live-config" ] || exit 102
	# Record a real launch identity, then fail the exec without running any router code.
	(xray_process_identity &&
		core_record_recovery_launch "$(core_runtime_bin "$from")" "$PWD/live-config" "$XRAY_SELF_PID" "$XRAY_SELF_BIRTH" &&
		exec /nonexistent-fixture-xray) 2>/dev/null && exit 103
	[ -s "$PWD/runtime/core-recovery-launch" ] || exit 104
	core_recover watchdog && core_pending || exit 104
	[ "$(xray_digest "$PWD/live-config")" = "$config_hash" ] || exit 105
done
[ "$(wc -l <"$PWD/procd")" -eq 1 ] || exit 106
test_time=126
if core_recover watchdog; then exit 107; fi
core_pending && core_recover manual || exit 107
for test_time in 216 396 696 996; do
	core_recover watchdog && core_pending && core_recover manual || exit 107
done
[ "$(wc -l <"$PWD/procd")" -eq 11 ] || exit 108
[ -f "$store/$target.gz" ] && [ -f "$store/config-$config_hash" ] || exit 109
''')

    def test_late_source_requires_process_version_and_config_evidence_without_hub(self):
        self.call(self.setup_shell() + r'''
# Use a real executable/PID with synthetic procd and argv snapshot evidence.
cp /bin/sleep "$PWD/binary" || exit 110
from="$(xray_digest "$PWD/binary")"
core_save_archive "$PWD/binary" "$from" && core_write || exit 111
test_time=81
xray_process_start() { awk '{sub(/^.*\) /, ""); print $20}' "/proc/$1/stat" 2>/dev/null; }
core_recover watchdog && core_pending || exit 112
/bin/sh -c 'read -r pid rest </proc/self/stat; printf "%s\n" "$pid" >source-pid; exec /bin/sleep 15' >/dev/null 2>&1 &
child=$!
trap 'kill "$child" 2>/dev/null; wait "$child" 2>/dev/null' EXIT
for tick in 1 2 3 4 5; do
	if read -r source_pid 2>/dev/null <source-pid && [ "/proc/$source_pid/exe" -ef /bin/sleep ]; then break; fi
	sleep 1
done
[ "/proc/$source_pid/exe" -ef /bin/sleep ] || exit 112
source_birth="$(xray_process_start "$source_pid")"
ubus() { printf '{}'; }
jsonfilter() {
	cat >/dev/null
	case "$2" in
		*.command\[0\]) printf /usr/sbin/owrt-remote ;;
		*.command\[1\]) printf run ;;
		*.pid) printf '%s' "$source_pid" ;;
		*.running) printf true ;;
	esac
}
core_active_snapshot() {
	printf '%s %s binary %s %s' "$source_pid" "$source_birth" "$(stat -c '%d:%i' "$config")" "$(xray_digest "$config")"
}
core_trial_post() { exit 113; }
test_time=90
core_recover watchdog && core_pending || exit 114
core_record_recovery_launch "$(core_runtime_bin "$from")" "$PWD/live-config" "$source_pid" "$source_birth" || exit 115
printf '%s %s 1.2.4\n' "$source_pid" "$source_birth" >"$PWD/runtime/core-version"
core_recover watchdog && core_pending || exit 116
[ ! -e "$PWD/runtime/core-recovery-observed" ] || exit 117
printf '%s %s 1.2.3\n' "$source_pid" "$source_birth" >"$PWD/runtime/core-version"
core_recover watchdog && core_pending || exit 118
[ -e "$PWD/runtime/core-recovery-observed" ] || exit 119
printf altered >"$PWD/live-config"
test_time=92
core_recover watchdog && core_pending || exit 120
[ ! -e "$PWD/runtime/core-recovery-observed" ] || exit 121
cp "$store/config-$config_hash" "$PWD/live-config"
core_recover watchdog && core_pending || exit 122
test_time=94
core_recover watchdog && core_recover watchdog || exit 123
core_pending && exit 124
[ "$(cat "$PWD/procd")" = start ] || exit 125
[ ! -e "$store/$target.gz" ] || exit 126
transport_active_config() { printf normal-transport; }
[ "$(core_run_config)" = normal-transport ] || exit 127
core_tx_status | grep -q '"phase":"ROLLED_BACK".*"remote_channels":"unverified"'
''')

    def test_reboot_and_wan_wait_leave_existing_launcher_alone(self):
        self.call(self.setup_shell() + r'''
core_write || exit 130
test_time=81
core_recover watchdog && core_pending || exit 131
test_boot=cccccccc-cccc-cccc-cccc-cccccccccccc
test_time=5
printf altered >"$PWD/live-config"
if core_run_config; then exit 132; fi
core_recover boot && core_pending || exit 133
[ "$(core_run_config)" = "$PWD/live-config" ] || exit 134
[ "$(cat "$PWD/procd")" = start ] || exit 135
state=missing
jsonfilter() {
	cat >/dev/null
	[ "$state" = running ] || return 1
	case "$2" in
		*.command\[0\]) printf /usr/sbin/owrt-remote ;;
		*.command\[1\]) printf run ;;
		*.pid) printf '%s' "$launcher" ;;
		*.running) printf true ;;
	esac
}
# Boot registration has a grace window before watchdog may re-register.
test_time=7
core_recover watchdog && core_pending || exit 137
[ "$(wc -l <"$PWD/procd")" -eq 1 ] || exit 138
state=running
uci_get() { [ "$1" = wan_direct ] && printf 1; }
wan_select_interface() { return 1; }
# The test runner may be ash or another shell. Supply a /bin/sh launcher.
mkfifo wan-wait
/bin/sh -c 'read -r pid rest </proc/self/stat; printf "%s\n" "$pid" >wan-pid; read -r unused <wan-wait' >/dev/null 2>&1 &
child=$!
trap 'kill "$child" 2>/dev/null; wait "$child" 2>/dev/null' EXIT
for tick in 1 2 3 4 5; do
	read -r launcher 2>/dev/null <wan-pid && break
	sleep 1
done
[ "/proc/$launcher/exe" -ef /bin/sh ] || exit 136
for test_time in 50 150 350; do
	core_recover watchdog && core_pending || exit 139
done
[ "$(wc -l <"$PWD/procd")" -eq 1 ]
''')

    def test_corrupt_rollback_keeps_journal_and_never_starts_another_binary(self):
        body = self.setup_shell() + '''
core_write || exit 59
printf invalid > "$store/$from.gz"
test_time=81
if core_recover watchdog || core_managed_boot || [ -e "$PWD/procd" ]; then exit 60; fi
core_tx_status
'''
        self.assertEqual(json.loads(self.call(body))["phase"], "RESTORING")

    def test_lock_contention_does_not_mutate_journal(self):
        body = self.setup_shell() + '''
core_write || exit 61
test_time=81
(
	core_update_locks || exit 62
	if core_recover watchdog; then exit 63; fi
	core_pending
) || exit 64
(
	xray_bootstrap_lock transport 1 || exit 65
	if core_recover watchdog; then exit 66; fi
	xray_bootstrap_unlock
) || exit 67
(
	core_mutation_lock || exit 65
	if core_recover watchdog; then exit 66; fi
	[ ! -e "$PWD/runtime/transport-lock" ]
) || exit 67
core_recover watchdog || exit 68
core_tx_status
'''
        self.assertEqual(json.loads(self.call(body))["reason"], "timeout")

    def test_commit_keeps_active_and_two_previous_images(self):
        body = self.setup_shell() + '''
printf third >"$PWD/older"
printf fourth >"$PWD/oldest"
older="$(xray_digest "$PWD/older")"; older_version=v1.2.2
oldest="$(xray_digest "$PWD/oldest")"; oldest_version=v1.2.1
core_save_archive "$PWD/older" "$older" && core_save_archive "$PWD/oldest" "$oldest" || exit 90
core_write || exit 91
core_trial_snapshot() { printf evidence; }
core_commit "$operation" evidence "$(printf '%064d' 2)" || exit 92
for kept in "$from" "$target" "$older"; do
	[ -f "$store/$kept.gz" ] || exit 93
done
[ ! -e "$store/$oldest.gz" ] || exit 94
core_tx_status
'''
        self.assertEqual(json.loads(self.call(body))["phase"], "COMMITTED")

    def test_replay_wrong_receipt_and_expired_commit_rejected(self):
        body = self.setup_shell() + '''
router=router1; scratch_dir="$PWD"
core_write || exit 68
core_trial_snapshot() { printf evidence; }
response_key="$(printf '%064d' 2)"
jsonfilter() {
	case "$4" in
		*.id) printf '%s' "${trial_router:-router1}" ;;
		*.operation) printf '%s' "${trial_op:-$operation}" ;;
		*.generation) printf '%s' "${trial_gen:-4}" ;;
		*.sha256) printf '%s' "${trial_hash:-$target}" ;;
		*.receipt) printf '%s' "$response_key" ;;
	esac
}
accepted="$(core_receipt)" && [ "$accepted" = "$response_key" ] || exit 69
for field in trial_router trial_op trial_gen trial_hash; do
	( export "$field=wrong"; if core_receipt; then exit 1; fi ) || exit 70
done
if core_commit replay evidence "$accepted" ||
	 (test_time=81; core_commit "$operation" evidence "$accepted") ||
	 core_commit "$operation" stale "$accepted"; then exit 71; fi
core_commit "$operation" evidence "$accepted" || exit 72
if core_commit "$operation" evidence "$accepted"; then exit 73; fi
core_tx_status
'''
        self.assertEqual(json.loads(self.call(body))["phase"], "COMMITTED")

    def test_foreign_registration_is_not_removed_on_recovery(self):
        body = self.setup_shell() + '''
core_write || exit 74
jsonfilter() { cat >/dev/null; printf /some/foreign/xray; }
test_time=81
if core_recover watchdog || [ -e "$PWD/procd" ]; then exit 75; fi
core_tx_status
'''
        self.assertEqual(json.loads(self.call(body))["phase"], "RESTORING")

    def test_foreign_registration_appearing_during_preparation_is_left_alone(self):
        self.call(self.setup_shell() + r'''
core_write || exit 74
core_version() { : >"$PWD/foreign"; printf v1.2.3; }
jsonfilter() {
	cat >/dev/null
	[ -e "$PWD/foreign" ] || return 1
	case "$2" in
		*.command\[0\]) printf /some/foreign/xray ;;
		*.running) printf true ;;
	esac
}
test_time=81
if core_recover watchdog || [ -e "$PWD/procd" ]; then exit 75; fi
core_pending
''')

    def test_cutover_publishes_recovery_before_stop_and_releases_bootstrap_before_start(self):
        for outcome in ("ok", "stop-failed", "start-failed", "COMMITTED", "ROLLED_BACK"):
            with self.subTest(outcome=outcome):
                (self.directory / "update/core.journal").unlink(missing_ok=True)
                body = self.setup_shell() + f'''
mkdir -p "$PWD/scratch" "$PWD/transport" "$PWD/pilot"
transport_dir="$PWD/transport"; pilot_dir="$PWD/pilot"
outcome={outcome}
uci_get() {{ printf '%s' "$2"; }}
xray_bin_path() {{ printf '%s/runtime/xray' "$PWD"; }}
cp "$PWD/binary" "$(xray_bin_path)" || exit 80
core_secure_transport() {{ :; }}
core_elf_identity() {{ :; }}
core_check_elf() {{ :; }}
core_trial_post() {{ :; }}
core_test_candidate() {{ :; }}
core_space() {{ :; }}
core_watchdog_running() {{ :; }}
read -r fixture_pid ignored </proc/self/stat || exit 80
fixture_config_hash="$config_hash"
core_active_snapshot() {{ printf '%s 9 dev:inode dev:inode %s' "$fixture_pid" "$fixture_config_hash"; }}
core_candidate_selection() {{
	candidate="$PWD/candidate"
	target="$(xray_digest "$candidate")"
	target_version=v1.2.4
	size="$(wc -c <"$candidate")"
}}
case "$outcome" in
	COMMITTED|ROLLED_BACK)
		previous_operation=cccccccc-cccc-cccc-cccc-cccccccccccc
		operation="$previous_operation"; phase="$outcome"
		if [ "$phase" = COMMITTED ]; then
			reason=accepted; receipt="$from"; target="$from"; target_version="$from_version"
		else
			reason=interrupted
		fi
		ledger="$core_update_dir/core-tasks"
		mkdir -p "$ledger" || exit 83
		previous_record="$ledger/$(printf %s "$previous_operation" | tr -d '-')"
		printf 'intent %s restart - - - main %s %s\n' "$previous_operation" "$generation" "$target" >"$previous_record"
		core_write || exit 84
		(
			core_worker_write() {{ return 1; }}
			core_begin activate v1.2.4 stable "$PWD/scratch" 123 9 {OP}
		) && exit 85
		core_read && [ "$phase:$operation:$generation" = "$outcome:$previous_operation:4" ] || exit 86
		expected_receipt="$(printf %s "$outcome" | tr A-Z a-z)"
		outcome=ok ;;
esac
core_procd_stop() {{
	core_read && [ "$phase" = SWITCHING ] &&
		core_archive_ok "$store/$from.gz" "$from" &&
		[ "$(xray_digest "$store/config-$config_hash")" = "$config_hash" ] &&
		{{ [ -z "$previous_record" ] ||
			grep -q "^$expected_receipt $previous_operation restart - - - main 4 " "$previous_record"; }} &&
		[ "$outcome" != stop-failed ]
}}
core_procd() {{
	[ "$1" = start ] && core_read && [ "$phase" = TRIAL ] &&
		xray_bootstrap_lock bootstrap 1 && xray_bootstrap_unlock &&
		[ "$outcome" != start-failed ]
}}
if core_begin activate v1.2.4 stable "$PWD/scratch" 123 9 {OP}; then
	[ "$outcome" = ok ] || exit 81
else
	[ "$outcome" != ok ] || exit 82
fi
core_tx_status
'''
                state = json.loads(self.call(body))
                self.assertEqual(state["phase"], "SWITCHING" if outcome == "stop-failed" else "TRIAL")

    def test_procd_request_only_targets_owned_instance(self):
        self.call('''
ubus() { printf '%s\\n' "$*" >>"$PWD/ubus"; }
core_procd stop && core_procd start
''')
        stop, start = (self.directory / "ubus").read_text().splitlines()
        self.assertIn('service delete {"name":"owrt-remote","instance":"xray"}', stop)
        self.assertIn('service add {"name":"owrt-remote","instances":{"xray":', start)
        self.assertNotIn('"heartbeat"', start)

    def test_nested_volatile_mount_cannot_store_rollback(self):
        self.call(self.setup_shell() + "\ntest_filesystem=tmpfs; if core_store; then exit 76; fi")

    def test_resource_shortfall_prevents_admission(self):
        self.call('''
runtime="$PWD"; store="$PWD"; source_size=33554432; size=33554432
df() { printf 'head\\nfixture 0 0 2048\\n'; }
if core_space; then exit 76; fi
''')

    def test_confirmation_and_option_validation(self):
        for arguments in ("activate --version v1.2.3", "restart --confirm --version v1.2.3",
                          "recover", "status --confirm", "rollback --confirm --version latest",
                          "upgrade --confirm --confirm --version v1.2.3"):
            with self.subTest(arguments=arguments):
                self.call("core_manager " + arguments, expected=1)


class HubCoreEvidenceTests(unittest.TestCase):
    def test_rollback_remote_status_survives_inventory_sanitization(self):
        for phase in ("RESTORING", "ROLLED_BACK"):
            inventory = hub.router_core_inventory({
                "schema": 1, "core_manager": True,
                "core_transaction": {"phase": phase, "remote_channels": "unverified"},
            })
            self.assertEqual(inventory["core_transaction"]["remote_channels"], "unverified")

    def test_trial_tuple_is_router_bound_and_strict(self):
        trial = {"id": "one", "operation": OP, "generation": 4, "sha256": "a" * 64}
        self.assertEqual(hub.router_core_trial(trial, "one"), trial)
        self.assertIsNone(hub.router_core_trial(trial, "two"))
        for field, invalid in (("generation", True), ("sha256", "b" * 65), ("operation", "old"),
                               ("generation", 0)):
            self.assertIsNone(hub.router_core_trial({**trial, field: invalid}, "one"))

    def test_channel_evidence_rejects_held_state_wrong_identity_and_partial_portal(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.executescript("""
            create table routers (id text, deleted_at int, vps_transport text,
                vps_allow_legacy int, last_seen int, status_json text, transport_active_ref text);
            create table transport_router_identity (router_id text, active_hash text, pending_hash text);
        """)
        active_hash = hashlib.sha256(b"a" * 43).hexdigest()
        inventory = {"schema": 1, "state": "running", "transport": "ws"}
        conn.execute("insert into routers values ('one',0,'ws',0,?,?,null)",
                     (hub.now_ts(), json.dumps({"core_inventory": inventory})))
        conn.execute("insert into transport_router_identity values ('one',?,null)", (active_hash,))
        conn.commit()
        handler = hub.Handler.__new__(hub.Handler)
        handler.server = SimpleNamespace(app=SimpleNamespace(conn=lambda: conn))
        handler.request = None
        handler.client_address = ("127.0.0.1", 0)
        handler.headers = Message()
        handler.headers["X-Forwarded-Proto"] = "https"
        handler.headers["Authorization"] = "Bearer " + "b" * 43

        def adapter(operation, **kwargs):
            if operation == "status":
                return {"ready": True, "maintenance_hold": held}
            self.assertEqual((operation, kwargs), ("transport.router_portals", {"router_id": "one", "profile": None}))
            return {"ports": [18180, 18122]}

        held = True
        with patch.object(hub, "unified_xray_enabled", return_value=True), \
                patch.object(hub, "unified_xray_request", side_effect=adapter), \
                patch.object(hub, "probe_transport_channels", side_effect=[None, 1]) as channels:
            with self.assertRaises(PermissionError):
                handler.core_channel_evidence("one")
            handler.headers.replace_header("Authorization", "Bearer " + "a" * 43)
            with self.assertRaises(RuntimeError):
                handler.core_channel_evidence("one")
            channels.assert_not_called()
            held = False
            with self.assertRaises(PermissionError):
                handler.core_channel_evidence("one")
            handler.core_channel_evidence("one")
            self.assertEqual(channels.call_count, 2)
            handler.client_address = ("192.0.2.12", 0)
            with self.assertRaises(PermissionError):
                handler.core_channel_evidence("one")

    def test_receipt_requires_trial_generation_and_both_channel_checks(self):
        handler = hub.Handler.__new__(hub.Handler)
        trial = {"id": "one", "operation": OP, "generation": 4, "sha256": "a" * 64}
        inventory = {"version": "1.2.4", "state": "running",
                     "core_transaction": {"phase": "TRIAL", "generation": 4, "operation": OP,
                                          "target_sha256": "a" * 64}}
        with patch.object(handler, "core_channel_evidence", side_effect=PermissionError) as probe:
            self.assertIsNone(handler.router_core_receipt({"core_inventory": inventory}, trial))
            probe.assert_called_once_with("one")
        with patch.object(handler, "core_channel_evidence") as probe:
            self.assertIsNone(handler.router_core_receipt(
                {"core_inventory": inventory}, {**trial, "generation": 3}))
            self.assertIsNone(handler.router_core_receipt(
                {"core_inventory": inventory}, {**trial, "sha256": "b" * 64}))
            probe.assert_not_called()
            result = handler.router_core_receipt({"core_inventory": inventory}, trial)
            self.assertRegex(result["receipt"], r"^[0-9a-f]{64}$")
            self.assertEqual({key: result[key] for key in trial}, trial)
