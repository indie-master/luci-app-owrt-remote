"""Local SQLite and shell replay regressions for individual core operations."""
from contextlib import closing
from email.message import Message
import hashlib
import json
import os
from pathlib import Path
import select
import shlex
import sqlite3
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_host_policy import hub

ROOT = Path(__file__).resolve().parents[1]
def task_id(seconds=1000, suffix="a"):
    return f"{seconds * 1000:012x}7aaa8" + suffix * 15


REQUEST = task_id()
TOKEN = "b" * 43
SHELL = shlex.split(os.environ.get("RO_TEST_SHELL", "/bin/sh"))


class CoreTaskTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.row_factory = sqlite3.Row
        self.patch("unified_xray_enabled", return_value=True)
        self.adapter = self.patch("unified_xray_request", return_value={"ready": True, "maintenance_hold": False})
        self.clock = self.patch("now_ts", return_value=1000)
        hub.init_db(self.conn)
        for router_id, transport, legacy, protocol in (
            ("one", "ws", 0, 2), ("two", "ws", 0, 2),
            ("legacy", "ws", 1, 2), ("old", "ws", 0, 0),
        ):
            inventory = {"schema": 1, "core_manager": True, "task_protocol": protocol,
                         "transport": "ws", "state": "running"}
            self.conn.execute("""insert into routers(id,name,vless_uuid,vps_transport,vps_allow_legacy,
                last_seen,status_json,created_at,updated_at) values(?,?,?, ?,?,?,?,1000,1000)""",
                (router_id, router_id, router_id, transport, legacy, 1000,
                 json.dumps({"core_inventory": inventory})))
            token = TOKEN if router_id == "one" else "c" * 43
            self.conn.execute("insert into transport_router_identity(router_id,active_hash) values (?,?)",
                              (router_id, hashlib.sha256(token.encode()).hexdigest()))
        self.conn.commit()
        self.payload = {"router_id": "one", "request_id": REQUEST, "action": "restart",
                        "version": None, "channel": None, "digest": None, "confirmed": True}

    def patch(self, name, **kwargs):
        context = patch.object(hub, name, **kwargs)
        self.addCleanup(context.stop)
        return context.start()

    def run_transaction(self, operation, *args):
        with self.conn:
            self.conn.execute("begin immediate")
            return operation(self.conn, *args)

    def queue(self, **fields):
        return self.run_transaction(hub.queue_core_task, {**self.payload, **fields})

    def claim(self, router="one"):
        return self.run_transaction(hub.claim_core_task, router, REQUEST)

    def ack(self, router, sequence, phase):
        return self.run_transaction(hub.acknowledge_core_task, router, REQUEST, sequence, phase)

    def test_lost_post_duplicate_claim_and_ack(self):
        first = self.queue()
        self.adapter.return_value["maintenance_hold"] = True
        self.assertEqual(self.queue(), first)
        with self.assertRaisesRegex(ValueError, "already used"):
            self.queue(router_id="two")
        with self.assertRaisesRegex(ValueError, "held"):
            self.claim()
        self.adapter.return_value["maintenance_hold"] = False
        claimed = self.claim()
        self.assertEqual(claimed, self.claim())
        self.assertEqual(claimed["claimed"], 1)
        self.assertIsNone(self.claim("two"))
        with self.assertRaisesRegex(ValueError, "Unknown claimed"):
            self.ack("two", 1, "committed")
        self.ack("one", 2, "trial")
        with self.assertRaisesRegex(ValueError, "Stale"):
            self.ack("one", 1, "switching")
        self.ack("one", 3, "committed")
        self.ack("one", 3, "committed")
        with self.assertRaisesRegex(ValueError, "Stale"):
            self.ack("one", 4, "failed")
        self.assertIsNone(self.claim())
        self.assertEqual(self.queue()["state"], "committed")

    def test_expiry_blocks_new_tasks_until_claimed_receipt(self):
        self.queue()
        self.claim()
        self.clock.return_value = 1300
        self.assertEqual(self.claim()["ttl"], 0)
        self.assertEqual(self.queue()["state"], "unknown")
        self.conn.execute("update routers set last_seen=1300")
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "pending"):
            self.queue(request_id=task_id(1300, "d"))
        self.ack("one", 1, "restoring")
        self.assertEqual(self.queue()["state"], "unknown")
        self.ack("one", 2, "rolled_back")
        self.assertEqual(self.queue()["state"], "rolled_back")
        self.assertEqual(self.queue(request_id=task_id(1300, "d"))["state"], "queued")
        self.clock.return_value = 1600
        self.assertIsNone(self.claim())
        self.assertEqual(self.queue(request_id=task_id(1300, "d"))["state"], "failed")

    def test_gates_and_strict_payload(self):
        for router, message in (("legacy", "Secure"), ("old", "unsupported")):
            with self.assertRaisesRegex(ValueError, message):
                self.queue(router_id=router)
        for invalid in (
            {"action": []}, {"action": "prepare"}, {"confirmed": 1}, {"url": "https://example.invalid"},
            {"action": "rollback", "version": "v26.3.27", "channel": "testing", "digest": "a" * 64},
        ):
            with self.assertRaises(ValueError):
                self.queue(**invalid)
        self.clock.return_value = 1091
        with self.assertRaisesRegex(ValueError, "Fresh"):
            self.queue()
        self.clock.return_value = 1000
        self.conn.execute("insert into transport_router_task values ('one','x','stage','0','queued',0,'null')")
        self.conn.commit()
        with self.assertRaisesRegex(ValueError, "transport task pending"):
            self.queue()

    def test_protocol_two_ack_binds_action_digest_and_generation(self):
        operation = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20]}-{REQUEST[20:]}"
        digest = "a" * 64
        self.queue(action="upgrade", version="v26.10.21", channel="stable", digest=digest)
        self.claim()
        binding = {"action": "upgrade", "digest": digest, "operation": operation,
                   "generation": "7", "target": digest}
        with self.conn:
            with self.assertRaisesRegex(ValueError, "protocol 2"):
                hub.acknowledge_core_task(self.conn, "one", REQUEST, 2, "trial", legacy_protocol=True)
            hub.acknowledge_core_task(self.conn, "one", REQUEST, 2, "trial", allow_closed=True, binding=binding)
            for change in ({"generation": "8"}, {"action": "downgrade"}, {"digest": "b" * 64},
                           {"target": "b" * 64}, {"operation": operation.replace("-", "")}):
                with self.assertRaises(ValueError):
                    hub.acknowledge_core_task(self.conn, "one", REQUEST, 4, "rolled_back",
                                               allow_closed=True, binding={**binding, **change})
            for _ in range(2):
                hub.acknowledge_core_task(self.conn, "one", REQUEST, 4, "rolled_back",
                                           allow_closed=True, binding=binding)
        self.assertEqual(self.queue(action="upgrade", version="v26.10.21", channel="stable",
                                    digest=digest)["state"], "rolled_back")

    def test_capacity_expiry_eviction_and_clock_rollback(self):
        self.queue()
        self.claim()
        self.ack("one", 4, "committed")
        with patch.object(hub, "CORE_TASK_LIMIT", 1):
            with self.assertRaisesRegex(ValueError, "storage limit"):
                self.queue(request_id=task_id(1000, "d"))
            self.clock.return_value = 5000
            self.conn.execute("update routers set last_seen=5000")
            self.conn.commit()
            next_id = task_id(5000, "d")
            self.assertEqual(self.queue(request_id=next_id)["state"], "queued")
        self.assertIsNone(self.conn.execute("select 1 from router_core_task where request_id=?", (REQUEST,)).fetchone())
        self.clock.return_value = 1000
        with self.assertRaisesRegex(ValueError, "expired"):
            self.queue()
        self.assertIsNone(self.claim())
        with self.conn:
            self.assertEqual(hub.acknowledge_core_task(self.conn, "one", REQUEST, 4, "committed",
                                                      allow_closed=True), "closed")
        self.assertEqual(self.conn.execute("select claimed from router_core_task where request_id=?",
                                          (next_id,)).fetchone()[0], 0)

    def test_unknown_and_legacy_preserve_existing_claim(self):
        legacy = "a" * 32
        with self.conn:
            self.conn.execute("""insert into router_core_task
                (request_id,router_id,action,state,expires,claimed)
                values (?,'one','restart','preparing',1300,1)""", (legacy,))
        self.clock.return_value = 10000
        with self.conn:
            hub.prune_core_tasks(self.conn, 10000)
        self.assertEqual(self.queue(request_id=legacy)["state"], "unknown")
        with self.conn:
            hub.acknowledge_core_task(self.conn, "one", legacy, 4, "rolled_back")
        with self.conn:
            hub.prune_core_tasks(self.conn, 15000)
        with self.assertRaisesRegex(ValueError, "legacy"):
            self.queue(request_id=legacy)

    def test_future_shaped_legacy_id_keeps_tombstone(self):
        legacy = task_id(6000)
        with self.conn:
            self.conn.execute("""insert into router_core_task
                (request_id,router_id,action,state,expires)
                values (?,'one','restart','failed',1000)""", (legacy,))
            hub.prune_core_tasks(self.conn, 5000)
        self.assertIsNone(self.conn.execute("select 1 from router_core_task where request_id=?", (legacy,)).fetchone())
        self.clock.return_value = 6000
        with self.assertRaisesRegex(ValueError, "expired or legacy"):
            self.queue(request_id=legacy)

    def test_receipt_after_clock_rollback_keeps_time_and_duplicate_binding(self):
        legacy = "a" * 32
        self.clock.return_value = 5000
        with self.conn:
            self.conn.execute("""insert into router_core_task
                (request_id,router_id,action,state,expires,claimed)
                values (?,'one','restart','preparing',1300,1)""", (legacy,))
            hub.claim_core_task(self.conn, "one")
        self.clock.return_value = 1000
        binding = {"action": "restart", "digest": "-", "operation": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                   "generation": "1", "target": "a" * 64}
        with self.conn:
            hub.acknowledge_core_task(self.conn, "one", legacy, 4, "committed", legacy_protocol=True)
            hub.acknowledge_core_task(self.conn, "one", legacy, 4, "committed", allow_closed=True, binding=binding)
        self.assertEqual(self.conn.execute("select finished from router_core_task").fetchone()[0], 5000)
        with self.assertRaisesRegex(ValueError, "Conflicting core receipt binding"), self.conn:
            hub.acknowledge_core_task(self.conn, "one", legacy, 4, "committed", allow_closed=True,
                                      binding={**binding, "generation": "2"})

    def test_delayed_claim_is_read_only_after_expiry(self):
        self.queue()
        self.assertEqual(self.run_transaction(hub.claim_core_task, "one")["claimed"], 0)
        self.clock.return_value = 1300
        self.assertIsNone(self.claim())
        self.clock.return_value = 1000
        self.assertIsNone(self.claim())
        self.assertEqual(self.queue()["state"], "failed")

    def test_http_owner_csrf_and_agent_identity(self):
        handler = hub.Handler.__new__(hub.Handler)
        handler.server = SimpleNamespace(app=SimpleNamespace(conn=lambda: self.conn))
        handler.headers = Message()
        handler.client_address = ("127.0.0.1", 0)
        handler.request = None
        handler.path = "/api/router-core/tasks?router_id=one&request_id=" + REQUEST
        handler.request_origin = lambda: "https://hub.example"
        responses = []
        handler.send_json = lambda code, result: responses.append((code, result))
        handler.require_owner = lambda **kwargs: handler.send_json(403, {}) or False
        handler.read_payload = lambda **kwargs: self.payload
        handler.post_router_core_task(agent=False)
        self.assertEqual(responses[-1][0], 403)
        handler.require_owner = lambda **kwargs: True
        handler.post_router_core_task(agent=False)
        self.assertEqual(responses[-1][0], 403)
        handler.headers["X-Unified-Xray-CSRF"] = hub.UNIFIED_XRAY_CSRF
        handler.headers["Origin"] = "https://other.example"
        handler.post_router_core_task(agent=False)
        self.assertEqual(responses[-1][0], 403)
        handler.headers.replace_header("Origin", "https://hub.example")
        handler.post_router_core_task(agent=False)
        self.assertEqual(responses[-1][0], 202)
        handler.get_router_core_tasks()
        self.assertEqual(responses[-1][1]["watch"]["state"], "queued")
        handler.headers["Authorization"] = "Bearer " + TOKEN
        handler.read_payload = lambda **kwargs: {"id": "one", "protocol": 1}
        handler.post_router_core_task(agent=True)
        self.assertEqual(responses[-1][0], 401)
        handler.headers["X-Forwarded-Proto"] = "https"
        handler.read_payload = lambda **kwargs: {"id": "two", "protocol": 1}
        handler.post_router_core_task(agent=True)
        self.assertEqual(responses[-1][0], 401)
        handler.read_payload = lambda **kwargs: {"id": "one", "protocol": 2}
        handler.post_router_core_task(agent=True)
        self.assertEqual(responses[-1][1]["task"]["request_id"], REQUEST)
        self.assertEqual(responses[-1][1]["task"]["claimed"], 0)
        handler.read_payload = lambda **kwargs: {"id": "one", "claim": REQUEST}
        handler.post_router_core_task(agent=True)
        self.assertEqual(responses[-1][1]["task"]["claimed"], 1)


class WorkerTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        agent = (ROOT / "files/usr/sbin/owrt-remote").read_text().split('\ncmd="${1:-help}"', 1)[0]
        (self.root / "functions").write_text(agent)
        (self.root / "core-tasks").mkdir()

    def worker_fixture(self):
        return r'''
. "$TEST_DIR/functions"
core_update_dir="$TEST_DIR"
core_now() { printf 10; }
core_boot_id() { printf current-boot; }
date() { printf '%s\n' "${TEST_NOW:-1000}"; }
core_update_locks() { :; }
core_private_dir() { [ -d "$1" ]; }
uci_get() { printf one; }
sync() { :; }
core_has_journal() { [ -f "$TEST_DIR/journal" ]; }
core_read() { read -r phase operation generation target <"$TEST_DIR/journal"; }
core_pending() {
    local phase operation generation target
    core_read || return 1
    case "$phase" in SWITCHING|TRIAL|RESTORING) return 0 ;; *) return 1 ;; esac
}
core_trial_post() {
    case "$(cat "$scratch_dir/request")" in
        *'"state"'*) cat "$scratch_dir/request"; return 1 ;;
        *'"claim"'*)
            touch "$TEST_DIR/claimed"
            /usr/bin/python3 -c 'import json,sys
p=sys.argv[1]
with open(p) as f: d=json.load(f)
d["task"]["claimed"]=1
with open(p, "w") as f: json.dump(d, f)' "$scratch_dir/response" ;;
    esac
    return 0
}
jsonfilter() {
    if [ "$1" = -e ]; then
        /usr/bin/python3 -c 'import json,sys
d=json.load(sys.stdin)
for key in sys.argv[1][2:].split("."): d=d.get(key, "") if isinstance(d, dict) else ""
print(d)' "$2"
        return
    fi
    /usr/bin/python3 -c 'import json,sys
d=json.load(open(sys.argv[2]))
for key in sys.argv[4][2:].split("."): d=d.get(key, "") if isinstance(d, dict) else ""
print("" if d is None else d)' "$@"
}
core_manager() {
    printf '%s\n' "$core_task_operation" >>"$TEST_DIR/runs"
    local generation=1 operation="$core_task_operation" target=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa target_version=v1.2.3
    core_worker_bind "$core_task_action" || return 1
    printf 'COMMITTED %s %s %s\n' "$operation" "$generation" "$target" >"$TEST_DIR/journal"
}
'''

    def run_worker(self, commands):
        return subprocess.run(
            SHELL, text=True, capture_output=True, timeout=10,
            input=self.worker_fixture() + commands,
            env={**os.environ, "TEST_DIR": str(self.root)})

    def task(self, ttl=60):
        (self.root / "response").write_text(json.dumps({
            "task": {"router_id": "one", "request_id": REQUEST, "ttl": ttl, "claimed": 0,
                     "action": "restart", "version": None, "channel": None, "digest": None},
        }))

    def test_lost_ack_and_worker_restart_do_not_repeat_activation(self):
        self.task()
        poll = 'core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"'
        first = self.run_worker(poll)
        self.assertEqual(json.loads(first.stdout)["state"], "committed", first.stderr)
        self.assertEqual(first.returncode, 1)
        second = self.run_worker(poll)
        self.assertEqual(json.loads(second.stdout), json.loads(first.stdout))
        self.assertEqual(len((self.root / "runs").read_text().splitlines()), 1)

    def test_same_id_different_target_cannot_reuse_durable_receipt(self):
        self.task()
        poll = 'core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"'
        self.assertEqual(json.loads(self.run_worker(poll).stdout)["state"], "committed")
        response = self.root / "response"
        task = json.loads(response.read_text())
        task["task"]["action"] = "recover"
        response.write_text(json.dumps(task))
        self.assertEqual(self.run_worker(poll).stdout, "")
        self.assertEqual(len((self.root / "runs").read_text().splitlines()), 1)

    def test_crash_after_durable_intent_and_reboot_reconcile_rollback(self):
        self.task()
        op = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20]}-{REQUEST[20:]}"
        (self.root / "core-tasks" / REQUEST).write_text(f"intent {op} restart - - -\n")
        (self.root / "journal").write_text(f"ROLLED_BACK {op} 1 {'a' * 64}\n")
        result = self.run_worker('core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"')
        self.assertEqual(json.loads(result.stdout)["state"], "rolled_back", result.stderr)
        self.assertFalse((self.root / "runs").exists())

    def test_terminal_barrier_survives_journal_replacement(self):
        for phase in ("COMMITTED", "ROLLED_BACK"):
            with self.subTest(phase=phase):
                self.task()
                record = self.root / "core-tasks" / REQUEST
                op = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20]}-{REQUEST[20:]}"
                crash = self.run_worker(f"""
core_manager() {{
    local generation=7 operation="$core_task_operation" target={'a' * 64} target_version=v1.2.3
    core_worker_bind "$core_task_action" || return 1
    printf '%s %s %s %s\\n' {phase} "$operation" "$generation" "$target" >"$TEST_DIR/journal"
    exit 137
}}
core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"
""")
                self.assertEqual(crash.returncode, 137, (crash.stdout, crash.stderr))
                self.assertEqual(record.read_text(), f"intent {op} restart - - - one 7 {'a' * 64}\n")
                result = self.run_worker("""
core_worker_seal || exit 11
printf 'COMMITTED %s 8 %s\n' bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa >"$TEST_DIR/journal"
core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"
""")
                self.assertEqual(json.loads(result.stdout)["state"], phase.lower(), result.stderr)
                self.assertFalse((self.root / "runs").exists())
                record.unlink()

    def test_mismatch_is_unknown_unless_predecessor_proves_no_switch(self):
        self.task()
        record = self.root / "core-tasks" / REQUEST
        op = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20]}-{REQUEST[20:]}"
        record.write_text(f"intent {op} restart - - - one 7 {'a' * 64}\n")
        journal = self.root / "journal"
        poll = 'core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"'
        for generation in (7, 8, 6):
            journal.write_text(f"COMMITTED bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb {generation} {'a' * 64}\n")
            result = self.run_worker(poll)
            if generation == 6:
                self.assertEqual(json.loads(result.stdout)["state"], "failed", result.stderr)
            else:
                self.assertEqual(result.stdout, "")
                self.assertTrue(record.read_text().startswith("intent "))
        self.assertFalse((self.root / "runs").exists())

    def test_wrong_generation_or_digest_cannot_seal_receipt(self):
        self.task()
        record = self.root / "core-tasks" / REQUEST
        op = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20]}-{REQUEST[20:]}"
        original = f"intent {op} restart - - - one 7 {'a' * 64}\n"
        record.write_text(original)
        for generation, target in ((8, "a" * 64), (7, "b" * 64)):
            (self.root / "journal").write_text(f"COMMITTED {op} {generation} {target}\n")
            result = self.run_worker("core_worker_seal")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(record.read_text(), original)

    def test_missing_first_generation_is_unknown(self):
        self.task()
        record = self.root / "core-tasks" / REQUEST
        op = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20:]}-{REQUEST[20:]}"
        original = f"intent {op} restart - - - one 1 {'a' * 64}\n"
        record.write_text(original)
        result = self.run_worker('core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"')
        self.assertEqual(result.stdout, "")
        self.assertEqual(record.read_text(), original)

    def test_local_history_leaves_one_slot_for_remote_claim(self):
        self.task()
        ledger = self.root / "core-tasks"
        for index in range(127):
            (ledger / f"local-{index:032x}").write_text("failed legacy-fixture restart - - -\n")
        result = self.run_worker('''
core_worker_capacity "$TEST_DIR/core-tasks" local && exit 10
core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"
''')
        self.assertEqual(json.loads(result.stdout)["state"], "committed", result.stderr)
        self.assertTrue((self.root / "claimed").exists())

    def test_existing_offer_is_rewritten_before_claim(self):
        self.task()
        ledger = self.root / "core-tasks"
        op = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20]}-{REQUEST[20:]}"
        (ledger / REQUEST).write_text(f"offered {op} restart - - - one - -\n")
        result = self.run_worker('''
core_worker_write() { return 1; }
core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "claimed").exists())

    def test_prepare_reconciles_only_its_own_publication(self):
        self.task()
        response = self.root / "response"
        offer = json.loads(response.read_text())
        digest = "a" * 64
        offer["task"].update(action="prepare", version="v1.2.3", channel="stable", digest=digest)
        response.write_text(json.dumps(offer))
        op = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20]}-{REQUEST[20:]}"
        record = self.root / "core-tasks" / REQUEST
        original = f"publishing {op} prepare v1.2.3 stable {digest} one - -\n"
        record.write_text(original)
        result = self.run_worker('''
core_stage() { return 1; }
core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"
''')
        self.assertEqual(result.stdout, "")
        self.assertEqual(record.read_text(), original)
        result = self.run_worker(f'''
core_stage() {{
    [ "$1:$core_task_publication" = "status:{op}" ] || return 1
    printf '%s\\n' '{{"xray":{{"sha256":"{digest}"}}}}'
}}
core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"
''')
        self.assertEqual(json.loads(result.stdout)["state"], "committed", result.stderr)
        self.assertFalse((self.root / "runs").exists())

    def test_full_ledger_does_not_claim(self):
        self.task()
        result = self.run_worker("""
core_worker_capacity() { return 1; }
core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"
""")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "claimed").exists())

    def test_queued_local_inbox_cannot_displace_remote_offer_or_unacked_result(self):
        self.task()
        local_id = f"{1000:012x}7aaa8" + "d" * 15
        root = self.root / "core-tasks"
        self.assertEqual(self.run_worker(f"core_local_task submit {local_id} restart '' '' ''").returncode, 0)
        cycle = 'core_worker_cycle "$TEST_DIR/core-tasks" one "$TEST_DIR"'
        for _ in range(2):
            result = self.run_worker(cycle)
            self.assertEqual(json.loads(result.stdout)["request_id"], REQUEST, result.stderr)
            self.assertFalse((root / f"local-{local_id}").exists())
        self.assertEqual(len((self.root / "runs").read_text().splitlines()), 1)
        self.assertIn(local_id, (root / "local-inbox").read_text())

    def test_local_recover_can_resolve_an_existing_remote_journal_offline(self):
        self.task()
        local_id = f"{1000:012x}7aaa8" + "d" * 15
        op = f"{REQUEST[:8]}-{REQUEST[8:12]}-{REQUEST[12:16]}-{REQUEST[16:20]}-{REQUEST[20:]}"
        ledger = self.root / "core-tasks"
        digest = "a" * 64
        (ledger / REQUEST).write_text(f"intent {op} restart - - - one 4 {digest}\n")
        (self.root / "journal").write_text(f"TRIAL {op} 4 {digest}\n")
        self.assertEqual(self.run_worker(f"core_local_task submit {local_id} recover '' '' ''").returncode, 0)
        result = self.run_worker('''
core_trial_post() { return 1; }
core_manager() {
    local phase operation generation target
    [ "$1" = recover ] && core_read && core_worker_bind recover || return 1
    printf 'ROLLED_BACK %s %s %s\n' "$operation" "$generation" "$target" >"$TEST_DIR/journal"
}
core_worker_cycle "$TEST_DIR/core-tasks" one "$TEST_DIR"
''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((ledger / REQUEST).read_text(), f"rolled_back {op} restart - - - one 4 {digest}\n")
        self.assertEqual((ledger / f"local-{local_id}").read_text(),
                         f"rolled_back {op} recover - - - one 4 {digest}\n")
        self.assertFalse((self.root / "claimed").exists())

    def test_evicted_local_id_stays_closed_when_wall_clock_rolls_back(self):
        local_id = f"{1000:012x}7aaa8" + "d" * 15
        ledger = self.root / "core-tasks"
        record = ledger / f"local-{local_id}"
        record.write_text("failed legacy-fixture restart - - -\n")
        result = self.run_worker('TEST_NOW=1400; core_local_prune "$TEST_DIR/core-tasks"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(record.exists())
        result = self.run_worker(f"core_local_task submit {local_id} restart '' '' ''")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((ledger / "local-inbox").exists())

    def test_catalog_does_not_consume_even_a_full_ledger(self):
        result = self.run_worker(f"""
core_worker_capacity() {{ return 1; }}
core_local_task submit {REQUEST} catalog '' '' ''
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        ledger = self.root / "core-tasks"
        self.assertTrue((ledger / ".catalog-request").exists())
        self.assertEqual(list(ledger.glob("local-[0-9a-f][0-9a-f][0-9a-f]*")), [])

    def test_capacity_or_space_failure_leaves_unclaimed(self):
        self.task()
        result = self.run_worker("""
core_worker_space() { return 1; }
core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"
""")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "claimed").exists())

    def test_expired_delivery_leaves_replay_record_without_execution(self):
        self.task(ttl=0)
        poll = 'core_worker_poll "$TEST_DIR/core-tasks" one "$TEST_DIR"'
        self.assertEqual(json.loads(self.run_worker(poll).stdout)["state"], "failed")
        self.task()
        self.assertEqual(json.loads(self.run_worker(poll).stdout)["state"], "failed")
        self.assertFalse((self.root / "runs").exists())


class CoreDeliveryIntegrationTests(unittest.TestCase):
    def setUp(self):
        # Reuse the existing router and worker fixtures without inheriting their tests.
        self.hub_fixture = CoreTaskTests()
        self.addCleanup(self.hub_fixture.doCleanups)
        self.hub_fixture.setUp()
        self.worker = WorkerTests()
        self.addCleanup(self.worker.doCleanups)
        self.worker.setUp()
        self.database = self.worker.root / "hub.sqlite"
        with closing(self.connect()) as conn:
            self.hub_fixture.conn.backup(conn)
        self.messages = []

    def connect(self):
        conn = sqlite3.connect(self.database)
        conn.row_factory = sqlite3.Row
        return conn

    def call_hub(self, payload=None, *, agent=False, heartbeat=False):
        # New connection per handler dispatch, including after injected response loss.
        with closing(self.connect()) as conn:
            handler = hub.Handler.__new__(hub.Handler)
            handler.server = SimpleNamespace(app=SimpleNamespace(conn=lambda: conn, public_url="https://hub.example"))
            handler.headers = Message()
            handler.headers["Authorization"] = "Bearer " + TOKEN
            handler.headers["X-Forwarded-Proto"] = "https"
            handler.headers["X-Unified-Xray-CSRF"] = hub.UNIFIED_XRAY_CSRF
            handler.headers["Origin"] = "https://hub.example"
            handler.request_origin = lambda: "https://hub.example"
            handler.client_address = ("127.0.0.1", 0)
            handler.request = None
            handler.require_owner = lambda **kwargs: True
            handler.path = "/api/router-core/tasks?router_id=one&request_id=" + REQUEST
            handler.read_payload = lambda **kwargs: payload
            responses = []
            handler.send_json = lambda code, result: responses.append((code, result))
            if heartbeat:
                handler.path = "/api/heartbeat"
                handler.agent_ok = lambda: False
                handler.log_message = lambda *args: None
                # Leave identity, inventory, tuple validation and receipt signing intact.
                handler.core_channel_evidence = lambda router: self.assertEqual(router, "one")
                handler.do_POST()
            elif payload is None:
                handler.get_router_core_tasks()
            else:
                handler.post_router_core_task(agent=agent)
            (code, result), = responses
            self.assertEqual(code, 200 if agent or heartbeat or payload is None else 202, result)
            return result

    def cycle(self, *, drop=None):
        fixture = self.worker.worker_fixture() + r'''
exec 3>&1
core_trial_post() {
    case "$1" in api/agent/core-task|api/heartbeat) ;; *) return 1 ;; esac
    { printf '%s ' "$1"; cat "$scratch_dir/request"; } >&3
    IFS= read -r reply && [ "$reply" != lost ] &&
        printf '%s\n' "$reply" >"$scratch_dir/response"
}
# Simulated Xray/procd after validation. Use the production trial tuple
# serializer and receipt parser at the HUB/worker boundary.
core_manager() {
    printf '%s\n' "$core_task_operation" >>"$TEST_DIR/runs"
    local generation=1 operation="$core_task_operation" target=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa target_version=v1.2.3
    core_worker_bind "$core_task_action" || return 1
    printf 'TRIAL %s %s %s\n' "$operation" "$generation" "$target" >"$TEST_DIR/journal"
    printf '{"id":"one","core_trial":%s,"core_inventory":{"schema":1,"core_manager":true,"task_protocol":2,"transport":"ws","state":"running","version":"1.2.3","core_transaction":{"phase":"TRIAL","generation":1,"operation":"%s","target_sha256":"%s"}}}\n' \
        "$(core_trial_tuple)" "$operation" "$target" >"$scratch_dir/request"
    core_trial_post api/heartbeat && core_receipt >"$TEST_DIR/accepted" || return 1
    printf 'COMMITTED %s %s %s\n' "$operation" "$generation" "$target" >"$TEST_DIR/journal"
}
core_worker_cycle "$TEST_DIR/core-tasks" one "$TEST_DIR"
'''
        with TemporaryFile(mode="w+t") as errors, subprocess.Popen(
            SHELL + ["-c", fixture], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=errors, text=True, env={**os.environ, "TEST_DIR": str(self.worker.root)},
        ) as worker:
            try:
                for _ in range(5):
                    ready, _, _ = select.select([worker.stdout], [], [], 10)
                    self.assertTrue(ready, "worker did not send a request or exit")
                    message = worker.stdout.readline()
                    if not message:
                        return worker.wait(timeout=10)
                    endpoint, body = message.split(" ", 1)
                    payload = json.loads(body)
                    self.messages.append(payload)
                    response = self.call_hub(payload, agent=True, heartbeat=endpoint == "api/heartbeat")
                    if endpoint == "api/heartbeat":
                        self.assertEqual(self.call_hub()["watch"]["state"], "trial")
                    worker.stdin.write(("lost" if drop in payload else json.dumps(response)) + "\n")
                    worker.stdin.flush()
                self.fail("unexpected extra worker requests")
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=10)
                errors.seek(0)
                self.assertEqual(errors.read(), "")

    def test_claim_then_terminal_ack_can_each_lose_their_response(self):
        payload = self.hub_fixture.payload
        self.call_hub({
            "id": "one",
            "core_inventory": {"schema": 1, "core_manager": True, "task_protocol": 2,
                               "transport": "ws", "state": "running", "version": "1.2.3"},
        }, heartbeat=True)
        self.assertEqual(self.call_hub(payload)["task"]["state"], "queued")
        ledger = self.worker.root / "core-tasks" / REQUEST
        runs = self.worker.root / "runs"

        self.cycle(drop="claim")
        self.assertTrue(ledger.read_text().startswith("offered "))
        self.assertFalse(runs.exists())
        self.assertEqual(self.call_hub()["watch"]["claimed"], 1)
        self.assertEqual(self.call_hub(payload)["task"]["state"], "preparing")

        self.cycle(drop="state")
        self.assertTrue(ledger.read_text().startswith("committed "))
        self.assertRegex((self.worker.root / "accepted").read_text(), r"^[0-9a-f]{64}$")
        watch = self.call_hub()
        self.assertEqual(watch["watch"]["state"], "committed")
        self.assertEqual(watch["tasks"], [watch["watch"]])
        self.assertEqual(watch["watch"]["receipt_seq"], 4)
        terminal = self.messages[-1]

        self.assertEqual(self.cycle(), 0)
        self.assertEqual(self.messages[-2], terminal)
        self.assertFalse(ledger.exists())
        self.assertEqual(len(runs.read_text().splitlines()), 1)
        self.assertEqual(self.call_hub()["watch"], watch["watch"])


class LocalCgiTests(unittest.TestCase):
    def test_core_form_requires_local_auth_csrf_and_same_origin(self):
        source = (ROOT / "files/www/cgi-bin/owrt-remote").read_text().split("\nread_request\n", 1)[0]
        fixture = r'''
web_key() { printf '%s' expected-local-key; }
param() {
    case "$1" in
        key) printf '%s' "$SUPPLIED_KEY" ;;
        core_csrf) printf '%s' "$SUPPLIED_CSRF" ;;
        core_action) printf restart ;;
        core_confirm) printf yes ;;
    esac
}
agent_fixture() { printf 'queued %s\n' "$*"; }
AGENT=agent_fixture
authorized && core_enqueue
'''
        csrf = hashlib.sha256(b"owrt-remote-core:expected-local-key").hexdigest()
        env = {**os.environ, "SUPPLIED_KEY": "expected-local-key", "SUPPLIED_CSRF": csrf,
               "REQUEST_METHOD": "POST", "CONTENT_LENGTH": "200", "QUERY_STRING": "",
               "CONTENT_TYPE": "application/x-www-form-urlencoded", "HTTPS": "on",
               "HTTP_ORIGIN": "https://router.example", "HTTP_HOST": "router.example"}
        for changes in ({}, {"SUPPLIED_KEY": ""}, {"SUPPLIED_CSRF": ""},
                        {"HTTP_ORIGIN": "https://other.example"}, {"REQUEST_METHOD": "GET"},
                        {"QUERY_STRING": "action=core_enqueue"}):
            result = subprocess.run(SHELL, input=source + "\n" + fixture, text=True, capture_output=True,
                                    env={**env, **changes}, timeout=5)
            self.assertEqual(result.returncode, int(bool(changes)), result.stderr)
            self.assertEqual("queued core-local-task submit" in result.stdout, not changes)
