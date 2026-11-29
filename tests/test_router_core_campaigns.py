"""Synthetic fleet integration through real SQLite and the individual Core task protocol."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from email.message import Message
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_host_policy import hub
from test_router_core_tasks import task_id

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / part) for part in ("tools", "docker")]
import router_xray_prepare

OWNER = {"username": "owner", "is_owner": True}
ADMIN = {"username": "admin", "is_owner": False, "router_flags": {"one": ["G"], "two": ["G"]}}
DIGEST = "a" * 64
NOW = 1000


class CampaignTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "core.sqlite"
        self.profile = OWNER
        self.owner = OWNER
        self.admin = ADMIN
        self.mock("unified_xray_enabled", return_value=True)
        self.mock("load_auth", return_value={})
        self.mock("account_profile", side_effect=lambda auth, user: {"owner": self.owner, "admin": self.admin}.get(user))
        self.clock = self.mock("now_ts", return_value=NOW)
        self.status = self.mock("unified_xray_request", return_value={"ready": True, "maintenance_hold": False})
        with self.conn() as conn:
            conn.execute("insert into router_groups(id,name,created_at,updated_at) values ('regular','Regular',1000,1000)")
            for rid in ("one", "two", "three", "four", "five", "six"):
                self.router(conn, rid)
        self.payload = {"id": task_id(), "router_ids": ["one", "two", "three", "four", "five", "six"],
                        "canary": "two", "action": "restart", "version": None, "channel": None,
                        "batch_size": 3, "parallelism": 2, "confirmed": True}

    def mock(self, name, **kwargs):
        ctx = patch.object(hub, name, **kwargs)
        self.addCleanup(ctx.stop)
        return ctx.start()

    @contextmanager
    def conn(self):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                hub.init_db(conn)
                yield conn
        finally:
            conn.close()

    def tx(self, func, *args, **kwargs):
        with self.conn() as conn:
            conn.execute("pragma synchronous=FULL")
            conn.execute("begin immediate")
            return func(conn, *args, **kwargs)

    def router(self, conn, rid, **overrides):
        inv = {"schema": 1, "version": "26.10.21", "task_protocol": 2, "core_manager": True,
               "state": "running", "binary_source": "agent-pin", "transport": "ws",
               "openwrt_release": "24.10.4", "openwrt_arch": "x86_64", "machine": "x86_64",
               "userspace_elf": {"class": 64, "endian": "little", "machine": 62, "flags": 0, "float_abi": "unknown"},
               "ram_available_kib": 100000, "scratch_available_kib": 100000, "flash_available_kib": 100000,
               "core_transaction": {"phase": "idle"}, "retained_rollbacks": [{"version": "v26.9.1", "digest": DIGEST}]}
        conn.execute("""insert into routers(id,name,vless_uuid,vps_transport,vps_allow_legacy,
            last_seen,status_json,created_at,updated_at,group_id) values(?,?,?,'ws',0,?,?,1000,1000,'regular')
            on conflict(id) do update set status_json=excluded.status_json,last_seen=excluded.last_seen""",
            (rid, rid, rid, hub.now_ts(), json.dumps({"core_inventory": {**inv, **overrides}})))
        conn.execute("insert or ignore into transport_router_identity(router_id,active_hash) values (?,?)", (rid, DIGEST))

    def queue(self, **changes):
        self.payload.update(changes)
        self.tx(hub.queue_core_campaign, self.profile, self.payload)

    def members(self, state=None):
        with self.conn() as conn:
            return {row["router_id"]: dict(row) for row in conn.execute(
                """select * from router_core_campaign_member where campaign_id=? order by wave,position""",
                (self.payload["id"],)) if state is None or row["state"] == state}

    def state(self):
        with self.conn() as conn:
            return conn.execute("select state from router_core_campaign where id=?", (self.payload["id"],)).fetchone()[0]

    def claim(self, router_id):
        return self.tx(hub.claim_core_task, router_id, self.members()[router_id]["task_id"])

    def receipt(self, rid, state="committed", sequence=4):
        task = self.members()[rid]
        tid = task["task_id"]
        self.tx(hub.acknowledge_core_task, rid, tid, sequence, state, allow_closed=True,
                binding={"action": self.payload["action"], "digest": task["digest"] or "-",
                         "operation": str(hub.uuid.UUID(tid)), "generation": "1",
                         "target": task["digest"] or DIGEST})

    def tick(self):
        return self.tx(hub.core_campaign_tick)

    def test_reopen_database_each_step_canary_receipt_batch_and_parallelism(self):
        self.queue()
        self.queue()
        self.tick()
        self.assertEqual(list(self.members("dispatched")), ["two"])
        canary = self.claim("two")
        self.assertEqual(self.claim("two"), canary)
        self.receipt("two", "trial", 2)
        self.tick()
        self.assertEqual(list(self.members("dispatched")), ["two"])
        self.receipt("two")
        self.receipt("two")
        self.tick()
        self.assertEqual(list(self.members("dispatched")), ["one", "three"])
        self.claim("one")
        self.receipt("one")
        self.tick()
        self.assertEqual(list(self.members("dispatched")), ["three", "four"])
        self.claim("four")
        self.receipt("four")
        self.tick()
        self.assertEqual(list(self.members("dispatched")), ["three"])
        self.claim("three")
        self.receipt("three")
        self.tick()
        self.assertEqual(list(self.members("dispatched")), ["five", "six"])
        for rid in ("five", "six"):
            self.claim(rid)
            self.receipt(rid)
        self.assertEqual(self.state(), "committed")
        self.assertEqual(len(self.members("committed")), 6)

    def test_other_platform_has_its_own_serial_canary(self):
        self.tx(self.router, "four", transport="grpc")
        self.tx(self.router, "five", transport="grpc")
        self.queue()
        self.tick()
        self.claim("two")
        self.receipt("two")
        self.tick()
        self.assertEqual(list(self.members("dispatched")), ["four"])
        self.assertEqual(self.members()["five"]["wave"], 1)

    def test_failure_atomically_blocks_a_previously_offered_sibling(self):
        self.queue()
        self.tick()
        self.claim("two")
        self.receipt("two")
        self.tick()
        self.claim("one")
        self.assertEqual(self.tx(hub.claim_core_task, "three")["claimed"], 0)
        self.receipt("one", "rolled_back")
        self.assertIsNone(self.claim("three"))
        self.assertEqual(self.state(), "failed")
        self.assertEqual(self.members()["one"]["state"], "rolled_back")
        self.assertEqual(set(self.members("skipped")), {"three", "four", "five", "six"})

    def test_failed_canary_stops_before_regular_batch(self):
        self.queue()
        self.tick()
        self.claim("two")
        self.receipt("two", "failed")
        self.tick()
        self.assertEqual(self.state(), "failed")
        self.assertEqual(len(self.members("skipped")), 5)

    def test_unknown_canary_halts_and_late_receipt_is_retained(self):
        self.queue()
        self.tick()
        self.claim("two")
        self.clock.return_value = NOW + hub.CORE_TASK_TTL
        self.tick()
        self.assertEqual(self.state(), "failed")
        self.assertEqual(self.members()["two"]["state"], "unknown")
        self.assertTrue(self.tx(hub.core_task_pending, "two"))
        self.assertEqual(self.claim("two")["ttl"], 0)
        self.receipt("two", "rolled_back")
        self.assertFalse(self.tx(hub.core_task_pending, "two"))
        self.assertEqual(self.members()["two"]["state"], "rolled_back")
        self.assertEqual(self.state(), "failed")

    def test_unclaimed_expiry_during_hub_downtime_is_failure(self):
        self.queue()
        self.tick()
        self.clock.return_value = NOW + hub.CORE_TASK_TTL
        self.assertIsNone(self.claim("two"))
        self.tick()
        self.assertEqual(self.members()["two"]["reason"], "Claim deadline elapsed")
        self.assertEqual(self.state(), "failed")

    def test_old_task_prune_cannot_erase_unobserved_campaign_outcome(self):
        self.queue()
        self.tick()
        self.clock.return_value = NOW + hub.CORE_TASK_TTL + hub.CORE_TASK_HISTORY_SECONDS + 10
        self.tx(hub.prune_core_tasks, self.clock.return_value)
        self.tick()
        self.assertEqual(self.members()["two"]["reason"], "Claim deadline elapsed")
        self.assertEqual(self.state(), "failed")

    def test_hold_added_after_admission_prevents_an_offered_claim(self):
        self.queue()
        self.tick()
        self.assertEqual(self.tx(hub.claim_core_task, "two")["claimed"], 0)
        self.status.return_value["maintenance_hold"] = True
        self.assertIsNone(self.claim("two"))
        self.assertEqual(self.members()["two"]["reason"], "Core operations are held")
        self.assertEqual(self.state(), "failed")

    def test_reserves_later_devices_against_other_campaigns_individual_and_transport(self):
        self.queue()
        with self.assertRaisesRegex(ValueError, "pending"):
            self.tx(hub.queue_core_campaign, OWNER, {**self.payload, "id": task_id(suffix="b")})
        with self.assertRaisesRegex(ValueError, "already used"):
            self.tx(hub.queue_core_campaign, OWNER, {**self.payload, "parallelism": 1})
        with self.assertRaisesRegex(ValueError, "pending"):
            self.tx(hub.queue_core_task, {"router_id": "five", "request_id": task_id(suffix="c"),
                                        "action": "restart", "version": None, "channel": None, "digest": None,
                                        "confirmed": True})
        with self.assertRaisesRegex(ValueError, "Wait"):
            self.tx(hub.queue_transport_task, "five", "activate", "enrollment", None)

    def test_shared_transport_reload_is_blocked_while_a_campaign_task_is_out(self):
        handler, replies = self.handler()
        handler.headers["X-Unified-Xray-CSRF"] = hub.UNIFIED_XRAY_CSRF
        handler.read_payload = lambda **kw: {"profile_id": "secondary", "revision": 1, "confirmed": True}
        self.queue()
        handler.post_unified_transport_catalog("activate")
        self.assertEqual(replies[-1][0], 200)
        self.tick()
        calls = self.status.call_count
        handler.post_unified_transport_catalog("activate")
        self.assertEqual(replies[-1][0], 409)
        self.assertEqual(self.status.call_count, calls)

    def test_concurrent_campaign_admission_cannot_reserve_same_router_twice(self):
        start = Barrier(2)

        def submit(suffix):
            start.wait(timeout=4)
            try:
                self.tx(hub.queue_core_campaign, OWNER, {**self.payload, "id": task_id(suffix=suffix)})
            except ValueError as exc:
                return str(exc)
            return "accepted"

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(submit, ("a", "b")))
        self.assertCountEqual(results, ["accepted", "two: Router core task pending"])

    def test_transport_pending_hold_and_insufficient_flash_reject_entire_campaign(self):
        self.tx(hub.queue_transport_task, "five", "activate", "enrollment", None)
        with self.assertRaisesRegex(ValueError, "five: Router transport task pending"):
            self.queue()
        self.assertEqual(self.members(), {})
        self.tx(lambda conn: conn.execute("update transport_router_task set state='failed'"))
        self.status.return_value["maintenance_hold"] = True
        with self.assertRaisesRegex(ValueError, "held"):
            self.queue()
        self.status.return_value["maintenance_hold"] = False
        self.tx(self.router, "five", flash_available_kib=100)
        with self.assertRaisesRegex(ValueError, "five: Insufficient RAM"):
            self.queue()
        self.assertEqual(self.members(), {})
        self.tx(self.router, "five", local_preparation="persistent-storage-unavailable")
        with self.assertRaisesRegex(ValueError, "five: Persistent router storage unavailable"):
            self.queue()
        self.assertEqual(self.members(), {})

    def test_artifact_verification_is_durable_before_dispatch_and_resources_rechecked_at_claim(self):
        self.queue(action="upgrade", version="v26.11.1", channel="stable")
        member, plan = self.tick()
        self.assertEqual(self.members("dispatched"), {})
        app = hub.App.__new__(hub.App)
        app.conn = self.conn
        cache = SimpleNamespace(operation=lambda: self.conn())
        with patch.object(hub, "router_core_artifact_cache", return_value=cache):
            fake = {"xray": {"sha256": DIGEST, "size": 16 * 1024 * 1024}}
            cache.manifest = lambda user, asset, version, channel: fake
            digest, size = app.verify_core_campaign_artifact(member, plan)
        self.tx(hub.record_core_campaign_artifact, member, digest, size, "")
        self.tick()
        self.assertEqual(self.members()["two"]["digest"], DIGEST)
        self.tx(self.router, "two", ram_available_kib=32768)
        self.assertIsNone(self.claim("two"))
        self.assertEqual(self.state(), "failed")
        self.assertEqual(self.members()["two"]["reason"], "Insufficient RAM, scratch or flash")

    def test_bad_artifact_stops_before_any_router_claim(self):
        self.queue(action="downgrade", version="v26.9.1", channel="stable")
        member, _ = self.tick()
        self.tx(hub.record_core_campaign_artifact, member, None, 0, "Official artifact checksum or ABI verification unavailable")
        self.assertEqual(self.state(), "failed")
        self.assertTrue(all(not row["task_id"] for row in self.members().values()))

    def test_rollback_is_pinned_to_each_router_retained_digest(self):
        target = "f" * 64
        self.tx(self.router, "two", retained_rollbacks=[{"version": "v26.9.1", "digest": target}])
        self.queue(action="rollback", version="v26.9.1")
        self.tick()
        self.assertEqual(self.claim("two")["digest"], target)
        self.receipt("two")
        self.tick()
        self.assertEqual(self.claim("one")["digest"], DIGEST)

    def handler(self):
        handler = hub.Handler.__new__(hub.Handler)
        handler.server = SimpleNamespace(app=SimpleNamespace(conn=self.conn))
        handler.path = "/api/router-core/campaigns"
        handler.headers = Message()
        handler.current_account_profile = lambda **kw: self.profile
        handler.request_origin = lambda: "https://hub.invalid"
        handler.read_payload = lambda **kw: self.payload
        responses = []
        handler.send_json = lambda code, result: responses.append((code, result))
        return handler, responses

    def test_http_rbac_origin_scoped_inventory_history_and_stop(self):
        handler, responses = self.handler()
        self.profile = None
        handler.do_GET()
        self.assertEqual(responses[-1][0], 401)
        self.profile = {**ADMIN, "router_flags": {"one": ["B"]}}
        handler.do_POST()
        self.assertEqual(responses[-1][0], 403)
        self.profile = ADMIN
        handler.do_GET()
        self.assertEqual([r["id"] for r in responses[-1][1]["routers"]], ["one", "two"])
        self.assertEqual(responses[-1][1]["groups"], [{"id": "regular", "name": "Regular"}])
        handler.do_POST()
        self.assertEqual(responses[-1][0], 403)
        handler.headers["X-Unified-Xray-CSRF"] = hub.UNIFIED_XRAY_CSRF
        handler.headers["Origin"] = "https://other.invalid"
        handler.do_POST()
        self.assertEqual(responses[-1][0], 403)
        handler.headers.replace_header("Origin", "https://hub.invalid")
        handler.do_POST()
        self.assertEqual(responses[-1][0], 403)
        self.payload["router_ids"] = ["one", "two"]
        handler.do_POST()
        self.assertEqual(responses[-1][0], 202)
        self.tick()
        self.claim("two")
        handler.path += "?id=" + self.payload["id"]
        handler.do_GET()
        self.assertEqual(responses[-1][0], 200)
        self.assertEqual(responses[-1][1]["members"][0]["state"], "preparing")
        self.profile = {**ADMIN, "router_flags": {"one": ["G"]}}
        handler.do_GET()
        self.assertEqual(responses[-1][0], 404)
        self.profile = OWNER
        handler.path = "/api/router-core/campaigns/stop"
        handler.read_payload = lambda **kw: {"id": self.payload["id"], "confirmed": True}
        handler.do_POST()
        self.assertEqual(responses[-1][0], 202)
        self.assertEqual(self.state(), "stopping")
        self.receipt("two")
        self.assertEqual(self.state(), "stopped")

    def test_owned_rollback_diagnostic_survives_inventory_replacement(self):
        self.queue()
        self.tick()
        self.claim("two")
        member = self.members()["two"]
        self.receipt("two", "rolled_back")
        journal = {"phase": "ROLLED_BACK", "operation": str(hub.uuid.UUID(member["task_id"])),
                   "reason": "timeout", "target_sha256": DIGEST}
        self.tx(hub.core_campaign_note_rollback, "one", {"core_transaction": journal})
        self.assertIsNone(self.members()["two"]["journal_reason"])
        self.tx(hub.core_campaign_note_rollback, "two", {"core_transaction": journal})
        self.tx(self.router, "two")
        handler, responses = self.handler()
        handler.path += "?id=" + self.payload["id"]
        handler.do_GET()
        row = responses[-1][1]["members"][0]
        self.assertEqual(row["journal_reason"], "timeout")
        self.assertEqual(row["remote_channels"], "unverified")

    def test_scope_revoked_before_claim(self):
        self.profile = ADMIN
        self.queue(router_ids=["one", "two"])
        self.tick()
        self.admin = None
        self.assertIsNone(self.claim("two"))
        self.assertEqual(self.state(), "failed")

    def test_history_prune_does_not_allow_late_replay_after_clock_rollback(self):
        self.queue(router_ids=["two"])
        self.tick()
        self.claim("two")
        self.receipt("two")
        self.clock.return_value = NOW + hub.CORE_FLEET_HISTORY + 1
        self.tick()
        self.assertEqual(self.members(), {})
        self.clock.return_value = NOW
        with self.assertRaisesRegex(ValueError, "expired"):
            self.queue()

    def test_catalog_filters_by_all_platforms_and_version_direction(self):
        handler, responses = self.handler()
        handler.path = "/api/router-core/campaigns/catalog"
        handler.headers["X-Unified-Xray-CSRF"] = hub.UNIFIED_XRAY_CSRF
        handler.read_payload = lambda **kw: {"router_ids": ["one", "two"], "action": "upgrade"}
        self.tx(self.router, "two", openwrt_arch="aarch64_generic", machine="aarch64", userspace_elf={
            "class": 64, "endian": "little", "machine": 183, "flags": 0, "float_abi": "unknown"})
        asset = {"size": 512, "digest": "sha256:" + DIGEST}
        releases = [{"version": version, "published_at": "2026-11-25T00:00:00Z", "testing": False,
                     "assets": {"Xray-linux-64.zip": asset, **assets}}
                    for version, assets in (("v26.12.1", {}), ("v26.11.1", {"Xray-linux-arm64-v8a.zip": asset}),
                                            ("v26.10.20", {"Xray-linux-arm64-v8a.zip": asset}))]
        with patch.object(router_xray_prepare, "release_catalog", return_value=releases) as fetch:
            handler.do_POST()
        fetch.assert_called_once_with(include_assets=True)
        self.assertEqual(responses[-1][0], 200)
        self.assertEqual([row["version"] for row in responses[-1][1]["releases"]], ["v26.11.1"])


if __name__ == "__main__":
    unittest.main()
