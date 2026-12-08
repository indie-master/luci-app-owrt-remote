"""One-device enrollment and the public signed mobile bootstrap."""
import hashlib
import io
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tarfile
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

import belt_mobile as mobile
import belt_token_bridge as bridge


class Enrollment(unittest.TestCase):
    def setUp(self):
        self.release = {"sequence": 5, "revision": "a" * 40}
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
          create table routers(id text primary key, vless_uuid text, ssh_vless_uuid text, entry_port int,
            ssh_entry_port int, vps_host text, vless_port int, vps_transport text, reverse_tag text,
            ssh_reverse_tag text, deleted_at int, heartbeat_requires_identity int, last_seen int);
          insert into routers values('test','a','b',18000,19000,'test.invalid',443,'ws','l','s',0,1,null);
          create table belt_agent_token_migration(id text, vless_uuid text, legacy_allowed int, confirmed_at int,
            primary key(id,vless_uuid));
          create table router_xray_commands(router_id text,status text);
          create table belt_agent_trials(router_id text primary key,task text);
          create table router_logs(router_id text,last_sync int,updated_at int);
        """)
        self.clock = 100
        self.online = True
        self.reverse = True
        self.profile_sha = "b" * 64
        self.status = {"belt_agent_build": "5 " + self.release["revision"],
                       "belt_applied_profile": {"sha256": self.profile_sha}}
        self.api = types.SimpleNamespace(STATE_DIR=None, get_active_router=lambda conn, id: self.row(),
            belt_pending_ids=lambda conn: {"test"} if self.row()["last_seen"] is None else set(),
            row_to_router=lambda row: {"online": self.online, "status": self.status},
            router_agent_token=bridge.scoped, build_openwrt_config_payload=lambda *a, **k: {})
        self.handler = types.SimpleNamespace(app=types.SimpleNamespace(belt_legacy_token="a" * 48,
                                             agent_token="b" * 48, public_url="https://test.invalid"))
        for name, value in [("time.time", lambda: self.clock), ("offer", lambda state: self.release),
                            ("adapter", lambda _: {"config": {}}), ("export_profile", lambda *a: {"vps_transport": "ws"}),
                            ("reverse_ready", lambda row: self.reverse)]:
            p = patch("belt_mobile." + name, value)
            p.start()
            self.addCleanup(p.stop)
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.hostkey = Ed25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        witness = patch("belt_mobile.enrolled_ssh_ready", return_value=True)
        self.ssh_ready = witness.start()
        self.addCleanup(witness.stop)
        self.session = secrets.token_hex(32)

    def row(self):
        return self.db.execute("select * from routers").fetchone()

    def issue(self, mode="fresh"):
        with self.db:
            return mobile.issue(self.db, self.row(), mode, self.release)

    def post(self, action, **args):
        payload = {"host_keys": [self.hostkey], "session": self.session, "build": "5 " + self.release["revision"], **args}
        with self.db:
            return mobile.process(self.handler, self.api, action, payload, self.db)

    def test_scoped_fresh_and_trial_proof(self):
        code = self.issue()
        reply = self.post("claim", mode="fresh", code=code)
        self.assertEqual(reply["config"]["hub_token"], bridge.scoped(self.row(), self.handler.app.agent_token))
        self.assertNotEqual(reply["config"]["hub_token"], self.handler.app.belt_legacy_token)
        with self.assertRaises(ValueError):
            self.post("claim", mode="fresh", code=code)
        self.assertEqual(self.post("resume"), reply)
        self.assertNotIn(code, str(tuple(self.db.execute("select * from belt_mobile_enroll").fetchone())))
        self.post("begin", profile=self.profile_sha)
        self.assertEqual(self.post("probe")["phase"], "trial")
        self.clock += 2
        with self.db:
            bridge.confirm(self.db, self.row())
            self.db.execute("update routers set last_seen=?", (self.clock,))
        self.reverse = False
        self.assertEqual(self.post("probe")["phase"], "trial")
        self.reverse = True
        self.ssh_ready.return_value = False
        self.assertEqual(self.post("probe")["phase"], "trial")
        self.ssh_ready.return_value = True
        self.assertEqual(self.post("probe")["phase"], "approved")
        self.assertEqual(self.post("finish")["phase"], "approved")
        self.clock += 2
        with self.db:
            self.db.execute("update routers set last_seen=?", (self.clock,))
        self.assertEqual(self.post("finish")["phase"], "awaiting_logs")
        with self.db:
            self.db.execute("insert into router_logs values('test',?,0)", (self.clock,))
        self.assertEqual(self.post("finish")["phase"], "awaiting_logs")
        with self.db:
            self.db.execute("update router_logs set updated_at=?", (self.clock,))
        self.assertEqual(self.post("finish")["phase"], "complete")
        self.assertEqual(self.post("finish")["phase"], "complete")
        self.assertFalse(self.db.execute("select 1 from belt_agent_trials").fetchone())

    def test_wizard_owner_csrf_and_https_are_required_before_accessing_state(self):
        from tests.test_router_updates import hub
        handler = object.__new__(hub.Handler)
        handler.require_owner = Mock(return_value=False)
        handler.send_json = Mock()
        handler.read_payload = Mock(return_value={})
        handler.server = types.SimpleNamespace(app=types.SimpleNamespace(
            router_updates=types.SimpleNamespace(csrf="fixture")))
        handler.headers = {}
        hub.Handler.router_updates_api(handler, "invite")
        handler.require_owner.assert_called_once_with(json_mode=True)
        handler.read_payload.assert_not_called()
        handler.require_owner.return_value = True
        hub.Handler.router_updates_api(handler, "invite")
        self.assertEqual(handler.send_json.call_args.args[0], 403)
        handler.read_payload.assert_not_called()
        handler.headers = {"X-Router-Update-CSRF": "fixture", "Content-Type": "application/json",
                           "Content-Length": "2"}
        handler.request = object()
        handler.client_address = ("192.0.2.1", 0)
        with patch.object(hub, "DOCKER_RUNTIME", True):
            hub.Handler.router_updates_api(handler, "install-check")
        self.assertEqual(handler.send_json.call_args.args[0], 400)
        self.assertEqual(handler.send_json.call_args.args[1]["error"], "Требуется HTTPS")

    def test_owner_state_reads_expiry_without_mutating_the_invitation(self):
        self.issue()
        changes = self.db.total_changes
        self.assertEqual(mobile.enrollment_state(self.db, "test")["phase"], "issued")
        self.clock += mobile.TTL
        self.assertEqual(mobile.enrollment_state(self.db, "test")["phase"], "expired")
        self.assertEqual(self.db.total_changes, changes)
        self.assertEqual(self.db.execute("select phase from belt_mobile_enroll").fetchone()[0], "issued")

    def test_expiry_revoke_and_binding(self):
        code = self.issue()
        self.clock += mobile.TTL
        with self.assertRaises(ValueError):
            self.post("claim", mode="fresh", code=code)
        live = self.issue()
        with self.db:
            self.db.execute("update routers set ssh_entry_port=19222")
        with self.assertRaises(ValueError):
            self.post("claim", mode="fresh", code=live)
        with self.assertRaisesRegex(ValueError, "действующее приглашение"):
            self.issue()
        with self.db:
            mobile.revoke(self.db, self.db.execute("select * from belt_mobile_enroll").fetchone())
        code = self.issue()
        with self.db:
            mobile.retire(self.db, self.db.execute("select * from belt_mobile_enroll").fetchone())
        with self.assertRaises(ValueError):
            self.post("claim", mode="fresh", code=code)

    def test_legacy_identity_requires_individual_heartbeat_before_install(self):
        with self.db:
            self.db.execute("update routers set last_seen=50,heartbeat_requires_identity=0")
            self.db.execute("insert into belt_agent_token_migration values('test','a',1,0)")
        code = self.issue("migration")
        args = dict(mode="migration", code=code, id="test", luci="a", ssh="b", token=self.handler.app.belt_legacy_token)
        with self.assertRaises(ValueError):
            self.post("claim", **{**args, "ssh": "wrong"})
        with patch("belt_mobile.adapter", side_effect=RuntimeError("IPC unavailable")):
            with self.assertRaises(RuntimeError):
                self.post("claim", **args)
        self.post("claim", **args)
        with self.assertRaises(ValueError):
            self.post("begin", profile=self.profile_sha)
        self.clock += 2
        with self.db:
            bridge.confirm(self.db, self.row())
            self.db.execute("update routers set last_seen=?", (self.clock,))
        self.reverse = False
        self.assertEqual(self.post("begin", profile=self.profile_sha)["phase"], "trial")

    def test_explicit_recovery_requires_confirmed_individual_and_both_historical_uuids(self):
        with self.db:
            self.db.execute("update routers set last_seen=70,heartbeat_requires_identity=0")
            self.db.execute("insert into belt_agent_token_migration values('test','a',1,0)")
        with self.assertRaises(ValueError):
            self.issue("recovery")
        with self.db:
            bridge.confirm(self.db, self.row())
        code = self.issue("recovery")
        args = dict(mode="recovery", code=code, id="test", luci="a", ssh="b",
                    token=bridge.scoped(self.row(), self.handler.app.agent_token))
        for bad in ({"mode": "migration"}, {"token": self.handler.app.belt_legacy_token}, {"ssh": "wrong"}):
            with self.assertRaises(ValueError):
                self.post("claim", **{**args, **bad})
        self.reverse = False
        self.post("claim", **args)
        self.assertEqual(self.post("begin", profile=self.profile_sha)["phase"], "trial")
        self.assertEqual(self.post("probe")["phase"], "trial")
        self.clock += 2
        with self.db:
            self.db.execute("update routers set last_seen=?", (self.clock,))
        self.assertEqual(self.post("probe")["phase"], "trial")
        self.reverse = True
        self.ssh_ready.return_value = False
        self.assertEqual(self.post("probe")["phase"], "trial")
        self.ssh_ready.return_value = True
        self.assertEqual(self.post("probe")["phase"], "approved")

    def test_wizard_allocates_distinct_default_wss_cards_and_checks_conflicts(self):
        from tests.test_router_updates import hub
        with tempfile.TemporaryDirectory() as work, patch("belt_mobile.adapter", return_value={"config":{"inbounds":[{"port":18080}]}}), patch(
                "belt_mobile.bundle", return_value=(self.release, b"verified")):
            with hub.connect(Path(work) / "wizard.db") as db, patch.object(hub, "DOCKER_RUNTIME", True):
                hub.init_db(db)
                url = "https://hub.example.net"
                first, second = [mobile.allocate_card(hub, db, "Роутер", url, "node-" + n, n * 32) for n in ("1", "2")]
                self.assertEqual(first, mobile.allocate_card(hub, db, "Роутер", url, first, "1" * 32))
                with self.assertRaisesRegex(ValueError, "занят"):
                    mobile.allocate_card(hub, db, "Роутер", url, first, "3" * 32)
                with self.assertRaises(ValueError):
                    mobile.allocate_card(hub, db, "Роутер", url, "../node", "4" * 32)
                self.assertNotEqual(first, second)
                cards = [hub.get_active_router(db, i) for i in (first, second)]
                self.assertEqual(len({r[k] for r in cards for k in ("vless_uuid", "ssh_vless_uuid")}), 4)
                ports = {r[k] for r in cards for k in ("entry_port", "ssh_entry_port")}
                self.assertEqual(len(ports), 4)
                self.assertNotIn(18080, ports)
                self.assertTrue(all(r["vps_transport"] == "ws" and r["transport_security"] == "tls"
                                    and r["heartbeat_requires_identity"] == 1 for r in cards))
                row = cards[0]
                self.assertEqual(mobile.admission(hub, db, row, "fresh", Path(work), "https://hub.invalid"), self.release)
                with self.assertRaises(ValueError):
                    mobile.admission(hub, db, row, "recovery", Path(work), "https://hub.invalid")
                db.execute("insert into belt_agent_trials values(?,?)", (first, "fleet"))
                with self.assertRaisesRegex(ValueError, "операция"):
                    mobile.admission(hub, db, row, "fresh", Path(work), "https://hub.invalid")

    def test_owner_name_survives_heartbeat_restart_delete_and_recreate(self):
        from tests.test_router_updates import hub
        with tempfile.TemporaryDirectory() as work, patch("belt_mobile.adapter", return_value={"config":{"inbounds":[]}}), patch.object(hub, "DOCKER_RUNTIME", True):
            path = Path(work) / "wizard.db"
            with hub.connect(path) as db:
                hub.init_db(db)
                args = (hub, db, "Первый этаж", "https://hub.example.net", "floor-1")
                rid = mobile.allocate_card(*args, "a"*32)
                row = hub.get_active_router(db, rid)
                self.assertEqual(hub.router_update_name(dict(row)), "Первый этаж")
                self.assertIn(rid, hub.belt_pending_ids(db))
                self.assertFalse(hub.row_to_router(row)["online"])
                hub.heartbeat(db, {"id":rid, "name":"device", "agent_identity":hub.router_agent_identity(row)})
            with hub.connect(path) as db:
                row = hub.get_active_router(db, rid)
                self.assertEqual(hub.router_update_name(dict(row)), "Первый этаж")
                self.assertNotIn(rid, hub.belt_pending_ids(db))
                self.assertTrue(hub.row_to_router(row)["online"])
                db.execute("update routers set last_seen=1 where id=?", (rid,))
                self.assertNotIn(rid, hub.belt_pending_ids(db))
                with patch.object(hub, "now_ts", return_value=self.clock + 10000):
                    self.assertFalse(hub.row_to_router(hub.get_active_router(db, rid))["online"])
                pending = mobile.allocate_card(hub, db, "Запасной", "https://hub.example.net", "spare", "b"*32)
                former = hub.get_active_router(db, pending)["vless_uuid"]
                hub.rename_router(db, pending, "Новое имя")
                self.assertEqual(hub.router_update_name(dict(hub.get_active_router(db, pending))), "Новое имя")
                hub.delete_router(db, pending)
                args = (hub, db, "Запасной", "https://hub.example.net", pending)
                with self.assertRaises(ValueError):
                    mobile.allocate_card(*args, "b"*32)
                self.assertEqual(mobile.allocate_card(*args, "c"*32), pending)
                self.assertNotEqual(former, hub.get_active_router(db, pending)["vless_uuid"])

    @unittest.skipUnless(os.environ.get("BELT_TEST_USIGN"), "needs the OpenWrt usign binary")
    def test_owner_command_checks_real_usign_before_execution(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            key = root / "test.key"
            subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True)
            public = root / "belt-agent-public-key.pem"
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", public], check=True)
            der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", public, "-outform", "DER"])
            script = root / "mobile.sh"
            script.write_text('test "$1" = https://test.invalid && echo VERIFIED\n')
            sig = root / "mobile.sh.sig"
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", script, "-out", sig], check=True)
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w:gz") as tar:
                for file in (script, sig):
                    tar.add(file, arcname=file.name)
            with patch.dict(os.environ, RO_TRUST_SHA256=hashlib.sha256(der).hexdigest()), patch.object(
                    mobile, "bundle", return_value=(self.release, raw.getvalue())):
                command = mobile.command(root, self.handler.app.public_url)
                (root / "bootstrap").write_bytes(mobile.bootstrap(root))
                for name in ("m", "sig"):
                    handler = types.SimpleNamespace(send_bytes=lambda status, body, *a: (root / name).write_bytes(body))
                    mobile.asset(handler, self.release["revision"], name, root)
            (root / "usign").symlink_to(os.environ["BELT_TEST_USIGN"])
            # Substitute only the network transport. usign, hash verification,
            # the generated command and its working directory are real.
            (root / "wget").write_text('#!/bin/sh\ncat "$FIXTURE/${2##*/}"\n')
            (root / "wget").chmod(0o755)
            env = dict(os.environ, PATH=str(root) + ":" + os.environ["PATH"], FIXTURE=str(root))
            def execute():
                return subprocess.run(["sh", "-c", command], env=env, text=True, capture_output=True)
            result = execute()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("VERIFIED", result.stdout)
            (root / "bootstrap").write_bytes(b"forged bootstrap")
            self.assertNotEqual(execute().returncode, 0)
