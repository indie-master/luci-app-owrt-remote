"""Offline API tests with a real SQLite identity store and a synthetic adapter."""

from contextlib import closing
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test_orchestrator_stack_config import fixture, stack

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vps"))
import transport_health_verifier as service


PROFILE = {"profile_id": "primary", "revision": 2, "assignment_id": "a" * 64}
PAYLOAD = {"id": "router-a", "profile": PROFILE}
TOKEN = "a" * 43
AUTHORIZATION = "Bearer " + TOKEN
PORTS = [25001, 25002]


class VerifierTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = Path(temporary.name) / "hub.db"
        with closing(sqlite3.connect(self.database)) as conn, conn:
            conn.execute("create table routers (id text, deleted_at integer, transport_active_ref text)")
            conn.execute("create table transport_router_identity (router_id text, active_hash text, pending_hash text)")
            conn.execute("insert into routers values (?, null, ?)", (PAYLOAD["id"], json.dumps(PROFILE)))
            conn.execute("insert into transport_router_identity values (?, ?, null)",
                         (PAYLOAD["id"], hashlib.sha256(TOKEN.encode()).hexdigest()))
        self.stub("DB_PATH", self.database)
        self.adapter = self.stub("unified_xray_request", Mock(return_value={"ports": PORTS}))
        self.probe = self.stub("probe_transport_channels", Mock(return_value=21))
        self.verifier = service.Verifier()

    def stub(self, name, value):
        replacement = patch.object(service.hub, name, value)
        self.addCleanup(replacement.stop)
        return replacement.start()

    def test_bound_profile_and_server_selected_ports(self):
        self.assertEqual(self.verifier.check(PAYLOAD, AUTHORIZATION),
                         (200, {"ok": True, "reachable": True, "latency_ms": 21}))
        self.probe.assert_called_once_with(PORTS)
        self.assertEqual(self.adapter.call_count, 2)
        self.adapter.assert_called_with("transport.health_portals", router_id=PAYLOAD["id"], profile=PROFILE)
        self.assertEqual(self.verifier.check(PAYLOAD, AUTHORIZATION), (429, {"ok": False}))

    def test_channel_failure_is_distinct_from_unavailable_evidence(self):
        self.probe.return_value = None
        self.assertEqual(self.verifier.check(PAYLOAD, AUTHORIZATION), (200, {"ok": True, "reachable": False}))

    def test_adapter_hold_rejection_stops_before_probing(self):
        self.adapter.side_effect = RuntimeError("HOLD")
        with self.assertRaises(RuntimeError):
            self.verifier.check(PAYLOAD, AUTHORIZATION)
        self.probe.assert_not_called()

    def test_adapter_rejection_and_assignment_change_fail_closed(self):
        self.adapter.side_effect = [{"ports": PORTS}, RuntimeError("assignment revoked")]
        with self.assertRaises(RuntimeError):
            self.verifier.check(PAYLOAD, AUTHORIZATION)
        self.probe.assert_called_once()

    def test_identity_revoked_during_probe(self):
        def revoke(_ports):
            with closing(sqlite3.connect(self.database)) as conn, conn:
                conn.execute("delete from transport_router_identity")
            return 21
        self.probe.side_effect = revoke
        with self.assertRaises(PermissionError):
            self.verifier.check(PAYLOAD, AUTHORIZATION)

    def test_rejects_foreign_credentials_stale_profiles_and_client_ports(self):
        with self.assertRaises(PermissionError):
            self.verifier.check(PAYLOAD, "Bearer " + "b" * 43)
        with self.assertRaises(PermissionError):
            self.verifier.check(dict(PAYLOAD, id="router-b"), AUTHORIZATION)
        with self.assertRaises(ValueError):
            self.verifier.check(dict(PAYLOAD, profile=dict(PROFILE, revision=1)), AUTHORIZATION)
        with self.assertRaises(ValueError):
            self.verifier.check(dict(PAYLOAD, ports=PORTS), AUTHORIZATION)
        self.adapter.assert_not_called()
        self.probe.assert_not_called()

    def test_http_requires_exact_route_https_and_small_body(self):
        def post(path, body, https=False):
            headers = [f"POST {path} HTTP/1.1", "Host: localhost",
                       f"Authorization: {AUTHORIZATION}", f"Content-Length: {len(body)}"]
            if https:
                headers.append("X-Forwarded-Proto: https")
            stream = io.BytesIO(("\r\n".join(headers) + "\r\n\r\n" + body).encode())
            channel = Mock()
            channel.makefile.return_value = stream
            service.Handler(channel, ("127.0.0.1", 1), SimpleNamespace(verifier=self.verifier))
            output = b"".join(call.args[0] for call in channel.sendall.call_args_list)
            response_headers, response_body = output.split(b"\r\n\r\n", 1)
            return int(response_headers.split()[1]), json.loads(response_body)

        self.assertEqual(post(service.CHECK, json.dumps(PAYLOAD))[0], 403)
        self.assertEqual(post(service.CHECK + "/", json.dumps(PAYLOAD), True)[0], 404)
        self.assertEqual(post(service.CHECK, "x" * 1025, True)[0], 409)
        self.assertEqual(post(service.CHECK, '{"id":"a","id":"b"}', True)[0], 409)
        self.assertEqual(post(service.CHECK, json.dumps(PAYLOAD), True),
                         (200, {"ok": True, "reachable": True, "latency_ms": 21}))


class VerifierRoutingTest(unittest.TestCase):
    def test_check_uses_direct_exact_route_in_all_modes(self):
        for mode in stack.MODES:
            with self.subTest(mode=mode):
                config = fixture(Path("/tmp/fixture"), mode)
                config.update(RO_XRAY_BACKEND="unified_adapter", RO_VERIFIER_PORT="18190")
                plan = stack.stack_plan(config)
                rendered = (stack.render_external(plan)["external-http.snippet"] if mode == "external-only"
                            else stack.render_internal(plan))
                location = rendered.split("location = " + service.CHECK + " {", 1)[1].split("}", 1)[0]
                self.assertIn("proxy_pass http://127.0.0.1:18190;", location)
                self.assertIn("proxy_set_header X-Forwarded-Proto $scheme;", location)
                config["RO_VERIFIER_PORT"] = config["RO_PORT"]
                with self.assertRaises(stack.InvalidPlan):
                    stack.stack_plan(config)
