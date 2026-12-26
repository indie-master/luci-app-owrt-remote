"""Exercise the actual hash-pinned adapter, patched only in isolated test state."""
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

import belt_runtime
from belt_runtime import prepare_wss_registration
from tests.test_belt_retirement import base_config, row

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import upgrade_belt_host_adapter as upgrade


class AdapterRetirementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = os.environ.get("RO_TEST_ADAPTER_BASELINE")
        if not source:
            raise RuntimeError("RO_TEST_ADAPTER_BASELINE must point to the reviewed historical adapter")
        cls.original = Path(source).read_bytes()
        cls.status_only = upgrade.prepare(cls.original)
        cls.patched = upgrade.prepare(cls.original, retirement_preview=True)
        cls.module = types.ModuleType("retirement_test_host_adapter")
        exec(compile(cls.patched, "host_adapter.py", "exec"), cls.module.__dict__)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.host = self.module
        self.keep, self.target = row("keep-test", 2), row("retired-test", 1)
        self.base = prepare_wss_registration(base_config(), self.keep, "https://hub.example")
        # A secret from an unrelated configuration must never be returned or
        # lost. Tests use synthetic fixtures, never production content.
        self.base["inbounds"].append({
            "tag": "ro-secure-fixture", "protocol": "vless", "port": 20000,
            "settings": {"clients": []},
            "streamSettings": {"realitySettings": {"privateKey": "synthetic-private-key"}}})
        self.config = prepare_wss_registration(self.base, self.target, "https://hub.example")
        self.path = self.root / "xray.json"
        self.path.write_text(json.dumps(self.config))
        self.original_bytes = self.path.read_bytes()
        self.req = {"op": "xray.retirement.preview", "router_id": self.target["id"],
                    "expected_sha256": self.host.sha(self.original_bytes)}
        self.adapter = self.host.Adapter(allow_apply=False, allow_restart=False)
        patcher = mock.patch.multiple(self.host, CONFIG=self.path, HOLD=self.root / "hold")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.core = mock.Mock(side_effect=self.check_candidate)
        patcher = mock.patch.object(self.host, "validate_candidate_with_container", self.core)
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(self.host, "restart_docker_xray")
        self.restart = patcher.start()
        self.addCleanup(patcher.stop)

    def check_candidate(self, path):
        self.assertEqual(path.parent, self.root)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(path.read_bytes()), self.base)
        self.candidate_digest = self.host.sha(path.read_bytes())

    def assert_no_changes(self):
        self.assertEqual(self.path.read_bytes(), self.original_bytes)
        self.assertEqual(list(self.root.glob(".ro-retirement-preview-*")), [])
        self.restart.assert_not_called()

    def test_hub_preview_binds_roster_to_real_root_validation(self):
        def ipc(operation, **arguments):
            return self.adapter.handle({"op": operation, **arguments})
        with mock.patch.object(belt_runtime, "adapter", side_effect=ipc) as call:
            receipt = belt_runtime.preview_wss_retirement(self.target, [self.target, self.keep])
            call.assert_has_calls([
                mock.call("xray.current"),
                mock.call("xray.retirement.preview", router_id=self.target["id"],
                          expected_sha256=self.req["expected_sha256"]),
            ])
        self.assertEqual(receipt["candidate_sha256"], self.candidate_digest)
        self.assertFalse(receipt["apply_performed"])
        self.assert_no_changes()

    def test_hub_mismatched_roster_or_receipt_refused(self):
        current = self.adapter.current()
        with mock.patch.object(belt_runtime, "adapter", return_value=current) as call:
            bad = {**self.target, "entry_port": 18199}
            with self.assertRaises((ValueError, RuntimeError)):
                belt_runtime.preview_wss_retirement(bad, [bad, self.keep])
            call.assert_called_once_with("xray.current")
        receipt = self.adapter.handle(self.req)
        for patch in ({"router_id": self.keep["id"]}, {"ssh_port": 19199},
                      {"expected_sha256": "0"*64}, {"candidate_sha256": None},
                      {"apply_performed": True}, {"restart_performed": None}):
            with self.subTest(patch=patch):
                with mock.patch.object(belt_runtime, "adapter",
                                       side_effect=[current, {**receipt, **patch}]):
                    with self.assertRaises(ValueError):
                        belt_runtime.preview_wss_retirement(self.target, [self.target, self.keep])


    def test_pinned_input_and_version_patch_only(self):
        self.assertEqual(upgrade.prepare(self.status_only, True), self.patched)
        for source in (self.original + b"\n", self.status_only + b"\n", self.patched):
            with self.assertRaises((ValueError, RuntimeError)):
                upgrade.prepare(source, True)

    def test_read_only_capability_under_hold_and_disabled_writes(self):
        self.host.HOLD.touch()
        self.assertTrue(self.adapter.handle({"op": "health"})["wss_retirement_preview"])
        reply = self.adapter.handle(self.req)
        self.core.assert_called_once()
        self.assertEqual(reply["candidate_sha256"], self.candidate_digest)
        self.assertEqual(reply["expected_sha256"], self.req["expected_sha256"])
        self.assertEqual((reply["luci_port"], reply["ssh_port"]),
                         (self.target["entry_port"], self.target["ssh_entry_port"]))
        self.assertFalse(reply["apply_performed"])
        self.assertFalse(reply["restart_performed"])
        for secret in ("synthetic-private-key", self.target["vless_uuid"],
                       self.target["ssh_vless_uuid"], self.keep["vless_uuid"]):
            self.assertNotIn(secret, json.dumps(reply))
        self.assert_no_changes()

    def test_untrusted_requests_and_new_apply_operation_refused(self):
        for req in ({**self.req, "config": self.base},
                    {**self.req, "expected_sha256": "0"*64},
                    {**self.req, "router_id": "main"},
                    {**self.req, "router_id": "../bad"},
                    {**self.req, "op": "xray.retirement.apply", "confirmed": True}):
            with self.subTest(req=req["op"]):
                with self.assertRaises(self.host.Rejected):
                    self.adapter.handle(req)
        self.core.assert_not_called()
        self.assert_no_changes()

    def test_legacy_addition_policy_still_blocks_removal(self):
        with self.assertRaises(self.host.Rejected):
            self.host.validate_transition(self.config, self.base)

    def test_core_failure_cleans_private_temporary_file(self):
        self.core.side_effect = self.host.Rejected("core failed")
        with self.assertRaises(self.host.Rejected):
            self.adapter.handle(self.req)
        self.assert_no_changes()

    def test_concurrent_change_invalidates_preview(self):
        def change(path):
            self.check_candidate(path)
            self.path.write_text("{}")
        self.core.side_effect = change
        with self.assertRaisesRegex(self.host.Rejected, "changed while"):
            self.adapter.handle(self.req)
        self.assertEqual(self.path.read_text(), "{}")
        self.assertEqual(list(self.root.glob(".ro-retirement-preview-*")), [])
        self.restart.assert_not_called()

    def test_malformed_or_hidden_duplicate_not_exported(self):
        for raw in (b'{"inbounds":[],"inbounds":[]}', b'{"value":NaN}',
                    json.dumps({**self.config, "routing": {"rules": [None]}}).encode()):
            self.path.write_bytes(raw)
            with self.assertRaises(self.host.Rejected) as err:
                self.adapter.handle({**self.req, "expected_sha256": self.host.sha(raw)})
            self.assertEqual(str(err.exception), "Xray retirement policy rejected the requested reverse pair")
        self.core.assert_not_called()

    def test_full_config_detects_references_hidden_by_redaction(self):
        secure = next(i for i in self.config["inbounds"] if i["tag"] == "ro-secure-fixture")
        secure["settings"]["clients"].append({
            "id": self.target["vless_uuid"], "email": "pilot-probe-trial-synthetic"})
        data = json.dumps(self.config).encode()
        self.path.write_bytes(data)
        self.assertEqual(self.host.redact_server_keys(self.config)["inbounds"][
            self.config["inbounds"].index(secure)]["settings"]["clients"], [])
        with self.assertRaises(self.host.Rejected):
            self.adapter.handle({**self.req, "expected_sha256": self.host.sha(data)})
        self.core.assert_not_called()


if __name__ == "__main__":
    unittest.main()
