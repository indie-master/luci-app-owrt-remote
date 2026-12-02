"""Isolated ELF and heartbeat fixtures for the read-only Core inventory."""
import json
import struct
import subprocess
import unittest

import test_host_policy as shell_tests


@unittest.skipUnless(shell_tests.SH, "POSIX shell required")
class CoreInventoryShellTests(unittest.TestCase):
    setUp = shell_tests.RouterShellTests.setUp

    def run_shell(self, commands):
        return subprocess.run([shell_tests.SH], input=self.agent + "\nuci() { return 1; }\n" + commands,
                              text=True, capture_output=True, env=self.env, timeout=15)

    def test_mips_float_comes_from_abi_segment_for_either_endian(self):
        for order, endian in (("<", "little"), (">", "big")):
            for abi, expected in ((3, "soft"), (1, "hard"), (0, "unknown")):
                with self.subTest(endian=endian, abi=abi):
                    fixture = bytearray(108)
                    fixture[:7] = b"\x7fELF\x01" + bytes([1 if order == "<" else 2, 1])
                    struct.pack_into(order + "H", fixture, 18, 8)
                    struct.pack_into(order + "I", fixture, 28, 52)
                    struct.pack_into(order + "I", fixture, 36, 0x70001005)
                    struct.pack_into(order + "HH", fixture, 42, 32, 1)
                    struct.pack_into(order + "II", fixture, 52, 0x70000003, 84)
                    struct.pack_into(order + "I", fixture, 68, 24)
                    fixture[91] = abi
                    (self.directory / "elf").write_bytes(fixture)
                    result = self.run_shell('core_elf_identity "$TEST_ROOT/elf"')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout), {
                        "class": 32, "endian": endian, "machine": 8,
                        "flags": 0x70001005, "float_abi": expected,
                    })

    def test_truncated_header_is_rejected(self):
        (self.directory / "elf").write_bytes(b"\x7fELF\x02\x01\x01")
        result = self.run_shell('core_elf_identity "$TEST_ROOT/elf"')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")

    def test_only_bound_heartbeat_carries_inventory(self):
        result = self.run_shell("""
xray_running() { return 1; }
ssh_running() { return 1; }
xray_bin_path() { printf '%s/missing' "$TEST_ROOT"; }
transport_ref() { printf '{"profile_id":"old","revision":1}'; }
transport_dir="$TEST_ROOT"
printf '{}' >"$transport_dir/last-good.json"
heartbeat_json "" bound
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["transport_rollback_target"], {"profile_id": "old", "revision": 1})
        inventory = payload["core_inventory"]
        self.assertEqual(inventory["capability"], "inventory-only")
        self.assertEqual(inventory["binary_source"], "missing")
        self.assertEqual(inventory["available_versions"], [])
        result = self.run_shell("heartbeat_json")
        self.assertNotIn("core_inventory", json.loads(result.stdout))


class CoreInventoryHubTests(unittest.TestCase):
    def test_legacy_and_unknown_version_are_unsupported(self):
        for value in (None, {}, {"schema": True}, {"schema": 2}):
            with self.subTest(value=value):
                self.assertEqual(shell_tests.hub.router_core_inventory(value),
                                 {"capability": "unsupported", "available_versions": []})

    def test_descriptive_fields_cannot_grant_operations(self):
        inventory = shell_tests.hub.router_core_inventory({
            "schema": 1, "capability": "upgrade", "available_versions": ["v26.3.27"],
            "task": {"action": "activate"}, "binary_source": "/path with a secret",
            "version": "26.3.27", "ram_available_kib": True,
            "userspace_elf": {"class": 32, "endian": "big", "flags": 0,
                              "machine": 8, "float_abi": "soft", "extra": "dropped"},
        })
        self.assertEqual(inventory, {
            "schema": 1, "capability": "inventory-only", "available_versions": [],
            "version": "26.3.27",
            "userspace_elf": {"class": 32, "endian": "big", "flags": 0,
                              "machine": 8, "float_abi": "soft"},
        })

    def test_local_readiness_is_descriptive_and_enum_limited(self):
        for value in ("checks-required", "worker-unavailable", "/arbitrary/path"):
            inventory = shell_tests.hub.router_core_inventory({
                "schema": 1, "local_preparation": value, "available_versions": ["v26.10.21"],
            })
            self.assertEqual(inventory["capability"], "inventory-only")
            self.assertEqual(inventory["available_versions"], [])
            self.assertEqual(inventory.get("local_preparation"), value if not value.startswith("/") else None)
