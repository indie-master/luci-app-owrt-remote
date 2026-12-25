"""Read-only WSS retirement policy, independent of production identity/state."""
from copy import deepcopy
import unittest
from uuid import UUID

from belt_runtime import (prepare_wss_registration, prepare_wss_retirement,
                          validate_wss_retirement, verify_reverse, wss_retirement_candidate)


def row(name, index):
    return {"id": name, "role": "node", "vps_host": "hub.example", "vless_port": 443,
            "vps_transport": "ws", "transport_security": "tls",
            "vless_uuid": str(UUID(int=index * 2 + 1)),
            "ssh_vless_uuid": str(UUID(int=index * 2 + 2)),
            "entry_port": 18000 + index, "ssh_entry_port": 19000 + index,
            "tachyon_entry_port": 0, "admin_host": "127.0.0.1", "admin_port": 80,
            "ssh_host": "127.0.0.1", "ssh_port": 22}


def base_config():
    return {"log": {"loglevel": "warning"}, "inbounds": [
        {"tag": "owrt-remote-vless", "protocol": "vless", "listen": "127.0.0.1",
         "port": 18443, "settings": {"clients": []}, "streamSettings": {"network": "tcp"}},
        {"tag": "owrt-remote-wss", "protocol": "vless", "listen": "127.0.0.1",
         "port": 18444, "settings": {"clients": []},
         "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": "/owrt-ws/"}}},
        {"tag": "unmanaged", "protocol": "socks", "listen": "127.0.0.1", "port": 1080},
    ], "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "inboundTag": ["unmanaged"], "outboundTag": "direct"}]}}


class RetirementTests(unittest.TestCase):
    def setUp(self):
        self.target, self.keep, self.pending = row("retired-test", 1), row("keep-test", 2), row("pending-test", 3)
        self.base = prepare_wss_registration(base_config(), self.keep, "https://hub.example")
        self.config = prepare_wss_registration(self.base, self.target, "https://hub.example")
        self.rows = [self.target, self.keep, self.pending]

    def plan(self, config=None, target=None, rows=None):
        return prepare_wss_retirement(config if config is not None else self.config,
                                      target if target is not None else self.target,
                                      rows if rows is not None else self.rows, {"pending-test"})

    def test_exact_inverse_preserves_other_router_pending_and_unmanaged(self):
        previous = deepcopy(self.config)
        candidate = self.plan()
        self.assertEqual(candidate, self.base)
        self.assertEqual(self.config, previous)
        validate_wss_retirement(self.config, candidate, self.target["id"])
        self.assertEqual(verify_reverse(candidate, [self.keep, self.pending], {"pending-test"}), 1)

    def test_independent_policy_refuses_unrelated_mutations(self):
        for mutation in (
            lambda x: x["outbounds"].clear(),
            lambda x: x["inbounds"].reverse(),
            lambda x: x["routing"]["rules"].reverse(),
            lambda x: x["inbounds"][1]["settings"]["clients"].reverse(),
            lambda x: x["inbounds"][0].update(port=18444),
            lambda x: x.update(log={"loglevel": "debug"}),
        ):
            with self.subTest(mutation=mutation):
                candidate = deepcopy(self.base)
                mutation(candidate)
                with self.assertRaises(ValueError):
                    validate_wss_retirement(self.config, candidate, self.target["id"])

    def test_duplicate_or_shared_resources_rejected(self):
        for mutation in (
            lambda x: x["inbounds"].append(deepcopy(x["inbounds"][-1])),
            lambda x: x["inbounds"][1]["settings"]["clients"].append(deepcopy(x["inbounds"][1]["settings"]["clients"][-1])),
            lambda x: x["inbounds"][0]["settings"]["clients"].append(deepcopy(x["inbounds"][1]["settings"]["clients"][-1])),
            lambda x: x["outbounds"].append({"tag": "unknown", "settings": {"id": self.target["vless_uuid"]}}),
            lambda x: x["outbounds"].append({"tag": "unknown", "settings": {"reverse-retired-test": True}}),
            lambda x: x["routing"]["rules"].append({"type": "field", "inboundTag": ["entry-retired-test", "unmanaged"], "outboundTag": "direct"}),
            lambda x: x["inbounds"].append({"tag": "shared", "port": "17999-18002"}),
            lambda x: x["inbounds"].append({"tag": "tachyon-retired-test", "port": 20000}),
            lambda x: x["routing"]["rules"].append(deepcopy(x["routing"]["rules"][0])),
        ):
            with self.subTest(mutation=mutation):
                config = deepcopy(self.config)
                mutation(config)
                with self.assertRaises((ValueError, RuntimeError)):
                    self.plan(config)

    def test_wrong_roster_or_custom_portal_rejected(self):
        for patch in ({"vless_uuid": str(UUID(int=999))}, {"entry_port": 18100},
                      {"admin_host": "192.0.2.1"}, {"ssh_port": 2222},
                      {"vps_transport": "tcp"}, {"role": "main"}, {"transport_security": "none"}):
            with self.subTest(patch=patch):
                target = {**self.target, **patch}
                with self.assertRaises((ValueError, RuntimeError)):
                    self.plan(target=target, rows=[target, self.keep, self.pending])
        with self.assertRaises(ValueError):
            self.plan(rows=[self.keep, self.pending])
        with self.assertRaises(ValueError):
            self.plan(rows=[self.target, self.target, self.keep])
        config = deepcopy(self.config)
        config["inbounds"][-1]["settings"]["extra"] = True
        with self.assertRaises((ValueError, RuntimeError)):
            self.plan(config)
        with self.assertRaises(ValueError):
            wss_retirement_candidate(self.config, "main")

    def test_pending_card_cannot_share_freed_identity_or_port(self):
        for patch in ({"entry_port": self.target["entry_port"]},
                      {"vless_uuid": self.target["vless_uuid"]}):
            pending = {**self.pending, **patch}
            with self.assertRaises((ValueError, RuntimeError)):
                self.plan(rows=[self.target, self.keep, pending])

    def test_candidate_cannot_remove_two_routers_or_only_one_channel(self):
        with self.assertRaises(ValueError):
            validate_wss_retirement(self.config, base_config(), self.target["id"])
        config = deepcopy(self.config)
        config["inbounds"][1]["settings"]["clients"].pop()
        with self.assertRaises(ValueError):
            wss_retirement_candidate(config, self.target["id"])


if __name__ == "__main__":
    unittest.main()
