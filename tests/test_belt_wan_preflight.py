"""Read-only signed profile checks with BusyBox ash and the actual OpenWrt UCI CLI."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ("OWRT_TEST_BUSYBOX", "BELT_AGENT_TEST_UCI")
HOST = "belt.example.test"
ADDRESS = "192.0.2.10"
OTHER = "192.0.2.11"
IDS = ("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")


@unittest.skipUnless(all(os.environ.get(key) for key in TOOLS), "requires BusyBox and OpenWrt UCI")
class WanPreflightTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.busybox = os.environ[TOOLS[0]]
        for applet in ("awk", "cat", "grep", "sed", "sha256sum", "wc"):
            (self.bin / applet).symlink_to(self.busybox)
        (self.root / "active-interface").write_text("wan\n")
        self.script = (runpy.run_path(str(ROOT / "scripts/prepare-belt-v126-agent.py"))["pilot_helpers"]() +
                       (ROOT / "scripts/belt-agent/pilot.sh").read_text())
        self.script = self.script.replace("/tmp/owrt-remote-wan", str(self.root))
        self.script = self.script.replace("/etc/owrt-remote/belt-legacy-tcp.sha256", str(self.root / "tcp.sha"))
        self.tool("ip", """#!/bin/sh
case "$*" in
  '-4 route show table main default dev eth1') echo 'default via 192.0.2.1 dev eth1' ;;
  '-4 route get 192.0.2.53') printf '192.0.2.53 dev %s\n' "${DNS_DEVICE:-eth1}" ;;
  *) exit 99 ;;
esac
""")
        self.tool("ubus", """#!/bin/sh
[ "$*" = 'call network.interface.wan status' ] || exit 99
echo eth1
""")
        self.tool("nslookup", """#!/bin/sh
[ "$*" = '-type=A -timeout=3 -retry=1 belt.example.test 192.0.2.53' ] || exit 99
cat "$TEST_DNS"
exit "${DNS_RC:-0}"
""")
        # Host-only adapter for the jsonfilter fields used in this fixture.
        self.tool("jsonfilter", r"""#!/usr/bin/env python3
import json, re, sys
if sys.argv[1:] == ['-e', '@.l3_device']:
    print(sys.stdin.read().strip())
else:
    tag, path = re.fullmatch(r'@\.outbounds\[@\.tag="([^"]+)"\]\.(.+)', sys.argv[4]).groups()
    try:
        for value in json.load(open(sys.argv[2]))['outbounds']:
            if value['tag'] == tag:
                for key in path.split('.'):
                    value = value[key]
                print(json.dumps(value) if isinstance(value, bool) else value)
    except KeyError:
        sys.exit(1)
""")

    def tool(self, name, source):
        path = self.bin / name
        path.write_text(source)
        path.chmod(0o755)

    def check(self, *, direct=True, transport="ws", addresses=(ADDRESS, ADDRESS),
              replies=(ADDRESS,), rc=0, dns_device="eth1", modify=None, failure=None):
        config = self.root / "owrtremote"
        config.write_text("config owrtremote 'main'\n" + "".join(
            f"option {key} '{value}'\n" for key, value in {
                "wan_direct": int(bool(direct)), "wan_interface": "wan", "wan_dns": "192.0.2.53",
                "vps_transport": transport, "tls_server_name": HOST, "vps_ws_path": "/ws/",
                "vless_uuid": IDS[0], "ssh_vless_uuid": IDS[1], "vps_host": HOST,
            }.items() if key != "wan_direct" or direct is not None))
        if transport == "tcp":
            raw = "\n".join((HOST, "443", *IDS)) + "\n"
            (self.root / "tcp.sha").write_text(hashlib.sha256(raw.encode()).hexdigest())
        outbounds = []
        for tag, reverse, address, identity in zip(
                ("vps-interconn", "vps-ssh-interconn"), ("reverse-in", "reverse-in-ssh"), addresses, IDS):
            stream = {"network": transport, "security": "tls" if transport == "ws" else "none"}
            if direct:
                stream["sockopt"] = {"interface": "eth1", "mark": 2097152}
            if transport == "ws":
                stream.update(tlsSettings={"serverName": HOST, "allowInsecure": False}, wsSettings={"path": "/ws/"})
            outbounds.append({"tag": tag, "settings": {"id": identity, "address": address, "port": 443,
                                                      "reverse": {"tag": reverse}}, "streamSettings": stream})
        if modify:
            modify(outbounds[1])
        profile = self.root / "client.json"
        raw = json.dumps({"outbounds": outbounds})
        profile.write_text(raw)
        dns = self.root / "dns.reply"
        dns.write_text("Server: 192.0.2.53\nAddress: 192.0.2.53:53\n\n"
                       f"Name: {HOST}\n" + "".join(f"Address: {ip}\n" for ip in replies))
        command = f"""
        uci() {{ {shlex.quote(os.environ[TOOLS[1]])} -c {shlex.quote(str(self.root))} "$@"; }}
        die() {{ printf '%s\\n' "$1" >&2; exit 1; }}
        xray_config={shlex.quote(str(profile))}
        pilot_profile "$(pilot_uci vps_host)" 443
        """
        result = subprocess.run(
            [self.busybox, "ash", "-es"], input=self.script + command, text=True, capture_output=True,
            env={**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "TEST_DNS": str(dns),
                 "DNS_RC": str(rc), "DNS_DEVICE": dns_device}, timeout=15)
        if failure:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(failure, result.stderr)
            for identity in IDS:
                self.assertNotIn(identity, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(profile.read_text(), raw)

    def test_wan_fresh_answers_for_both_channels(self):
        self.check()
        self.check(addresses=(OTHER, ADDRESS), replies=(ADDRESS, OTHER))
        self.check(addresses=(ADDRESS, OTHER), failure="vps-ssh-interconn: settings.address")
        self.check(replies=(OTHER,), failure="vps-interconn: settings.address")
        self.check(replies=(), rc=1, failure="DNS did not confirm")
        self.check(dns_device="tun1", failure="DNS resolver is not routed")

    def test_direct_disabled_and_legacy_tcp(self):
        self.check(direct=False, addresses=(HOST, HOST), rc=1)
        self.check(direct=None, addresses=(HOST, HOST), rc=1)
        self.check(direct=False, addresses=(HOST, ADDRESS), failure="vps-ssh-interconn: settings.address")
        self.check(transport="tcp")

    def test_reports_outbound_field_without_sensitive_values(self):
        for section, field, reason in (
                (("streamSettings", "tlsSettings"), "serverName", "tlsSettings.serverName"),
                (("settings",), "id", "settings.id"),
                (("settings", "reverse"), "tag", "settings.reverse.tag"),
                (("streamSettings", "sockopt"), "mark", "sockopt.mark"),
                (("streamSettings", "sockopt"), "interface", "sockopt.interface"),
                (("streamSettings", "wsSettings"), "path", "wsSettings.path")):
            with self.subTest(field=reason):
                def modify(outbound):
                    for key in section:
                        outbound = outbound[key]
                    outbound[field] = "incorrect"
                self.check(modify=modify, failure="vps-ssh-interconn: " + ("streamSettings." if section[0] == "streamSettings" else "") + reason)
