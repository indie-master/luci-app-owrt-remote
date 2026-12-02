"""Offline transaction regressions and a loopback test with a pinned real Xray."""

from contextlib import ExitStack, contextmanager
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from importlib import import_module
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "docker"), str(ROOT / "vps")]
from offline_transport import run
from secure_reverse_probe import build_probe
import transport_health_verifier as service
from unified_xray_state import assignment_id

hub = import_module("owrt-remote-hub")
ROUTER = "offline-fixture"
TOKEN = "a" * 43
AUTHORIZATION = "Bearer " + TOKEN
POLICY = {"enabled": True, "loss_seconds": 10, "critical_latency_ms": 1500,
          "failed_percent": 25, "primary_stable_seconds": 180, "cooldown_seconds": 10, "heartbeat_seconds": 10}
PRIMARY = {"profile_id": "primary", "revision": 1, "assignment_id": "1" * 64}
RESERVE = {"profile_id": "reserve", "revision": 1, "assignment_id": "2" * 64}
XRAY = os.getenv("RO_TEST_XRAY")


def init_state(database, primary, ports):
    with hub.connect(database) as db:
        hub.init_db(db)
        db.execute("""insert into routers (id,name,vless_uuid,vps_transport,vps_allow_legacy,
                   entry_port,ssh_entry_port,transport_active_ref,transport_luci_port,transport_ssh_port,
                   transport_policy,created_at,updated_at)
                   values (?,?,?, 'ws',0,?,?,?,?,?,?,0,0)""",
                   (ROUTER, ROUTER, str(uuid.uuid4()), *ports, hub.transport_target(primary), *ports, json.dumps(POLICY)))
        db.execute("insert into transport_router_identity values (?,?,null)",
                   (ROUTER, hashlib.sha256(TOKEN.encode()).hexdigest()))


class TransactionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.database = self.root / "hub.db"
        self.addCleanup(patch.stopall)
        patch.multiple(hub, DOCKER_RUNTIME=True, STATE_DIR=self.root).start()
        patch.dict(os.environ, OWRT_REMOTE_XRAY_CONTROL_BACKEND="unified_adapter").start()
        ports = []
        for _ in range(4):
            channel = socket.socket()
            self.addCleanup(channel.close)
            channel.bind(("127.0.0.1", 0))
            ports.append(channel.getsockname()[1])
        self.primary, self.reserve = ports[:2], ports[2:]
        self.trial = f"{int(time.time())}-{'1' * 32}"
        init_state(self.database, PRIMARY, self.primary)

    def request(self, operation, *, use_worker=False, **fields):
        data = {"id": ROUTER, "authorization": AUTHORIZATION, "trial": self.trial, "operation": operation}
        if operation == "authorize":
            data.update(source=PRIMARY, profile=RESERVE)
        data.update(fields)

        def ports(ref):
            return self.reserve if ref == RESERVE else self.primary

        if use_worker:
            return run(self.root, data, ports, os.getuid(), os.getgid())["state"]
        with hub.offline_transport_db(self.database) as db:
            return hub.offline_transport_transaction(db, data, ports)["state"]

    def test_receipt_replay_and_rollback_after_lost_commit(self):
        with patch.object(hub, "probe_transport_channels", return_value=None):
            self.assertEqual(self.request("authorize"), "authorized")
            self.assertEqual(self.request("authorize"), "authorized")
            with self.assertRaises(PermissionError):
                self.request("commit", authorization="Bearer " + "b" * 43)
            with self.assertRaises(ValueError):
                self.request("commit")
        with patch.object(hub, "probe_transport_channels", return_value=10) as probe:
            self.assertEqual(self.request("commit"), "committed")
            self.assertEqual(self.request("commit"), "committed")
            probe.assert_called_once_with(self.reserve, timeout=1)
        self.assertEqual(self.request("rollback"), "rolled_back")
        self.assertEqual(self.request("rollback"), "rolled_back")
        with self.assertRaises(ValueError):
            self.request("authorize")
        with hub.connect(self.database) as db:
            self.assertFalse(hub.offline_transport_busy(db, ROUTER))
            self.assertEqual(json.loads(hub.get_active_router(db, ROUTER)["transport_active_ref"]), PRIMARY)

    def test_expired_or_rebooted_authorization_cannot_commit(self):
        with patch.object(hub, "probe_transport_channels", return_value=None):
            self.assertEqual(self.request("authorize"), "authorized")
        for statement in ("update transport_offline_trial set deadline=0",
                          "update transport_offline_trial set deadline=1e15, boot='previous-boot'"):
            with hub.connect(self.database) as db:
                db.execute(statement)
            with patch.object(hub, "probe_transport_channels", return_value=10) as probe:
                with self.assertRaises(ValueError):
                    self.request("commit")
                probe.assert_not_called()

    def test_freshness_and_blockers(self):
        self.assertEqual(self.request("rollback"), "rolled_back")
        with self.assertRaises(ValueError):
            self.request("authorize")
        self.trial = f"{int(time.time()) + 1}-{'2' * 32}"
        for table, sql in (
            ("transport_router_task", "insert into transport_router_task values (?, 'task', 'stage', '0', 'queued', 0, 'null')"),
            ("router_core_task", "insert into router_core_task(request_id,router_id,action,state,expires) values ('job',?,'upgrade','unknown',0)"),
            ("router_core_campaign_member", "insert into router_core_campaign_member(campaign_id,router_id,name,position,wave,platform,state) values ('campaign',?,'name',0,0,'amd64','waiting')"),
        ):
            with hub.connect(self.database) as db:
                db.execute(sql, (ROUTER,))
            with self.assertRaises(ValueError):
                self.request("authorize")
            with hub.connect(self.database) as db:
                db.execute("delete from " + table)
        with patch.object(hub, "offline_port_idle", side_effect=[True, False]):
            with self.assertRaises(ValueError):
                self.request("authorize")
        self.assertEqual(self.request("authorize", use_worker=True), "authorized")
        with hub.connect(self.database) as db:
            db.execute("begin immediate")
            with self.assertRaisesRegex(ValueError, "Autonomous"):
                hub.queue_transport_task(db, ROUTER, "stage", "0", PRIMARY)
            self.assertIsNone(hub.claim_transport_task(db, ROUTER))
            with self.assertRaises((ValueError, OSError)):
                self.request("commit", use_worker=True)

    def test_commit_rechecks_hold_and_preserves_old_ports_on_failure(self):
        with patch.object(hub, "probe_transport_channels", return_value=None):
            self.assertEqual(self.request("authorize"), "authorized")
        data = {"id": ROUTER, "authorization": AUTHORIZATION, "trial": self.trial, "operation": "commit"}
        calls = []

        def hold_changed(ref):
            calls.append(ref)
            if len(calls) == 2:
                raise RuntimeError("HOLD changed during proof")
            return self.reserve

        with patch.object(hub, "probe_transport_channels", return_value=21):
            with self.assertRaisesRegex(RuntimeError, "HOLD changed"):
                with hub.offline_transport_db(self.database) as db:
                    hub.offline_transport_transaction(db, data, hold_changed)
        self.assertEqual(calls, [RESERVE, RESERVE])
        with hub.connect(self.database) as db:
            row = hub.get_active_router(db, ROUTER)
            self.assertEqual(json.loads(row["transport_active_ref"]), PRIMARY)
            self.assertEqual([row["transport_luci_port"], row["transport_ssh_port"]], self.primary)



def wait_for(predicate, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("Fixture did not become ready")


def free_ports(count):
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for channel in sockets:
            channel.bind(("127.0.0.1", 0))
        return [channel.getsockname()[1] for channel in sockets]


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)


class LuCI(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(1)
        if self.request.recv(1024).startswith(b"GET /cgi-bin/luci/ "):
            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nLuCI")


class SSH(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"SSH-2.0-OfflineTransportFixture\r\n")


def serve(resources, server):
    resources.enter_context(server)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    resources.callback(thread.join, 5)
    resources.callback(server.shutdown)
    return server.server_address[1]


@unittest.skipUnless(XRAY, "requires the reviewed Xray binary (RO_TEST_XRAY)")
class OfflineIntegrationTest(unittest.TestCase):
    def test_hub_outage_primary_loss_commit_retry_and_hub_return(self):
        with ExitStack() as resources:
            root = Path(resources.enter_context(tempfile.TemporaryDirectory()))
            database = root / "hub.db"
            resources.enter_context(patch.multiple(hub, DB_PATH=database, DOCKER_RUNTIME=True, STATE_DIR=root))
            resources.enter_context(patch.dict(os.environ, OWRT_REMOTE_XRAY_CONTROL_BACKEND="unified_adapter"))
            hosts = [serve(resources, socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler))
                     for handler in (LuCI, SSH)]
            certificate, key = root / "cert.pem", root / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-out", str(certificate), "-keyout", str(key)],
                           check=True, capture_output=True, timeout=10)
            version = subprocess.check_output([XRAY, "version"], text=True).splitlines()[0]
            self.assertTrue(version.startswith("Xray 26.10.21 "), version)

            def xray(config, name):
                path = root / (name + ".json")
                path.write_text(json.dumps(config))
                log = resources.enter_context((root / (name + ".log")).open("wb"))
                process = subprocess.Popen([XRAY, "run", "-config", str(path)], stdout=log, stderr=log,
                                           env={**os.environ, "SSL_CERT_FILE": str(certificate)})
                resources.callback(stop, process)
                return process

            profiles, portals, servers = [], {}, []
            for name, kind in (("primary", "wss"), ("reserve", "tcp-tls")):
                port, unused, luci, ssh = free_ports(4)
                profile = {"name": name, "transport": kind, "port": port, "server_name": "127.0.0.1",
                           "certificate_file": "/etc/router-orchestrator/tls/fullchain.pem",
                           "key_file": "/etc/router-orchestrator/tls/privkey.pem"}
                if kind == "wss":
                    profile["path"] = "/reverse/"
                server, client = build_probe(profile, ingress_port=unused, admin_port=luci, ssh_port=ssh,
                                             admin_target=hosts[0], ssh_target=hosts[1], core_version=version,
                                             proxy_protocol=False, probe_name=name)
                server["inbounds"][0]["streamSettings"]["tlsSettings"]["certificates"] = [
                    {"certificateFile": str(certificate), "keyFile": str(key)}]
                outbounds = [item for item in client["outbounds"] if item["protocol"] == "vless"]
                for outbound in outbounds:
                    outbound["settings"]["port"] = port
                ref = {"profile_id": name, "revision": 1,
                       "assignment_id": assignment_id({"clients": [item["settings"]["id"] for item in outbounds]})}
                portals[name] = [luci, ssh]
                profiles.append(dict(ref, transport=kind, outbounds=outbounds))
                servers.append(xray(server, name))
            refs = [{key: value for key, value in profile.items() if key in hub.TRANSPORT_TARGET_KEYS}
                    for profile in profiles]
            init_state(database, refs[0], portals["primary"])
            drop = {"commit": 1}
            actions = []
            lock = threading.Lock()

            def profile_ports(profile):
                if profile not in refs:
                    raise ValueError("Fixture assignment changed")
                return portals[profile["profile_id"]]

            def adapter(operation, **fields):
                if operation == "transport.offline":
                    with lock:
                        result = run(root, fields["payload"], profile_ports, os.getuid(), os.getgid())
                    state = fields["payload"]["operation"]
                    actions.append(state)
                    if drop.get(state, 0):
                        drop[state] -= 1
                        raise RuntimeError("Discarded the durable response")
                    return {"ok": True, **result}
                if operation == "transport.health_portals":
                    return {"ports": profile_ports(fields["profile"])}
                raise RuntimeError("Unexpected operation in fixture")

            resources.enter_context(patch.object(hub, "unified_xray_request", adapter))
            verifier = HTTPServer(("127.0.0.1", 0), service.Handler)
            verifier.verifier = service.Verifier()
            verifier_port = serve(resources, verifier)
            hub_port, = free_ports(1)

            fixture_data = root / "hub-fixture.json"
            fixture_data.write_text(json.dumps({"profiles": profiles, "portals": portals}))
            hub_code = """
from importlib import import_module
import json, sys
hub = import_module('owrt-remote-hub')
fixture = json.load(open(sys.argv[1]))
def adapter(op, **fields):
    if op == 'transport.router_profiles':
        return {'ok': True, 'profiles': fixture['profiles']}
    if op == 'transport.router_portals':
        return {'ports': fixture['portals'][fields['profile']['profile_id']]}
    if op == 'status':
        return {'maintenance_hold': False, 'ready': True}
    raise RuntimeError('Unexpected fixture operation')
hub.unified_xray_request = adapter
app = hub.App(hub.DB_PATH, 'session-fixture', 'agent-fixture', 'https://127.0.0.1')
with hub.make_http_server(app, '127.0.0.1', int(sys.argv[2])) as server:
    server.serve_forever()
"""

            @contextmanager
            def running_hub():
                with subprocess.Popen([sys.executable, "-c", hub_code, str(fixture_data), str(hub_port)],
                                      env={**os.environ, "OWRT_REMOTE_RUNTIME": "docker",
                                           "OWRT_REMOTE_STATE_DIR": str(root), "PYTHONPATH": str(ROOT / "vps")}) as process:
                    try:
                        def ready():
                            try:
                                with socket.create_connection(("127.0.0.1", hub_port), 0.1):
                                    return True
                            except OSError:
                                return False
                        wait_for(ready, 5)
                        yield
                    finally:
                        stop(process)

            class Ingress(BaseHTTPRequestHandler):
                def do_POST(self):
                    port = verifier_port if self.path == service.CHECK else hub_port
                    client = http.client.HTTPConnection("127.0.0.1", port, timeout=9)
                    try:
                        length = self.headers["Content-Length"]
                        client.request("POST", self.path, self.rfile.read(int(length)), {
                            "Authorization": self.headers["Authorization"], "Content-Type": "application/json",
                            "X-Forwarded-Proto": "https"})
                        with client.getresponse() as response:
                            body = response.read()
                            self.send_response(response.status)
                            self.send_header("Content-Length", str(len(body)))
                            self.end_headers()
                            self.wfile.write(body)
                    except OSError:
                        self.send_error(502)
                    finally:
                        client.close()

                def log_message(self, *_):
                    pass

            ingress = ThreadingHTTPServer(("127.0.0.1", 0), Ingress)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(certificate, key)
            ingress.socket = tls.wrap_socket(ingress.socket, server_side=True)
            url = f"https://127.0.0.1:{serve(resources, ingress)}"
            agent = (ROOT / "files/usr/sbin/owrt-remote").read_text().split('\ncmd="${1:-help}"', 1)[0]
            config = root / "router-running.json"
            client = None

            def stop_client():
                if client is not None:
                    stop(client)

            resources.callback(stop_client)

            class Supervisor(BaseHTTPRequestHandler):
                def do_POST(self):
                    nonlocal client
                    if self.path == "/stop":
                        stop_client()
                        client = None
                    elif self.path == "/start":
                        document = json.loads(config.read_text())
                        for outbound in document["outbounds"]:
                            stream = outbound.get("streamSettings", {})
                            if stream.get("security") == "tls":
                                stream["tlsSettings"]["useSystemCA"] = True  # Private fixture CA.
                        client = xray(document, "router-client")
                    else:
                        self.send_error(404)
                        return
                    self.send_response(204)
                    self.end_headers()

                def log_message(self, *_):
                    pass

            supervisor = serve(resources, ThreadingHTTPServer(("127.0.0.1", 0), Supervisor))
            (root / "state").mkdir()
            (root / "work").mkdir()
            (root / "state" / "policy.json").write_text(json.dumps(POLICY))
            parser = root / "jsonfilter.py"
            parser.write_text('''
import json, re, sys
args = sys.argv[1:]
try:
    data = json.load(open(args[1]) if args[0] == '-i' else sys.stdin)
    expression = args[-1][1:]
    for key in re.findall(r'\\.([\\w-]+)|\\[(\\d+)\\]|\\["([^"\\]]+)"\\]', expression):
        field = key[0] or key[2]
        data = data[field] if field else data[int(key[1])]
    print(data if isinstance(data, str) else json.dumps(data, separators=(',', ':')))
except (ValueError, TypeError, KeyError, IndexError):
    sys.exit(1)
''')
            fixture = r'''
transport_dir="$FIXTURE/state"
transport_work="$FIXTURE/work"
transport_stage_file="$transport_work/staged.json"
pilot_dir="$FIXTURE/pilot"
xray_bin_path() { printf '%s' "$XRAY"; }
xray_runtime_dir() { printf '%s' "$FIXTURE"; }
log() { printf '%s\n' "$*" >&2; }
jsonfilter() { "$PYTHON" "$FIXTURE/jsonfilter.py" "$@"; }
uci_get() {
    case "$1" in
        router_id) printf offline-fixture ;;
        hub_url) printf '%s' "$HUB_URL" ;;
        xray_config) printf '%s/router-running.json' "$FIXTURE" ;;
        admin_port) printf '%s' "$LUCI_PORT" ;;
        ssh_port) printf '%s' "$SSH_PORT" ;;
        enabled) printf 1 ;;
        *) printf '%s' "$2" ;;
    esac
}
transport_active_identity() { printf '%s' "$TOKEN"; }
core_pending() { return 1; }
ubus() { printf '{"owrt-remote":{"instances":{"heartbeat":{"running":true},"xray":{}}}}'; }
core_procd() {
    if [ "$1" = start ]; then transport_active_config >/dev/null || return 1; fi
    curl -fsS -X POST "http://127.0.0.1:$SUPERVISOR/$1" >/dev/null
}
xray_running() { [ -s "$FIXTURE/router-running.json" ]; }
'''

            def shell(command):
                script = root / "fixture-agent.sh"
                script.write_text(agent + fixture + command + "\n")
                result = subprocess.run(["sh", str(script)], text=True, capture_output=True,
                                        env={**os.environ, "FIXTURE": str(root), "XRAY": XRAY, "PYTHON": sys.executable,
                                             "TOKEN": TOKEN, "HUB_URL": url, "SUPERVISOR": str(supervisor),
                                             "LUCI_PORT": str(hosts[0]), "SSH_PORT": str(hosts[1]),
                                             "CURL_CA_BUNDLE": str(certificate)}, timeout=75)
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()

            with running_hub():
                shell('transport_request profiles >"$transport_work/assignments.json" && transport_cache_assignments && '
                      'transport_stage 0 && transport_store "$transport_stage_file" "$transport_dir/active.json" && '
                      'core_procd start')
                try:
                    wait_for(lambda: hub.probe_transport_channels(portals["primary"]) is not None, 10)
                except AssertionError:
                    self.fail("Xray did not open the primary channels\n" + "\n".join(
                        (root / (name + ".log")).read_text()[-2000:] for name in ("primary", "router-client")))
            stop(servers[0])
            self.assertIsNone(hub.probe_transport_channels(portals["primary"]))
            self.assertIsNone(hub.probe_transport_channels(portals["reserve"]))
            shell('! transport_request profiles && transport_manager tick')
            self.assertEqual(actions, ["authorize", "commit", "commit", "finish"])
            self.assertEqual(json.loads(shell('transport_ref "$transport_dir/active.json"')), refs[1])
            self.assertFalse((root / "state" / "offline-journal").exists())
            self.assertIsNotNone(hub.probe_transport_channels(portals["reserve"]))
            with running_hub():
                data = json.loads(shell("echo '{\"id\":\"offline-fixture\"}' >\"$transport_work/heartbeat.json\"\n"
                                        'post_json "$HUB_URL/api/heartbeat" "$TOKEN" "$transport_work/heartbeat.json" >/dev/null && '
                                        'transport_request probe "$(transport_ref "$transport_dir/active.json")"'))
                self.assertTrue(data["ok"])
                with hub.connect(database) as db:
                    router = hub.get_active_router(db, ROUTER)
                    self.assertEqual(json.loads(router["transport_active_ref"]), refs[1])
                    self.assertEqual([hub.router_channel_port(router), hub.router_channel_port(router, ssh=True)],
                                     portals["reserve"])
                    self.assertFalse(hub.offline_transport_busy(db))
