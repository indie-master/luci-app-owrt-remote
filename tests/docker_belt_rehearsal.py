"""Exercise a Router Orchestrator-source to v126 HUB replacement on synthetic state and real Xray."""
from contextlib import ExitStack, closing
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
import re
from pathlib import Path
import socket
import ssl
import select
import socketserver
import sqlite3
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request


STATE = Path(os.environ["OWRT_REMOTE_STATE_DIR"])
HUB = Path("/opt/owrt-remote/owrt-remote-hub.py")
BELT = Path("/fixture/belt.py")
BRIDGE = Path("/fixture/bridge.py")
XRAY = Path("/fixture/xray")
LEGACY_XRAY = Path("/fixture/xray-legacy")
ARCHIVE = b"Belonging to Router Orchestrator: <archived log>\n"
PASSWORD = "fixture-owner-password"
ENV = dict(os.environ, OWRT_REMOTE_XRAY_CONTROL_BACKEND="host_adapter",
           OWRT_REMOTE_BELT_BRIDGE="1",
           OWRT_REMOTE_HOST_ADAPTER_SOCKET="/tmp/v126-adapter.sock",
           OWRT_REMOTE_PUBLIC_URL="https://belt.example.test")
OPERATIONS = []


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(path, payload=None, *, cookie="", bearer="", status=200, csrf=""):
    headers = {"User-Agent": "Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 Version/26.0 Mobile Safari/604.1"}
    if cookie:
        headers["Cookie"] = "owrt_remote_session=" + cookie + "; owrt_remote_ios_app=standalone"
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
        # Router Orchestrator's loopback backend receives this from the TLS-terminating nginx.
        headers["X-Forwarded-Proto"] = "https"
    if csrf:
        headers["X-Xray-Control-CSRF"] = csrf
    if payload is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{HUB_PORT}" + path, headers=headers,
                                 data=json.dumps(payload).encode() if payload is not None else None)
    try:
        response = urllib.request.urlopen(req, timeout=30 if "/belt-xray/" in path else 3)
    except urllib.error.HTTPError as error:
        response = error
    with closing(response):
        body = response.read()
        if response.code != status:
            raise AssertionError(f"{path}: expected HTTP {status}, got {response.code}")
        return body


def await_test(check, retries=80):
    error = None
    for _ in range(retries):
        try:
            if check():
                return
        except (OSError, ValueError, AssertionError) as exc:
            error = exc
        time.sleep(0.25)
    raise AssertionError(f"Fixture readiness failed: {error}")


def process(stack, label, *argv):
    logs = open(Path("/tmp/owrt-fixture") / (label + ".log"), "w+")
    stack.callback(logs.close)
    proc = subprocess.Popen(argv, env=ENV, stdout=logs, stderr=logs)

    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        elif proc.returncode:
            logs.seek(0)
            print(f"{label} exited with {proc.returncode}: {logs.read()[-2500:]}", file=sys.stderr)

    stack.callback(stop)
    return proc


def server(stack, instance):
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    stack.callback(instance.server_close)
    stack.callback(instance.shutdown)
    return instance


class LuCI(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'<html><script src="/luci-static/test.js"></script>OWRT reverse LuCI fixture</html>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "sysauth=fixture; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class SSHBanner(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"SSH-2.0-reverse-fixture\r\n")
        for data in iter(lambda: self.request.recv(1024), b""):
            self.request.sendall(data)


def write(path, value):
    path.write_text(json.dumps(value))
    return path


def config(stack, belt, rows, directory):
    base = belt.make_server_xray_config(rows, listen_host="127.0.0.1", listen_port=TCP_PORT)
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=belt.example.test", "-addext", "subjectAltName=DNS:belt.example.test",
                    "-keyout", key, "-out", cert], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wss = next(item for item in base["inbounds"] if item["tag"] == "owrt-remote-wss")
    wss["port"] = 18444
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    class TLSEdge(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with context.wrap_socket(self.request, server_side=True) as front, socket.create_connection(("127.0.0.1", 18444)) as back:
                    while True:
                        readable, _, _ = select.select([front, back], [], [], 5)
                        for source in readable:
                            data = source.recv(65536)
                            if not data:
                                return
                            (back if source is front else front).sendall(data)
            except OSError:
                return

    server(stack, socketserver.ThreadingTCPServer(("127.0.0.1", WSS_PORT), TLSEdge))
    path = write(directory / "server.json", base)
    children = [process(stack, "xray-server", XRAY, "run", "-config", path)]
    for row in rows:
        client = belt.make_router_xray_config(row)
        for out in client["outbounds"]:
            stream = out.get("streamSettings", {})
            if stream.get("security") == "tls":
                stream["tlsSettings"].update(
                    serverName="belt.example.test",
                    certificates=[{"certificateFile": str(cert), "usage": "verify"}],
                )
        client_path = write(directory / (row["id"] + ".json"), client)
        binary = LEGACY_XRAY if row["vps_transport"] == "tcp" else XRAY
        children.append(process(stack, row["id"], binary, "run", "-config", client_path))
    return base, path, children


def direct_reverse(row):
    with socket.create_connection(("127.0.0.1", row["ssh_entry_port"]), timeout=2) as channel:
        with channel.makefile("rb") as stream:
            assert stream.readline(256).startswith(b"SSH-2.0-reverse-fixture")
    with urllib.request.urlopen(f"http://127.0.0.1:{row['entry_port']}/cgi-bin/luci", timeout=2) as response:
        return b"OWRT reverse LuCI fixture" in response.read()


def health(source):
    raw = request("/health?panel-update=1")
    return json.loads(raw)["revision"] == hashlib.sha256(source.read_bytes()).hexdigest()


def app_process(stack, label, source):
    return process(stack, label, sys.executable, source, "serve", "--host", "127.0.0.1", "--port", str(HUB_PORT))


def archive_backup(directory, expected_log):
    archive = directory / "state.tar.gz"
    with tarfile.open(archive, "x:gz") as checkpoint:
        checkpoint.add(STATE, arcname="state")
    restored = directory / "restored"
    with tarfile.open(archive, "r:gz") as checkpoint:
        checkpoint.extractall(restored, filter="data")
    restored = restored / "state"
    before = {item.relative_to(STATE): hashlib.sha256(item.read_bytes()).digest()
              for item in STATE.rglob("*") if item.is_file()}
    after = {item.relative_to(restored): hashlib.sha256(item.read_bytes()).digest()
             for item in restored.rglob("*") if item.is_file()}
    assert before == after
    with closing(sqlite3.connect(restored / "hub.db")) as db:
        assert db.execute("pragma integrity_check").fetchone() == ("ok",)
        assert db.execute("select content from router_logs where router_id='wss'").fetchone() == (expected_log,)
    return archive


def main():
    directory = Path("/tmp/owrt-fixture")
    directory.mkdir(mode=0o700)
    sys.path.insert(0, str(HUB.parent))
    belt = load("belt_reference", BELT)
    hub = load("v126_docker", HUB)
    adapter_source = load("belt_adapter_reference", Path("/fixture/host_adapter.py"))
    belt.save_auth("fixture-owner", PASSWORD)
    auth = belt.load_auth()
    auth["delegated_users"] = [{"username": "fixture-delegate", "enabled": True,
                                "password": belt.password_digest(PASSWORD)}]
    belt.save_auth_state(auth)
    credentials = belt.agent_token()
    cookie = belt.make_hub_session("fixture-owner", "127.0.0.1", "")[0]
    delegated = belt.make_hub_session("fixture-delegate", "127.0.0.1", "")[0]
    with ExitStack() as resources:
        luci = server(resources, ThreadingHTTPServer(("127.0.0.1", 0), LuCI))
        ssh = server(resources, socketserver.ThreadingTCPServer(("127.0.0.1", 0), SSHBanner))
        with belt.connect() as db:
            belt.init_db(db)
            rows = []
            for name, kind, ingress in (("wss", "ws", WSS_PORT), ("tcp", "tcp", TCP_PORT)):
                row = belt.upsert_router(db, {
                    "id": name, "name": name, "vps_host": "127.0.0.1", "vps_transport": kind, "vless_port": ingress,
                    "entry_port": port(), "ssh_entry_port": port(),
                    "admin_port": luci.server_port, "ssh_port": ssh.server_address[1],
                    "reverse_tag": "reverse-in", "ssh_reverse_tag": "reverse-in-ssh",
                    "vps_allow_legacy": int(kind == "ws"),
                })
                if kind == "ws":
                    db.execute("update routers set vps_allow_legacy=1 where id=?", (name,))
                    row = belt.get_router(db, name)
                rows.append(dict(row))
            offline = dict(belt.upsert_router(db, {"id": "offline", "name": "offline", "vps_transport": "tcp"}))
            db.execute("insert into router_logs(router_id,content) values (?,?)", ("wss", ARCHIVE))
        (STATE / "unknown-archive").mkdir()
        (STATE / "unknown-archive" / "old.log").write_bytes(ARCHIVE)
        (STATE / ".xray-maintenance-hold").touch()
        _, config_path, children = config(resources, belt, rows, directory)
        before_xray = config_path.read_bytes()
        for row in rows:
            await_test(lambda: direct_reverse(row))
        sessions = []
        for row in rows:
            channel = resources.enter_context(socket.create_connection(("127.0.0.1", row["ssh_entry_port"]), timeout=5))
            stream = resources.enter_context(channel.makefile("rb"))
            assert stream.readline(256).startswith(b"SSH-2.0-reverse-fixture")
            sessions.append((channel, stream))

        adapter_source.CONFIG = config_path
        adapter_source.HOLD = STATE / ".xray-maintenance-hold"
        adapter_source.LIFECYCLE_LOCK = directory / "xray.lock"
        used_port = None
        fail_candidate = False

        def fixture_docker(*args, timeout):
            assert args == ("exec", adapter_source.XRAY_CONTAINER, "xray", "version")
            return subprocess.run([XRAY, "version"], capture_output=True, text=True, timeout=timeout)

        def fixture_restart(*, recovering=False):
            if fail_candidate and not recovering:
                return subprocess.CompletedProcess(args=[], returncode=1)
            children[0].terminate()
            children[0].wait(timeout=5)
            children[0] = process(resources, "xray-server-restarted", XRAY, "run", "-config", config_path)
            return subprocess.CompletedProcess(args=[], returncode=0)

        def fixture_wait_xray():
            await_test(lambda: all(direct_reverse(row) for row in rows))
            return True

        adapter_source._container_state = lambda: children[0].poll() is None
        adapter_source.active_xray = lambda: children[0].poll() is None
        adapter_source.docker = fixture_docker
        adapter_source.restart_docker_xray = fixture_restart
        adapter_source.wait_xray = fixture_wait_xray
        adapter_source.validate_candidate_with_container = lambda path: subprocess.run(
            [XRAY, "run", "-test", "-config", path], capture_output=True, check=True, timeout=10)
        adapter_source.SERVICE = adapter_source.XRAY_CONTAINER

        class Adapter(adapter_source.Adapter):
            def handle(self, request):
                OPERATIONS.append(request.get("op"))
                response = super().handle(request)
                if request.get("op") == "xray.current" and used_port is not None:
                    response["config"]["inbounds"].append({"tag": "existing-listener", "port": used_port})
                return response

        adapter = Adapter(uid=os.getuid(), allow_restart=True, allow_apply=True)

        class AdapterHandler(socketserver.BaseRequestHandler):
            def handle(self):
                adapter.serve_peer(self.request)

        server(resources, socketserver.UnixStreamServer(ENV["OWRT_REMOTE_HOST_ADAPTER_SOCKET"], AdapterHandler))
        with ExitStack() as old:
            app_process(old, "old-hub", BELT)
            await_test(lambda: health(BELT))
            for row in rows:
                assert json.loads(request("/api/heartbeat", {"id": row["id"], "name": row["name"],
                                                            "ssh_port": row["ssh_port"]}, bearer=credentials))["ok"]
                assert direct_reverse(row)
        with closing(sqlite3.connect(STATE / "hub.db")) as db:
            expected_log, = db.execute("select content from router_logs where router_id='wss'").fetchone()
        assert expected_log.startswith(ARCHIVE)
        archive = archive_backup(directory, expected_log)
        with ExitStack() as candidate:
            app_process(candidate, "candidate-hub", HUB)
            await_test(lambda: health(HUB))
            for channel, stream in sessions:
                channel.sendall(b"same connection across HUB upgrade\n")
                assert stream.readline(256) == b"same connection across HUB upgrade\n"
            assert hub.HUB_LOADED_VERSION == "v126" and hub.HUB_LOADED_RELEASE == 10
            assert hub.verify_password_login("fixture-owner", PASSWORD)[0]
            assert b"Global Logs" in request("/", cookie=cookie)
            terminal = request("/vps-terminal/", cookie=cookie)
            assert b"sudo docker logs" in terminal and b"systemctl" not in terminal
            request("/api/ssh/__vps__/session", cookie=delegated, status=403)
            request("/api/ssh/__vps__/session", status=403)
            handler = hub.Handler.__new__(hub.Handler)
            assert handler.vps_shell_args()[1][-1] == "roterm@127.0.0.1"
            env = dict(os.environ)
            assert handler.prepare_ssh_askpass(env, PASSWORD) is None
            assert subprocess.check_output([env["SSH_ASKPASS"]], text=True, env=env).strip() == PASSWORD
            exported_profiles = {}
            for row in rows:
                legacy_reply = json.loads(request("/api/heartbeat", {"id": row["id"]}, bearer=credentials))
                assert legacy_reply["ok"] and not legacy_reply["heartbeat_ignored"] and not legacy_reply["xray_command"]
                token = hub.router_agent_token(row)
                reply = json.loads(request("/api/heartbeat", {"id": row["id"], "xray": "running",
                                                               "event": "wan-reconnect"}, bearer=token))
                assert reply["ok"] and not reply["hub_update"] and not reply["heartbeat_ignored"]
                request("/api/heartbeat", {"id": row["id"]}, bearer=credentials, status=401)
                other = "tcp" if row["id"] == "wss" else "wss"
                request("/api/heartbeat", {"id": other}, bearer=token, status=401)
                assert direct_reverse(row)
                assert b"OWRT reverse LuCI fixture" in request("/access/" + row["id"] + "/", cookie=cookie)
                assert json.loads(request("/api/ssh/" + row["id"] + "/check", cookie=cookie))["tcp_ok"]
                uci = request("/router/" + row["id"] + "/config", cookie=cookie)
                assert ("vps_transport='" + row["vps_transport"] + "'").encode() in uci
                assert b"transport_security=" not in uci
                exported = json.loads(request("/router/" + row["id"] + "/xray-client.json", cookie=cookie))
                outbound = next(entry for entry in exported["outbounds"] if entry["tag"] == "vps-interconn")
                assert outbound["settings"]["reverse"]["tag"] == "reverse-in"
                assert outbound["settings"]["port"] == row["vless_port"]
                assert outbound["streamSettings"]["security"] == ("tls" if row["vps_transport"] == "ws" else "none")
                assert f"ssh_port='{row['ssh_port']}'".encode() in uci
                assert next(entry for entry in exported['outbounds'] if entry['tag'] == 'router-ssh')[
                    'settings']['redirect'] == f"127.0.0.1:{row['ssh_port']}"
                if row["vps_transport"] == "ws":
                    for entry in exported["outbounds"]:
                        if entry.get("protocol") == "vless":
                            transport = entry["streamSettings"]
                            assert transport["tlsSettings"]["serverName"] == "belt.example.test"
                            assert transport["tlsSettings"]["allowInsecure"] is False
                            assert transport["wsSettings"] == {"path": "/owrt-ws/", "host": "belt.example.test"}
                            transport["tlsSettings"]["certificates"] = [
                                {"certificateFile": str(directory / "cert.pem"), "usage": "verify"}]
                exported_profiles[row['id']] = write(directory / ("exported-" + row['id'] + ".json"), exported)
            reply = json.loads(request("/api/heartbeat", {"id": offline["id"]}, bearer=credentials))
            assert reply["router"]["online"] and not reply["heartbeat_ignored"]
            assert request("/api/router/wss/logs/download", cookie=cookie) == expected_log
            assert b"&lt;archived log&gt;" in request("/router/wss/logs", cookie=cookie)
            request("/api/router/wss/logs/download", status=401)
            request("/api/router/wss/logs/clear", {}, cookie=cookie, status=404)
            OPERATIONS.clear()
            status = request("/api/router/wss/belt-xray", cookie=cookie)
            mapping = json.loads(status)
            assert mapping["active"] and mapping["hold"] and mapping["version"] == "26.10.21"
            assert mapping["container_running"] is True
            assert mapping["assigned"]["transport"] == "ws"
            assert mapping["server"]["ssh_reverse_port"] == rows[0]["ssh_entry_port"]
            assert set(mapping["server"]["allowed_transports"]) == {"tcp", "ws"}
            assert mapping["server"]["channels"]["luci"]["server_reverse_tag"] == "reverse-wss"
            assert mapping["server"]["channels"]["ssh"]["server_reverse_tag"] == "reverse-wss-ssh"
            assert mapping["server"]["listener_port"] == 18444
            assert f":{WSS_PORT}/owrt-ws/" in mapping["public_profile"]
            assert rows[0]["vless_uuid"].encode() not in status
            assert OPERATIONS == ["health", "xray.status", "xray.current"]
            OPERATIONS.clear()
            answer = json.loads(request("/api/xray/reload", {}, cookie=cookie))
            assert answer["ok"] and OPERATIONS == ["xray.current"]
            request("/api/xray/restart", {"confirm": True}, cookie=cookie, status=409)
            assert OPERATIONS == ["xray.current"]
            OPERATIONS.clear()
            fields = {"id": "test", "entry_port": 18140, "ssh_entry_port": 19140, "reverse_tag": "reverse-test"}
            assert json.loads(request("/api/router", fields, cookie=cookie))["ok"]
            request("/router/test/config", cookie=cookie, status=409)
            OPERATIONS.clear()
            assert json.loads(request("/api/xray/reload", {}, cookie=cookie))["ok"]
            assert OPERATIONS == ["xray.current"]
            OPERATIONS.clear()
            request("/api/heartbeat", {"id": "test"}, bearer=credentials, status=401)
            used_port = "19139-19141"
            refusal = json.loads(request("/api/router/test/delete", {}, cookie=cookie, status=409))
            assert "reverse-портов" in refusal["error"]
            with closing(sqlite3.connect(STATE / "hub.db")) as db:
                assert db.execute("select deleted_at from routers where id='test'").fetchone() == (0,)
                db.execute("insert into router_logs(router_id) values ('test')")
                db.commit()
            used_port = None
            assert json.loads(request("/api/router/test/delete", {}, cookie=cookie))["deleted"]
            assert OPERATIONS == ["xray.current", "xray.current"]
            with closing(sqlite3.connect(STATE / "hub.db")) as db:
                assert db.execute("select entry_port,ssh_entry_port,deleted_at>0 from routers where id='test'").fetchone() == (0, 0, 1)
                assert not db.execute("select 1 from router_logs where router_id='test'").fetchone()
                assert not db.execute("select 1 from belt_agent_token_migration where id='test'").fetchone()
            assert all(direct_reverse(row) for row in rows)
            with socket.socket(socket.AF_UNIX) as probe:
                probe.connect(ENV["OWRT_REMOTE_HOST_ADAPTER_SOCKET"])
                probe.sendall(b'{"op":"xray.restart"}\n')
                with probe.makefile("rb") as stream:
                    refusal = json.loads(stream.readline())
            assert not refusal["ok"] and "hold" in refusal["error"]
            assert (STATE / "unknown-archive" / "old.log").read_bytes() == ARCHIVE
        # The previous source boots on the latest state. A backup restore is
        # separately checked above, with no overwrite of candidate writes.
        with ExitStack() as previous:
            app_process(previous, "rollback-hub", BRIDGE)
            await_test(lambda: health(BRIDGE))
            for channel, stream in sessions:
                channel.sendall(b"same connection across HUB rollback\n")
                assert stream.readline(256) == b"same connection across HUB rollback\n"
            for row in rows:
                assert direct_reverse(row)
                assert json.loads(request("/api/heartbeat", {"id": row["id"]}, bearer=hub.router_agent_token(row)))["ok"]
                request("/api/heartbeat", {"id": row["id"]}, bearer=credentials, status=401)
            assert json.loads(request("/api/heartbeat", {"id": offline["id"]}, bearer=credentials))["ok"]
            assert hub.verify_password_login("fixture-owner", PASSWORD)[0]
        with closing(sqlite3.connect(STATE / "hub.db")) as db:
            assert db.execute("pragma integrity_check").fetchone() == ("ok",)
            assert db.execute("select content from router_logs where router_id='wss'").fetchone()[0].startswith(expected_log)
            for row in rows:
                keys = ("vless_uuid", "ssh_vless_uuid", "entry_port", "ssh_entry_port", "vps_transport")
                query = f"select {','.join(keys)} from routers where id=?"
                assert db.execute(query, (row["id"],)).fetchone() == tuple(row[k] for k in keys)
        assert archive.exists() and config_path.read_bytes() == before_xray
        for index, row in enumerate(rows, start=1):
            children[index].terminate()
            children[index].wait(timeout=5)
            binary = XRAY if row['vps_transport'] == 'ws' else LEGACY_XRAY
            children[index] = process(resources, "exported-" + row['id'], binary, "run", "-config",
                                      exported_profiles[row['id']])
            await_test(lambda: direct_reverse(row))
        print("Exported TCP and WSS JSON: configured LuCI and SSH ports PASS", flush=True)
        with ExitStack() as restored:
            app_process(restored, "restart-test-hub", HUB)
            await_test(lambda: health(HUB))
            pending = {"id": "pending-restart", "entry_port": port(), "ssh_entry_port": port(),
                       "admin_port": luci.server_port, "ssh_port": ssh.server_address[1]}
            assert json.loads(request("/api/router", pending, cookie=cookie))["ok"]
            card = request("/router/pending-restart/belt-xray", cookie=cookie)
            csrf = re.search(rb'csrf = "([^"]+)"', card)[1].decode()
            enroll = "/api/router/pending-restart/belt-xray/"
            preview = json.loads(request(enroll + "preview", {}, cookie=cookie, csrf=csrf))
            assert preview["validated"] and config_path.read_bytes() == before_xray
            request(enroll + "apply", {"confirm": True}, cookie=cookie, csrf=csrf, status=409)
            request("/api/xray/restart", {"confirm": True}, cookie=cookie, status=409)
            fixture_hold = adapter_source.HOLD.with_suffix(".fixture")
            adapter_source.HOLD.rename(fixture_hold)
            try:
                request("/api/xray/restart", {"confirm": True}, cookie=delegated, status=403)
                request("/api/xray/restart", {}, cookie=cookie, status=400)
                pid = children[0].pid
                assert json.loads(request("/api/xray/restart", {"confirm": True}, cookie=cookie))["ok"]
                assert children[0].pid != pid and config_path.read_bytes() == before_xray
                assert all(direct_reverse(row) for row in rows)
                adapter.last_restart = 0  # Isolated fixture separates the two maintenance operations.
                approval = {"confirm": True, "sha256": preview["sha256"],
                            "candidate_sha256": preview["candidate_sha256"]}
                fail_candidate = True
                refusal = json.loads(request(enroll + "apply", approval, cookie=cookie, csrf=csrf, status=409))
                assert "original config restored" in refusal["error"]
                assert config_path.read_bytes() == before_xray and all(direct_reverse(row) for row in rows)
                fail_candidate = False
                assert json.loads(request(enroll + "apply", approval, cookie=cookie, csrf=csrf))["ok"]
                with closing(sqlite3.connect(STATE / "hub.db")) as db:
                    db.row_factory = sqlite3.Row
                    enrolled = dict(db.execute("select * from routers where id=?", (pending["id"],)).fetchone())
                assert enrolled["vps_transport"] == "ws" and enrolled["transport_security"] == "tls"
                assert enrolled["vless_uuid"] != enrolled["ssh_vless_uuid"]
                request("/api/heartbeat", {"id": enrolled["id"]}, bearer=credentials, status=401)
                token = hub.router_agent_token(enrolled)
                assert not json.loads(request("/api/heartbeat", {
                    "id": enrolled["id"], "agent_identity": hub.router_agent_identity(enrolled),
                }, bearer=token))["heartbeat_ignored"]
                # DNS is external in production. Keep the fixture TLS name
                # while routing the connection through the local TLS edge.
                new_file = json.loads(request("/router/pending-restart/xray-client.json", cookie=cookie))
                for outbound in new_file["outbounds"]:
                    if outbound["protocol"] == "vless":
                        outbound["settings"]["address"] = "127.0.0.1"
                        outbound["streamSettings"]["tlsSettings"]["certificates"] = [
                            {"certificateFile": str(directory / "cert.pem"), "usage": "verify"}]
                process(restored, "new-wss-client", XRAY, "run", "-config", write(directory / "enrolled.json", new_file))
                await_test(lambda: direct_reverse(enrolled))
                assert all(direct_reverse(row) for row in rows)
                print("Owner preview and apply, HOLD rejection, scoped WSS registration: PASS", flush=True)
            finally:
                fixture_hold.rename(adapter_source.HOLD)
        assert all(child.poll() is None for child in children)
    print("Router Orchestrator to v126: backup, auth, scoped heartbeat, WSS/TCP reverse, adapter/version, restart recovery, HOLD and rollback PASS")


if __name__ == "__main__":
    HUB_PORT, TCP_PORT, WSS_PORT = (port() for _ in range(3))
    ENV["OWRT_REMOTE_PUBLIC_URL"] = f"https://belt.example.test:{WSS_PORT}"
    main()
