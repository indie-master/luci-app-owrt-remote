"""Private TLS HUB and Xray listeners for the network-isolated mobile test."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import sqlite3
import subprocess
import sys
import threading
import time

sys.path.insert(0, "/src/docker/hub")
sys.path.insert(0, "/src/vps")
import belt_fleet_update as fleet
import belt_mobile
import belt_release
import belt_token_bridge as bridge

FX = Path("/lab")
STATE = Path(os.environ["OWRT_REMOTE_STATE_DIR"])
URL = "https://127.0.0.1:18446"


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    obj = importlib.util.module_from_spec(spec)
    sys.modules[name] = obj
    spec.loader.exec_module(obj)
    return obj


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()


def main():
    hub = load("mobile_test_hub", "/src/vps/owrt-remote-hub.py")
    old = load("mobile_legacy_hub", FX / "legacy.py")
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Luci(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"mobile reverse LuCI fixture")

    migration = os.environ.get("BELT_LAB_MIGRATION") == "1"
    channels = threading.Event()
    channel_lock = threading.Lock()
    def start_channels():
        with channel_lock:
            if channels.is_set():
                return
            serve(ThreadingHTTPServer(("127.0.0.1", 18081), Luci))
            channels.set()
    if not migration:
        start_channels()
    test_pin = belt_release.fingerprint(STATE / "belt-agent-public-key.pem")
    belt_mobile.KEY_FINGERPRINT = test_pin
    fleet.verify = lambda *a, **k: belt_release.verify(*a, expected_key=test_pin, **k)
    app = hub.App(STATE / "hub.db", "isolated-session", "", URL)
    app.belt_legacy_token = secrets.token_hex(32)
    with app.conn() as db:
        if not migration:
            app.agent_token = bridge.initialize(db, STATE, app.belt_legacy_token)
        db.commit()
        hub.upsert_router(db, dict(id="lab", name="lab", entry_port=18080, ssh_entry_port=19080,
                                   vps_host="127.0.0.1", admin_host="127.0.0.1", admin_port=18081,
                                   ssh_host="127.0.0.1", ssh_port=19081, vps_transport="ws", vless_port=18446,
                                   transport_security="tls"))
        db.execute("update routers set heartbeat_requires_identity=1, vps_transport='ws', transport_security='tls',vless_port=18446 where id='lab'")
        if migration:
            db.execute("update routers set heartbeat_requires_identity=0 where id='lab'")
            db.commit()
            app.agent_token = bridge.initialize(db, STATE, app.belt_legacy_token)
        row = dict(hub.get_active_router(db, "lab"))
    config = old.make_server_xray_config([row], listen_host="127.0.0.1", listen_port=18443)
    wss, = [v for v in config["inbounds"] if v["tag"] == "owrt-remote-wss"]
    wss["port"] = 18444
    (STATE / "xray.json").write_text(json.dumps(config))
    proc = subprocess.Popen([FX / "xray", "run", "-config", STATE / "xray.json"])
    def current(operation):
        assert operation == "xray.current" and proc.poll() is None
        return {"config": config}
    import belt_runtime
    belt_mobile.adapter = belt_runtime.adapter = current
    class Handler(hub.Handler):
        def do_POST(self):
            if migration and self.path == "/api/belt-mobile/probe":
                start_channels()
            super().do_POST()

        def do_GET(self):
            if self.path != "/owrt-ws/":
                return super().do_GET()
            with socket.create_connection(("127.0.0.1", 18444)) as backend:
                backend.sendall((self.requestline + "\r\n").encode() + self.headers.as_bytes().replace(b"\n", b"\r\n"))
                while True:
                    readable, _, _ = select.select([self.connection, backend], [], [], 5)
                    for sock in readable:
                        data = sock.recv(65536)
                        if not data:
                            return
                        (backend if sock is self.connection else self.connection).sendall(data)

    server = hub.HubHTTPServer(("127.0.0.1", 18446), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(FX / "cert.pem", FX / "tls.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.app = app
    serve(server)
    # Use the same Owner-authorized creation method; request transport, stage,
    # heartbeat, logs and trial proofs take the real HTTPS routes thereafter.
    mode = "migration" if migration else "fresh"
    with app.conn() as db:
        if os.environ.get("BELT_LAB_RECOVERY") == "1":
            mode = "recovery"
            bridge.confirm(db, row)
        code = belt_mobile.issue(db, row, mode, fleet.offer(STATE))
    if migration:
        payload = hub.build_openwrt_config_payload(row, URL, legacy_profile=belt_runtime.export_profile(config, row, URL))
        settings = {k: payload[k] for k in ("vps_host", "vps_host_mode", "vps_port", "vps_transport", "vps_sni", "vps_ws_path",
                     "vless_uuid", "ssh_vless_uuid", "reverse_tag", "ssh_reverse_tag", "ssh_host", "ssh_port", "admin_host", "admin_port")}
        settings.update(hub_url=URL, hub_token=bridge.scoped(row, app.agent_token) if mode == "recovery" else app.belt_legacy_token, router_id="lab", enabled="1", xray_bin="/tmp/owrt-xray/xray")
        Path("/tmp/legacy-uci").write_text("config remote 'main'\n" + "".join(f" option {k} '{v}'\n" for k,v in settings.items()))
    (Path("/tmp") / "invitation").write_text(code)
    (Path("/tmp") / "command").write_text(belt_mobile.command(STATE, URL, mode, belt_mobile.secret_hash(code)[:16]))
    while proc.poll() is None:
        time.sleep(2)
    raise RuntimeError("fixture Xray server exited")


if __name__ == "__main__":
    if sys.argv[1:2] == ["offline"]:
        assert not fleet.reverse_ready({"entry_port": 18080, "ssh_entry_port": 19080})
    elif sys.argv[1:2] == ["proof"]:
        with sqlite3.connect(STATE / "hub.db") as db:
            db.row_factory = sqlite3.Row
            row = db.execute("select * from routers where id='lab'").fetchone()
            status = json.loads(row["status_json"])
            assert row["last_seen"] > int(sys.argv[2]) and (status.get("belt_applied_profile") or {}).get("sha256")
            history = db.execute("select content from router_logs where router_id='lab'").fetchone()[0]
            text = history.decode("utf-8") if isinstance(history, bytes) else history
            assert "загрузочная копия Xray и оба канала" in text and sys.argv[3] in text
            assert fleet.reverse_ready(row)
            record = db.execute("select host_keys from belt_mobile_enroll where router='lab' and phase='complete'").fetchone()
            keys = fleet.enrollment_keys(json.loads(record[0]))
            assert fleet.enrolled_ssh_ready(row, STATE, keys)
            pin = STATE / "lab-reverse-known"
            pin.write_text("".join(f"[127.0.0.1]:19080 {public}\n" for public in keys))
            subprocess.run(["ssh","-F","/dev/null","-o","StrictHostKeyChecking=yes","-o","GlobalKnownHostsFile=/dev/null",
                            "-o","UserKnownHostsFile=" + str(pin), "-o","BatchMode=yes","-o","ConnectTimeout=3",
                            "-o","IdentitiesOnly=yes","-i","/lab/client","-p","19080","root@127.0.0.1",
                            "test -x /usr/sbin/owrt-remote"], check=True, timeout=7)
    else:
        main()
