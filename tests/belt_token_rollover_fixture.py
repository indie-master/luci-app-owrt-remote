"""Loopback-only checks using the original Router Orchestrator agent and OpenWrt UCI CLI."""
from base64 import b64encode
import hashlib
import importlib.util
import json
import os
import pty
import select
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import time
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from belt_token_bridge import inventory, scoped

STATE = Path("/var/lib/owrt-remote")
DB = STATE / "hub.db"
CONFIG = Path("/etc/config/owrtremote")
FIXTURE = Path("/fixture")
HTTPS = "https://127.0.0.1:18443"
HTTP = "http://127.0.0.1:18088"
CA = ssl.create_default_context(cafile=str(FIXTURE / "cert.pem"))
SHARED = "fixture_shared_agent_token_only"
IDS = ("belt-tcp", "belt-wss")
HOLD = b"fixture-maintenance-hold\n"
SETTINGS = ("vless_uuid", "ssh_vless_uuid", "entry_port", "ssh_entry_port",
            "vless_port", "vps_transport", "reverse_tag", "ssh_reverse_tag")
ARCHIVE = b"archive before bridge\n"
NEW = "new-v126"
SSH_PASSWORD = b"fixture-openwrt-password"
ENV = dict(os.environ, PATH="/fixture/bin:" + os.environ["PATH"],
           CURL_CA_BUNDLE=str(FIXTURE / "cert.pem"), OWRT_REMOTE_WAN_HELPER="/fixture/wan.sh")


def lookup(sql, params=()):
    with sqlite3.connect(DB) as conn:
        conn.row_factory = sqlite3.Row
        return conn.execute(sql, params).fetchall()


def router(identifier):
    return lookup("select * from routers where id=?", (identifier,))[0]


def credential(identifier):
    return scoped(router(identifier), (STATE / "agent-credentials-v2.key").read_text().strip())


def roster():
    with sqlite3.connect(DB) as conn:
        conn.row_factory = sqlite3.Row
        return {row["id"]: row for row in inventory(conn)}


def identity_snapshot():
    return [[identifier, *[router(identifier)[key] for key in SETTINGS]] for identifier in IDS]


def request(path, data=None, token=None, url=HTTPS):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = json.dumps(data).encode() if data is not None else None
    try:
        with urlopen(Request(url + path, data=data, headers=headers), context=CA, timeout=3) as response:
            return response.status, response.read()
    except HTTPError as error:
        return error.code, error.read()


def health():
    deadline = time.monotonic() + 75
    failure = None
    while time.monotonic() < deadline:
        try:
            failure = request("/health")[0]
            if failure == 200:
                return
        except (URLError, OSError) as error:
            failure = error
        time.sleep(0.25)
    raise RuntimeError(f"HUB HTTPS did not become ready: {failure}")


def heartbeat(identifier, token, accepted=True, *, new=False, ignored=False, unmarked=False):
    # Both shipped shell agents use real curl and TLS verification.
    config = Path("/tmp/fixture-routers") / identifier
    agent = "/fixture/agent-v126" if new else "/fixture/owrt-remote"
    if unmarked:
        agent = "/fixture/agent-unmarked"
    setting = "OWRT_REMOTE_CONFIG_DIR" if new else "OWRT_REMOTE_UCI_CONFIG_DIR"
    if new:
        (config / "delta").mkdir(exist_ok=True)
    result = subprocess.run(["/fixture/bin/busybox", "ash", agent, "heartbeat"],
                            env=dict(ENV, **{setting: str(config)}),
                            capture_output=True, text=True, timeout=20)
    if accepted:
        assert result.returncode == 0, result.stderr
        body = json.loads(result.stdout)
        assert body["ok"] and body["router"]["id"] == identifier, (identifier, body["router"]["id"])
        assert bool(body.get("heartbeat_ignored")) == ignored
    else:
        assert result.returncode != 0 and "auth_rejected" in result.stderr, result.stderr
    value = subprocess.check_output(["uci", "-c", str(config), "-q", "get", "owrtremote.main.hub_token"],
                                    env=ENV, text=True).strip()
    assert value == token


def post_log(identifier, token, content, cursor):
    data = {"id": identifier, "batch": {"journal_id": "belt-fixture", "from": cursor,
            "to": cursor + len(content), "data": b64encode(content).decode()}}
    return request("/api/router-logs", data, token)[0]


def log_bytes():
    return bytes(lookup("select content from router_logs where router_id=?", (IDS[0],))[0][0])


def prepare():
    # Keep one SQLite and state directory across all image phases.
    spec = importlib.util.spec_from_file_location("original_belt", FIXTURE / "old.py")
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    (STATE / "agent.token").write_text(SHARED + "\n")
    (STATE / "agent.token").chmod(0o600)
    (STATE / ".xray-maintenance-hold").write_bytes(HOLD)
    with old.connect() as conn:
        old.init_db(conn)
        for index, identifier in enumerate(IDS):
            old.upsert_router(conn, dict(id=identifier, name=identifier, vps_host="127.0.0.1",
                vps_transport=("tcp", "ws")[index], vless_port=(18444, 443)[index],
                vless_uuid=f"10000000-0000-4000-8000-00000000000{index + 1}",
                ssh_vless_uuid=f"20000000-0000-4000-8000-00000000000{index + 1}",
                entry_port=19081 + index, ssh_entry_port=19091 + index,
                reverse_tag=f"reverse-{identifier}", ssh_reverse_tag=f"ssh-{identifier}",
                public_url=HTTPS))
        db_agent_offline = IDS[1]
        conn.execute("update routers set last_seen=1 where id=?", (db_agent_offline,))
        for number in range(4):
            old.upsert_router(conn, dict(id=f"legacy-{number}", vps_transport="tcp"))
    (Path("/tmp/fixture-routers")).mkdir(exist_ok=True)
    for identifier in IDS:
        directory = Path("/tmp/fixture-routers") / identifier
        directory.mkdir()
        row = router(identifier)
        settings = dict(enabled=1, router_id=identifier, name=identifier, hub_url=HTTPS,
                        vps_host="127.0.0.1", wan_direct=0, hub_token=SHARED,
                        **{key: row[key] for key in SETTINGS})
        (directory / "owrtremote").write_text("config owrtremote 'main'\n" + "".join(
            f"\toption {key} '{value}'\n" for key, value in settings.items()))
    Path("/tmp/belt-identity.json").write_text(json.dumps(identity_snapshot()))
    for path in [*STATE.iterdir(), STATE]:
        os.chown(path, 23088, 23088)


def stage(operator, identifier, token, lose_reply=False):
    source = Path("/tmp/fixture-routers") / identifier / "owrtremote"
    CONFIG.write_bytes(source.read_bytes())
    original = CONFIG.read_bytes()
    row = router(identifier)
    record = {key: row[key] for key in ("id", "vless_uuid", "ssh_vless_uuid", "ssh_entry_port")}
    record.update(public_url=HTTPS, legacy_hash=hashlib.sha256(SHARED.encode()).hexdigest(), token=token)
    args = SimpleNamespace(known_hosts="/fixture/known_hosts", identity=None, wait=10, password=False)
    operator.bridge = lambda action, *ids: record if action == "credentials" else list(roster().values())

    def ssh_fixture(argv, *, data, timeout):
        assert "StrictHostKeyChecking=yes" in argv and "ClearAllForwardings=yes" in argv
        if argv[-1] == "true":
            return SimpleNamespace(returncode=0)
        result = subprocess.run(["sh", "/fixture/set_belt_agent_token.sh"], input=data,
                                capture_output=True, text=True, env=ENV, timeout=timeout)
        assert result.returncode == 0 and result.stdout == "TOKEN_STAGED\n", result.stderr
        source.write_bytes(CONFIG.read_bytes())
        if reply_lost:
            return SimpleNamespace(returncode=255, stdout="")
        heartbeat(identifier, token)
        return result

    operator.run = ssh_fixture
    reply_lost = lose_reply
    if reply_lost:
        try:
            operator.stage_one(args, roster()[identifier], "fixture")
        except operator.Blocked as error:
            assert "reply uncertain" in str(error)
        else:
            raise AssertionError("A lost SSH result must halt the migration")
        assert roster()[identifier]["legacy_allowed"]
        reply_lost = False
    operator.stage_one(args, roster()[identifier], "fixture")
    assert original != source.read_bytes()


def old_phase():
    heartbeat(IDS[0], SHARED)
    assert router(IDS[1])["last_seen"] == 1
    assert post_log(IDS[0], SHARED, ARCHIVE, 0) == 200
    assert ARCHIVE in log_bytes()
    Path("/tmp/archive").write_bytes(log_bytes())


def verify_password_file_manager(row, directory, hostkey):
    path = "/opt/owrt-remote/owrt-remote-hub.py"
    spec = importlib.util.spec_from_file_location("belt_file_manager", path)
    app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    manager = app.hub_file_manager_module().Manager(directory / "files")
    handler = app.Handler.__new__(app.Handler)
    # Pin the known fixture host key before the first password-bearing request.
    alias = "owrt-file-" + manager.identity(row)
    manager.directory.mkdir(mode=0o700)
    fields = hostkey.with_suffix(".pub").read_text().split()
    known = manager.directory / (alias + ".known_hosts")
    known.write_text(f"{alias} {fields[0]} {fields[1]}\n")
    known.chmod(0o600)
    password = SSH_PASSWORD.decode()
    assert manager.connect(handler, row, "fixture", password)["connected"]
    target = directory / "router-files"
    manager.execute(handler, row, "mkdir", str(target), password)
    payload = b"fixture binary\x00 data\n"
    child = str(target / "sample.bin")
    manager.execute(handler, row, "upload", child, password, data=payload)
    listed, = manager.execute(handler, row, "list", str(target), password)["entries"]
    assert listed["name"] == "sample.bin"
    downloaded = manager.execute(handler, row, "download", child, password)
    assert downloaded["data"] == payload
    manager.execute(handler, row, "delete", child, password, expected=downloaded["revision"])
    assert not manager.execute(handler, row, "list", str(target), password)["entries"]
    print("File Manager password SSH: pinned key, mkdir, upload, list, download and delete PASS")


def verify_detached_update(directory, port, identity, known):
    """Run the stock launcher over an SSH reverse forward; drop its client mid-task."""
    import importlib.util
    import shutil
    spec = importlib.util.spec_from_file_location("detached_hub", "/opt/owrt-remote/owrt-remote-hub.py")
    app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    base = ["ssh", "-i", str(identity), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}"]
    host = "root@127.0.0.1"
    master = base + ["-S", str(directory / "mux"), "-p", str(port)]
    subprocess.run(master + ["-MNf", host], check=True)
    try:
        forward = subprocess.check_output(master + ["-O", "forward", "-R", f"127.0.0.1:0:127.0.0.1:{port}", host], text=True).strip()
        assert forward.isdecimal()
        remote = base + ["-o", "HostKeyAlias=belt-fixture", "-p", forward, host]
        device = directory / "device"
        trust = device / "etc/owrt-remote"
        trust.mkdir(parents=True)
        shutil.copy(FIXTURE / "test-public.pem", trust / "belt-agent-public-key.pem")
        ash = "/fixture/bin/ash"
        def action(number, verb, target=device):
            stage = directory / f"seq{number}"
            return f"OWRT_V126_TEST_ROOT={target} {ash} {stage}/install.sh {verb} {stage}"

        def accept_direct_upgrade(label, expected):
            # Each physical router has one rollback checkpoint per target
            # build. Branch the fixture before any sequence 11 trial.
            target = directory / label
            shutil.copytree(device, target, symlinks=True)
            direct_build = target / build.relative_to(device)
            subprocess.run(remote + [action(11, "install", target)], check=True, stdout=subprocess.DEVNULL)
            assert direct_build.read_text().startswith("11 ")
            subprocess.run(remote + [action(11, "rollback", target)], check=True, stdout=subprocess.DEVNULL)
            assert direct_build.read_bytes() == expected
        for number in (2, 3, 4, 5, 6, 7, 8, 9, 10, 11):
            shutil.copytree(FIXTURE / f"seq{number}", directory / f"seq{number}")
        subprocess.run(remote + [action(2, "install")], check=True, stdout=subprocess.DEVNULL)
        build = device / "usr/share/owrt-remote/belt-agent-build"
        second = build.read_bytes()
        subprocess.run(remote + [action(3, "install")], check=True, stdout=subprocess.DEVNULL)
        previous = build.read_bytes()
        assert previous.startswith(b"3 ") and second.startswith(b"2 ")
        subprocess.run(remote + [action(4, "install")], check=True, stdout=subprocess.DEVNULL)
        installed = build.read_bytes()
        assert installed.startswith(b"4 ")
        accept_direct_upgrade("direct-from-four", installed)
        gate = directory / "continue"
        launcher = app.router_update_launch_script("belt5-reverse", f"while [ ! -e {gate} ]; do sleep 1; done; " + action(5, "install"))
        # The fixture base image uses dash. The router runs BusyBox ash.
        launcher = launcher.replace("/bin/sh", ash)
        with subprocess.Popen(remote + [launcher + "\nsleep 8"], stdout=subprocess.PIPE, text=True) as client:
            assert client.stdout.readline().strip() == "OWRT_UPDATE_STARTED=1"
            client.kill()
        gate.touch()
        result = Path("/tmp/owrt-remote-update-belt5-reverse/result")
        for _ in range(90):
            if result.is_file():
                break
            time.sleep(1)
        assert result.read_text().strip() == "0" and build.read_text().startswith("5 ")
        fifth = build.read_bytes()
        accept_direct_upgrade("direct-from-five", fifth)
        subprocess.run(remote + [action(6, "install")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_text().startswith("6 ")
        subprocess.run(remote + [action(7, "install")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_text().startswith("7 ")
        accept_direct_upgrade("direct-from-seven", build.read_bytes())
        subprocess.run(remote + [action(8, "install")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_text().startswith("8 ")
        accept_direct_upgrade("direct-from-eight", build.read_bytes())
        subprocess.run(remote + [action(9, "install")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_text().startswith("9 ")
        accept_direct_upgrade("direct-from-nine", build.read_bytes())
        subprocess.run(remote + [action(9, "rollback")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_text().startswith("8 ")
        subprocess.run(remote + [action(8, "rollback")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_text().startswith("7 ")
        subprocess.run(remote + [action(7, "rollback")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_text().startswith("6 ")
        subprocess.run(remote + [action(6, "rollback")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_bytes() == fifth
        subprocess.run(remote + [action(5, "rollback")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_bytes() == installed
        subprocess.run(remote + [action(4, "rollback")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_bytes() == previous
        subprocess.run(remote + [action(3, "rollback")], check=True, stdout=subprocess.DEVNULL)
        assert build.read_bytes() == second
    finally:
        subprocess.run(master + ["-O", "exit", host], check=True)


def live_password_ssh(operator, identifier, token):
    Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
    row = router(identifier)
    source = Path("/tmp/fixture-routers") / identifier / "owrtremote"
    CONFIG.write_bytes(source.read_bytes())
    original = CONFIG.read_bytes()
    directory = Path("/tmp/password-ssh")
    directory.mkdir()
    hostkey = directory / "ssh_host_ed25519_key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostkey], check=True)
    known = directory / "known_hosts"
    entry = f"[127.0.0.1]:{row['ssh_entry_port']}"
    known.write_text(f"{entry} {hostkey.with_suffix('.pub').read_text()}")
    untrusted = directory / "untrusted"
    untrusted.write_text("")
    identity = directory / "client"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", identity], check=True)
    with known.open("a") as out:
        out.write("belt-fixture " + hostkey.with_suffix(".pub").read_text())
    authorized = Path("/run/sshd/belt-fixture.pub")
    authorized.write_bytes(identity.with_suffix(".pub").read_bytes())
    authorized.chmod(0o600)
    config = directory / "sshd_config"
    config.write_text(f"""Port {row['ssh_entry_port']}
ListenAddress 127.0.0.1
HostKey {hostkey}
AuthorizedKeysFile {authorized}
PidFile {directory / 'sshd.pid'}
PermitRootLogin yes
PasswordAuthentication yes
KbdInteractiveAuthentication no
UsePAM no
PrintMotd no
""")
    record = {key: row[key] for key in ("id", "vless_uuid", "ssh_vless_uuid", "ssh_entry_port")}
    record.update(public_url=HTTPS, legacy_hash=hashlib.sha256(SHARED.encode()).hexdigest(), token=token)
    operator.bridge = lambda action, *ids: record if action == "credentials" else list(roster().values())
    command = "sh -c " + operator.shlex.quote((FIXTURE / "set_belt_agent_token.sh").read_text())

    def pty_client(known_hosts, permit_password):
        args = SimpleNamespace(known_hosts=str(known_hosts), identity=None, wait=10, password=True)
        pid, terminal = pty.fork()
        if pid == 0:
            try:
                operator.stage_one(args, roster()[identifier], command)
            except Exception:
                import traceback
                traceback.print_exc()
                os._exit(1)
            os._exit(0)
        received = b""
        sent = False
        deadline = time.monotonic() + 30
        try:
            while time.monotonic() < deadline:
                if select.select([terminal], [], [], 0.25)[0]:
                    try:
                        data = os.read(terminal, 4096)
                    except OSError:
                        break
                    if not data:
                        break
                    received += data
                    if permit_password and not sent and b"password:" in received:
                        os.write(terminal, SSH_PASSWORD + b"\n")
                        sent = True
                if sent and source.read_bytes() == original and CONFIG.read_bytes() != original:
                    source.write_bytes(CONFIG.read_bytes())
                    heartbeat(identifier, token)
            else:
                raise TimeoutError("Interactive SSH fixture did not finish")
        finally:
            os.close(terminal)
            _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0, received.decode(errors="replace")
        assert SSH_PASSWORD not in received
        assert sent == permit_password
        if permit_password:
            assert received.count(b"password:") == 1 and roster()[identifier]["confirmed_at"], received
        else:
            assert b"Host key verification failed" in received and CONFIG.read_bytes() == original, received

    with subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", config]) as sshd:
        try:
            import socket
            for _ in range(50):
                try:
                    with socket.create_connection(("127.0.0.1", row["ssh_entry_port"]), timeout=0.1):
                        break
                except OSError:
                    if sshd.poll() is not None:
                        raise RuntimeError(f"SSH fixture exited with {sshd.returncode}")
                    time.sleep(0.1)
            else:
                raise TimeoutError("SSH fixture never listened")
            pty_client(untrusted, permit_password=False)
            pty_client(known, permit_password=True)
            from belt_fleet_update import channel_diagnostics
            diagdir = directory / "diagnostics"
            diagdir.mkdir()
            pin = diagdir / "belt-known_hosts"
            pin.write_bytes(known.read_bytes())
            proof = channel_diagnostics(row, diagdir)
            assert all(proof[field] == "OK" for field in ("TCP SSH", "SSH banner", "Key exchange", "Host key")), proof
            assert proof["Аутентификация"] != "OK"
            pin.write_text(entry + " " + identity.with_suffix(".pub").read_text())
            changed = channel_diagnostics(row, diagdir)
            assert changed["Host key"] != "OK" and changed["Аутентификация"] == "не проверена", changed
            verify_password_file_manager(row, directory, hostkey)
            verify_detached_update(directory, row["ssh_entry_port"], identity, known)
        finally:
            if sshd.poll() is None:
                sshd.terminate()


def insert_router(identifier, **details):
    spec = importlib.util.spec_from_file_location("v126_reference", "/opt/owrt-remote/owrt-remote-hub.py")
    app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    with app.connect() as conn:
        return dict(app.upsert_router(conn, dict(id=identifier, name=identifier, vps_host="127.0.0.1",
                                                vps_transport="tcp", public_url=HTTPS, **details)))


def add_new_router():
    row = insert_router(NEW)
    token = credential(NEW)
    directory = Path("/tmp/fixture-routers") / NEW
    directory.mkdir()
    settings = dict(enabled=1, router_id=NEW, name=NEW, hub_url=HTTPS, vps_host="127.0.0.1",
                    wan_direct=0, hub_token=token, **{key: row[key] for key in SETTINGS})
    (directory / "owrtremote").write_text("config owrtremote 'main'\n" + "".join(
        f"\toption {key} '{value}'\n" for key, value in settings.items()))
    return token


def load_operator():
    spec = importlib.util.spec_from_file_location("operator", FIXTURE / "migrate_belt_agent_tokens.py")
    operator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(operator)
    return operator


def v126_phase():
    first, offline = IDS
    assert roster()[offline]["legacy_allowed"] and router(offline)["last_seen"] == 1
    heartbeat(first, SHARED)
    assert post_log(first, SHARED, b"legacy on v126\n", len(ARCHIVE)) == 200
    assert request("/api/heartbeat", {"id": "unregistered"}, SHARED)[0] == 401
    token = credential(first)
    assert request("/api/heartbeat", {"id": offline}, token)[0] == 401
    assert request("/api/heartbeat", {"id": first}, token, HTTP)[0] == 401
    operator = load_operator()
    live_password_ssh(operator, first, token)
    proof = roster()[first]["confirmed_at"]
    heartbeat(first, token, unmarked=True)
    assert roster()[first]["confirmed_at"] == proof
    assert request("/api/heartbeat", {"id": first}, SHARED)[0] == 401
    assert roster()[offline]["legacy_allowed"]
    # This router was absent throughout cutover and returns on its old credential.
    heartbeat(offline, SHARED)
    assert router(offline)["last_seen"]
    stage(operator, offline, credential(offline), lose_reply=True)
    assert request("/api/heartbeat", {"id": offline}, SHARED)[0] == 401

    token = add_new_router()
    assert request("/api/heartbeat", {"id": NEW}, SHARED)[0] == 401
    assert not roster()[NEW]["legacy_allowed"]
    heartbeat(NEW, token, ignored=True)
    assert not roster()[NEW]["confirmed_at"]
    heartbeat(NEW, token, new=True)
    assert roster()[NEW]["confirmed_at"]
    check_pending()
    cursor = len(ARCHIVE + b"legacy on v126\n")
    assert post_log(first, SHARED, b"denied\n", cursor) == 401
    assert post_log(first, credential(offline), b"denied\n", cursor) == 401
    assert post_log(first, credential(first), b"scoped on v126\n", cursor) == 200
    assert log_bytes().startswith(Path("/tmp/archive").read_bytes())
    assert log_bytes().endswith(b"legacy on v126\nscoped on v126\n")
    Path("/tmp/archive").write_bytes(log_bytes())


def baseline_phase():
    assert roster()[IDS[1]]["legacy_allowed"] and router(IDS[1])["last_seen"] == 1
    heartbeat(IDS[0], SHARED)
    assert log_bytes() == Path("/tmp/archive").read_bytes()
    if "test" not in roster():
        assert len(roster()) == 6 and all(item["legacy_allowed"] for item in roster().values())
        row = insert_router("test", entry_port=18140, ssh_entry_port=19140, reverse_tag="test-reverse")
        Path("/tmp/pending-identity").write_text(row["vless_uuid"] + row["ssh_vless_uuid"])
    check_pending()


def check_pending():
    identity = Path("/tmp/pending-identity")
    if identity.exists():
        row = router("test")
        assert row["vless_uuid"] + row["ssh_vless_uuid"] == identity.read_text()
        assert row["ssh_entry_port"] == 19140 and not row["last_seen"]
        assert not roster()["test"]["legacy_allowed"] and not roster()["test"]["confirmed_at"]
        assert not lookup("select 1 from belt_agent_token_migration where id='test'")
        assert request("/api/heartbeat", {"id": "test"}, SHARED)[0] == 401


def previous_phase():
    check_pending()
    for identifier in (*IDS, NEW):
        heartbeat(identifier, credential(identifier), new=identifier == NEW)
        assert roster()[identifier]["confirmed_at"] and not roster()[identifier]["legacy_allowed"]
        assert request("/api/heartbeat", {"id": identifier}, SHARED)[0] == 401
    assert log_bytes() == Path("/tmp/archive").read_bytes()


def rollback_phase():
    previous_phase()
    assert post_log(IDS[0], credential(IDS[0]), b"resumed\n",
                    len(ARCHIVE + b"legacy on v126\nscoped on v126\n")) == 200
    assert log_bytes().endswith(b"resumed\n")


if __name__ == "__main__":
    phase = sys.argv[1]
    if phase == "prepare":
        prepare()
    else:
        health()
        {"old": old_phase, "baseline": baseline_phase, "v126": v126_phase,
         "previous": previous_phase, "rollback": rollback_phase}[phase]()
        assert identity_snapshot() == json.loads(Path("/tmp/belt-identity.json").read_text())
        assert (STATE / ".xray-maintenance-hold").read_bytes() == HOLD
        assert lookup("pragma integrity_check")[0][0] == "ok"
        print(f"Router Orchestrator token migration / {phase}: PASS")
