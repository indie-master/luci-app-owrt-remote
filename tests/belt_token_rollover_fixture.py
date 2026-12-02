"""Loopback-only checks using the original Belt agent and OpenWrt UCI CLI."""
from base64 import b64encode
import hashlib
import importlib.util
import json
import os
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
AFTER = b"bridge scoped log\n"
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
    deadline = time.monotonic() + 30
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


def heartbeat(identifier, token, accepted=True):
    # This is the original shell agent, using real curl and TLS verification.
    config = Path("/tmp/fixture-routers") / identifier
    result = subprocess.run(["/fixture/bin/busybox", "ash", "/fixture/owrt-remote", "heartbeat"],
                            env=dict(ENV, OWRT_REMOTE_UCI_CONFIG_DIR=str(config)),
                            capture_output=True, text=True, timeout=20)
    if accepted:
        assert result.returncode == 0, result.stderr
        body = json.loads(result.stdout)
        assert body["ok"] and body["router"]["id"] == identifier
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
    args = SimpleNamespace(known_hosts="/fixture/known_hosts", identity=None, wait=10)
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
    for identifier in IDS:
        heartbeat(identifier, SHARED)
    assert post_log(IDS[0], SHARED, ARCHIVE, 0) == 200
    assert ARCHIVE in log_bytes()


def bridge_phase():
    first, second = IDS
    for identifier in IDS:
        assert roster()[identifier]["legacy_allowed"]
        heartbeat(identifier, SHARED)
    assert request("/api/heartbeat", {"id": "unregistered"}, SHARED)[0] == 401
    token = credential(first)
    assert request("/api/heartbeat", {"id": second}, token)[0] == 401
    assert request("/api/heartbeat", {"id": first}, token, HTTP)[0] == 401
    assert post_log(first, token, AFTER, len(ARCHIVE)) == 200
    assert not roster()[first]["confirmed_at"]

    operator = load_operator()
    stage(operator, first, token, lose_reply=True)
    proof = roster()[first]["confirmed_at"]
    assert proof and not roster()[first]["legacy_allowed"]
    heartbeat(first, token)
    assert roster()[first]["confirmed_at"] == proof
    assert request("/api/heartbeat", {"id": first}, SHARED)[0] == 401
    assert post_log(first, SHARED, b"denied", len(ARCHIVE) + len(AFTER)) == 401
    assert roster()[second]["legacy_allowed"] and not roster()[second]["confirmed_at"]
    assert not operator.report(roster())
    original_run = operator.run
    try:
        operator.run = lambda *a, **k: SimpleNamespace(returncode=255)
        operator.stage_one(SimpleNamespace(known_hosts="/fixture/known_hosts", identity=None),
                           roster()[second], "must not run")
    finally:
        operator.run = original_run
    heartbeat(second, SHARED)
    stage(operator, second, credential(second))
    assert operator.report(roster())
    assert ARCHIVE in log_bytes() and AFTER in log_bytes()
    Path("/tmp/archive").write_bytes(log_bytes())


def load_operator():
    spec = importlib.util.spec_from_file_location("operator", FIXTURE / "migrate_belt_agent_tokens.py")
    operator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(operator)
    return operator


def v126_phase():
    for identifier in IDS:
        heartbeat(identifier, credential(identifier))
        assert request("/api/heartbeat", {"id": identifier}, SHARED)[0] == 401
    # Upstream withdraws ingestion. The archive is byte-identical.
    assert post_log(IDS[0], credential(IDS[0]), b"paused\n", len(ARCHIVE) + len(AFTER)) in (401, 404)
    assert log_bytes() == Path("/tmp/archive").read_bytes()


def rollback_phase():
    for identifier in IDS:
        heartbeat(identifier, credential(identifier))
        assert roster()[identifier]["confirmed_at"] and not roster()[identifier]["legacy_allowed"]
        assert request("/api/heartbeat", {"id": identifier}, SHARED)[0] == 401
    assert log_bytes() == Path("/tmp/archive").read_bytes()
    assert post_log(IDS[0], credential(IDS[0]), b"resumed\n", len(ARCHIVE) + len(AFTER)) == 200
    assert log_bytes().endswith(b"resumed\n")


if __name__ == "__main__":
    phase = sys.argv[1]
    if phase == "prepare":
        prepare()
    else:
        health()
        {"old": old_phase, "bridge": bridge_phase,
         "v126": v126_phase, "rollback": rollback_phase}[phase]()
        assert identity_snapshot() == json.loads(Path("/tmp/belt-identity.json").read_text())
        assert (STATE / ".xray-maintenance-hold").read_bytes() == HOLD
        assert lookup("pragma integrity_check")[0][0] == "ok"
        print(f"Belt token migration / {phase}: PASS")
