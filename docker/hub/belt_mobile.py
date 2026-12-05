"""One-device enrollment into the existing signed Belt installation transaction."""
import base64
import hashlib
import io
import json
import re
import secrets
import shlex
import tarfile
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from belt_fleet_update import bundle_flash_kib, offer, reverse_ready
from belt_release import KEY_FINGERPRINT
from belt_runtime import adapter, export_profile
from belt_token_bridge import ROSTER, authorize

TTL = 900
NOSTORE = [("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer")]
SCHEMA = """create table if not exists belt_mobile_enroll (
    router text primary key, binding text not null, invite text unique, session text unique,
    mode text not null, expires integer not null, build text not null,
    phase text not null, started integer not null default 0, profile text not null default ''
)"""


def sha(value):
    return hashlib.sha256(value).hexdigest()


def secret_hash(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("Недействительный одноразовый секрет")
    return sha(value.encode())


def binding(row):
    return sha(json.dumps([row[k] for k in ("id", "vless_uuid", "ssh_vless_uuid", "entry_port",
                                            "ssh_entry_port", "vps_host", "vless_port", "vps_transport",
                                            "reverse_tag", "ssh_reverse_tag")]).encode())


def origin(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or parsed.username or parsed.password or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment or not re.fullmatch(r"[A-Za-z0-9.-]+", parsed.hostname or "")):
        raise ValueError("Требуется публичный HTTPS-адрес HUB")
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise ValueError("Недопустимый HTTPS-порт")
    return "https://" + parsed.netloc


def bundle(state):
    data, raw = offer(state, with_agent=True)
    if data["sequence"] < 4:
        raise ValueError("Требуется подписанный каталог с мобильным установщиком")
    bundle_flash_kib(raw)
    return data, raw


def member(raw, name):
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        item = archive.getmember(name)
        if not item.isfile() or item.size > 65536:
            raise ValueError("Недопустимый компонент загрузки")
        return archive.extractfile(item).read()


def usign_key(state):
    key = serialization.load_pem_public_key((state / "belt-agent-public-key.pem").read_bytes())
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if sha(der) != KEY_FINGERPRINT:
        raise ValueError("Отпечаток ключа отличается")
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b"Ed" + bytes.fromhex(KEY_FINGERPRINT[:16]), raw


def command(state, url):
    data, raw = bundle(state)
    prefix, key = usign_key(state)
    script = member(raw, "mobile.sh")
    pub = base64.b64encode(prefix + key).decode()
    base = origin(url) + "/api/belt-mobile/" + data["revision"]
    return (f"(umask 077; d=$(mktemp -d) && cd \"$d\" || exit 1; trap 'rm -rf \"$d\"' EXIT; "
            f"u={shlex.quote(base)}; wget -qO m \"$u/m\" && wget -qO m.sig \"$u/sig\" && "
            f"printf 'untrusted comment: Belt\\n%s\\n' {pub} >k && usign -V -p k -m m && "
            f"echo '{sha(script)}  m' | sha256sum -c - && sh m {shlex.quote(origin(url))})")


def asset(handler, revision, name, state):
    data, raw = bundle(state)
    if data["revision"] != revision:
        raise ValueError("Сменился каталог, получите новую команду")
    if name == "bundle":
        body = raw
    elif name == "key":
        usign_key(state)
        body = (state / "belt-agent-public-key.pem").read_bytes()
    elif name == "m":
        body = member(raw, "mobile.sh")
    elif name == "sig":
        prefix, _ = usign_key(state)
        sig = member(raw, "mobile.sh.sig")
        if len(sig) != 64:
            raise ValueError("Недопустимая подпись")
        body = b"untrusted comment: Belt\n" + base64.b64encode(prefix + sig) + b"\n"
    else:
        raise ValueError("Неизвестный компонент")
    handler.send_bytes(200, body, "application/octet-stream", NOSTORE)


def retire(conn, record):
    if record["session"]:
        conn.execute("delete from belt_agent_trials where router_id=? and task=?",
                     (record["router"], "mobile-" + record["session"]))
    conn.execute("delete from belt_mobile_enroll where router=?", (record["router"],))


def expire(conn):
    conn.execute(SCHEMA)
    for record in conn.execute("select * from belt_mobile_enroll where expires<=?", (int(time.time()),)).fetchall():
        retire(conn, record)


def revoke(conn, record):
    if record["phase"] in ("trial", "approved", "revoked"):
        conn.execute("update belt_mobile_enroll set phase='revoked' where router=?", (record["router"],))
    else:
        retire(conn, record)


def issue(conn, row, mode, release):
    expire(conn)
    prior = conn.execute("select * from belt_mobile_enroll where router=?", (row["id"],)).fetchone()
    if prior:
        if prior["session"] and prior["phase"] != "complete":
            raise ValueError("Сначала завершите или отзовите действующее приглашение")
        retire(conn, prior)
    code = secrets.token_hex(32)
    build = f"{release['sequence']} {release['revision']}"
    conn.execute("insert into belt_mobile_enroll(router,binding,invite,mode,expires,build,phase) values(?,?,?,?,?,?,?)",
                 (row["id"], binding(row), secret_hash(code), mode, int(time.time()) + TTL, build, "issued"))
    return code


def process(handler, hub, action, payload, conn):
    conn.execute("begin immediate")
    expire(conn)
    invite = action == "claim"
    key = secret_hash(payload.get("code") if invite else payload.get("session"))
    column = "invite" if invite else "session"
    record = conn.execute("select * from belt_mobile_enroll where " + column + "=?", (key,)).fetchone()
    if not record:
        raise ValueError("Приглашение недействительно, истекло или отозвано")
    row = hub.get_active_router(conn, record["router"])
    data = offer(hub.STATE_DIR)
    if (not row or binding(row) != record["binding"] or
            record["build"] != f"{data['sequence']} {data['revision']}" or payload.get("build") != record["build"]):
        raise ValueError("Карточка или подписанный каталог изменились")
    if record["phase"] == "revoked" and action != "abort":
        raise ValueError("Приглашение отозвано")
    mode = record["mode"]
    if invite:
        if payload.get("mode") != mode or record["phase"] != "issued":
            raise ValueError("Режим устройства отличается от приглашения")
        if mode == "migration":
            found, _ = authorize(conn, row["id"], "Bearer " + str(payload.get("token", "")),
                                 handler.app.belt_legacy_token, handler.app.agent_token, True)
            if (not found or payload.get("id") != row["id"] or payload.get("luci") != row["vless_uuid"]
                    or payload.get("ssh") != row["ssh_vless_uuid"]):
                raise ValueError("Историческая идентичность не подтверждена")
        elif row["id"] not in hub.belt_pending_ids(conn):
            raise ValueError("Новая карточка уже использована")
        session = secret_hash(payload.get("session"))
        if conn.execute("select 1 from belt_agent_trials where router_id=?", (row["id"],)).fetchone() or conn.execute(
                "select 1 from router_xray_commands where router_id=? and status in ('queued','delivered','running')",
                (row["id"],)).fetchone():
            raise ValueError("Устройство занято другой операцией")
        conn.execute("insert into belt_agent_trials values(?,?)", (row["id"], "mobile-" + session))
        conn.execute("update belt_mobile_enroll set invite=null, session=?, phase='claimed', started=? where router=?",
                     (session, int(time.time()), row["id"]))
    if action in ("claim", "resume"):
        if not invite and record["phase"] != "claimed":
            raise ValueError("Подготовка уже завершена")
        url = origin(handler.app.public_url)
        profile = export_profile(adapter("xray.current")["config"], row, url)
        if mode == "fresh" and (not profile or profile.get("vps_transport") != "ws"):
            raise ValueError("Для новой карточки требуется применённый WSS/TLS. Проверьте HOLD и профиль Xray.")
        config = hub.build_openwrt_config_payload(row, url, legacy_profile=profile)
        # Deliver an individual credential only, even before the first heartbeat.
        config["hub_token"] = hub.router_agent_token(row, handler.app.agent_token)
        return {"config": config, "mode": mode}
    confirmed = conn.execute(f"select 1 from {ROSTER} where id=? and vless_uuid=? and confirmed_at>0 and legacy_allowed=0",
                             (row["id"], row["vless_uuid"])).fetchone()
    new_heartbeat = confirmed and (row["last_seen"] or 0) > record["started"]
    if action == "finish" and record["phase"] == "complete":
        return {"phase": "complete"}
    if action == "begin":
        if record["phase"] == "trial" and payload.get("profile") == record["profile"]:
            return {"phase": "trial"}
        if (record["phase"] != "claimed" or (mode == "migration" and not (new_heartbeat and reverse_ready(row)))
                or not re.fullmatch(r"[a-f0-9]{64}", str(payload.get("profile", "")))):
            raise ValueError("Ожидается индивидуальный heartbeat и доступность обоих каналов")
        conn.execute("update belt_mobile_enroll set phase='trial',profile=?,started=?,expires=? where router=?",
                     (payload["profile"], int(time.time()), int(time.time()) + TTL, row["id"]))
        return {"phase": "trial"}
    if action in ("probe", "finish"):
        status = hub.row_to_router(row)
        live = status["status"]
        profile = live.get("belt_applied_profile") or {}
        ready = bool(new_heartbeat and status["online"] and live.get("belt_agent_build") == record["build"]
                     and profile.get("sha256") == record["profile"] and reverse_ready(row))
        if action == "finish" and record["phase"] == "approved" and ready:
            logs = conn.execute("select min(last_sync,updated_at) from router_logs where router_id=?", (row["id"],)).fetchone()
            if not logs or (logs[0] or 0) <= record["started"]:
                return {"phase": "awaiting_logs"}
            conn.execute("delete from belt_agent_trials where router_id=? and task=?",
                         (row["id"], "mobile-" + record["session"]))
            conn.execute("update belt_mobile_enroll set phase='complete' where router=?", (row["id"],))
            return {"phase": "complete"}
        if action == "probe" and record["phase"] == "trial" and ready:
            conn.execute("update belt_mobile_enroll set phase='approved',started=? where router=?",
                         (int(time.time()), row["id"]))
            return {"phase": "approved"}
        return {"phase": record["phase"]}
    if action == "abort":
        retire(conn, record)
        return {"phase": "cancelled"}
    raise ValueError("Неизвестное действие")
