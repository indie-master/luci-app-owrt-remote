"""One-device enrollment into the existing signed Router Orchestrator installation transaction."""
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
from belt_fleet_update import bundle_flash_kib, enrolled_ssh_ready, enrollment_keys, offer, reverse_ready
from belt_release import trust_pin, release_key
from belt_runtime import adapter, export_profile, verify_unassigned_reverse
from belt_token_bridge import ROSTER, authorize

TTL = 900
NOSTORE = [("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer")]
SCHEMA = """create table if not exists belt_mobile_enroll (
    router text primary key, binding text not null, invite text unique, session text unique,
    mode text not null, expires integer not null, build text not null,
    phase text not null, started integer not null default 0, profile text not null default ''
)"""

# Fixed vocabulary only. Router stderr, UCI values and credentials never enter
# the Owner status response or the enrollment table.
STEPS = {"preflight", "packages", "baseline", "install", "verify", "rollback_pending"}



def sha(value):
    return hashlib.sha256(value).hexdigest()


def secret_hash(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("Недействительный одноразовый секрет")
    return sha(value.encode())


def binding(row, sequence):
    fields = ("id", "vless_uuid", "ssh_vless_uuid", "entry_port", "ssh_entry_port",
              "vps_host", "vless_port", "vps_transport", "reverse_tag", "ssh_reverse_tag")
    if sequence >= 5:
        fields += tuple(k for k in ("admin_host", "admin_port", "ssh_host", "ssh_port", "transport_security",
                                    "tls_server_name", "vless_flow", "vless_encryption") if k in row.keys())
    return sha(json.dumps([row[k] for k in fields]).encode())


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


def usign_key(state, sequence):
    key = serialization.load_pem_public_key(release_key(state, sequence).read_bytes())
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    expected = trust_pin(sequence)
    if sha(der) != expected:
        raise ValueError("Отпечаток ключа отличается")
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b"Ed" + bytes.fromhex(expected[:16]), raw


def bootstrap(state):
    data, raw = bundle(state)
    prefix, key = usign_key(state, data["sequence"])
    signature = member(raw, "mobile.sh.sig")
    if len(signature) != 64:
        raise ValueError("Недопустимая подпись установщика")
    # Bind the reviewed key, detached signature and script to one constant-size
    # inventory. The phone pins these bytes before tar or shell sees them.
    header = b"untrusted comment: Router Orchestrator\n"
    parts = {"k": header + base64.b64encode(prefix + key) + b"\n",
             "m": member(raw, "mobile.sh"),
             "m.sig": header + base64.b64encode(prefix + signature) + b"\n"}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, body in parts.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(body)
            tar.addfile(entry, io.BytesIO(body))
    return out.getvalue()


def command(state, url, mode=None, ticket=""):
    if ticket and (not mode or not re.fullmatch(r"[a-f0-9]{16}", ticket)):
        raise ValueError("Недопустимый номер приглашения")
    if mode not in (None, "migration", "fresh", "recovery"):
        raise ValueError("Недопустимый режим приглашения")
    return (f'(d=$(mktemp -d)&&cd "$d"||exit 1;trap \'rm -rf "$d"\' EXIT;h={shlex.quote(origin(url))};'
            f'wget -qO- "$h/api/belt-mobile/bootstrap"|head -c 131073 >a;'
            f'echo "{sha(bootstrap(state))}  a"|sha256sum -c - && '
            f'tar -xf a && usign -V -p k -m m && sh m "$h"{(" " + mode) if mode else ""}{(" " + ticket) if ticket else ""})')



def asset(handler, revision, name, state):
    data, raw = bundle(state)
    if data["revision"] != revision:
        raise ValueError("Сменился каталог, получите новую команду")
    if name == "bundle":
        body = raw
    elif name == "key":
        usign_key(state, data["sequence"])
        body = release_key(state, data["sequence"]).read_bytes()
    elif name == "m":
        body = member(raw, "mobile.sh")
    elif name == "sig":
        prefix, _ = usign_key(state, data["sequence"])
        sig = member(raw, "mobile.sh.sig")
        if len(sig) != 64:
            raise ValueError("Недопустимая подпись")
        body = b"untrusted comment: Router Orchestrator\n" + base64.b64encode(prefix + sig) + b"\n"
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
    columns = {col[1] for col in conn.execute("pragma table_info(belt_mobile_enroll)")}
    for name in ("step", "host_keys"):
        if name not in columns:
            conn.execute(f"alter table belt_mobile_enroll add column {name} text not null default ''")

    for record in conn.execute("select * from belt_mobile_enroll where expires<=? and phase not in ('complete','failed','expired','cancelled')", (int(time.time()),)).fetchall():
        retire(conn, record)
        conn.execute("insert into belt_mobile_enroll(router,binding,mode,expires,build,phase) values(?,?,?,?,?, 'expired')",
                     tuple(record[k] for k in ("router", "binding", "mode", "expires", "build")))


def revoke(conn, record):
    if record["phase"] in ("trial", "approved", "revoked"):
        conn.execute("update belt_mobile_enroll set phase='revoked' where router=?", (record["router"],))
    else:
        retire(conn, record)
        conn.execute("insert into belt_mobile_enroll(router,binding,mode,expires,build,phase) values(?,?,?,?,?, 'cancelled')",
                     tuple(record[k] for k in ("router", "binding", "mode", "expires", "build")))


def confirmed_identity(conn, row):
    if not conn.execute("select 1 from sqlite_master where name=? and type='table'", (ROSTER,)).fetchone():
        return False
    return conn.execute(f"select 1 from {ROSTER} where id=? and vless_uuid=? and confirmed_at>0 and legacy_allowed=0",
                        (row["id"], row["vless_uuid"])).fetchone()


def has_enrollment_table(conn):
    return conn.execute(
        "select 1 from sqlite_master where name='belt_mobile_enroll' and type='table'"
    ).fetchone() is not None


def busy(conn, router_id):
    tasks = conn.execute("select task from belt_agent_trials where router_id=?", (router_id,)).fetchall()
    if tasks:
        expired_task = None
        if has_enrollment_table(conn):
            record = conn.execute(
                """select session from belt_mobile_enroll where router=? and expires<=?
                   and phase not in ('complete','failed','expired','cancelled')""",
                (router_id, int(time.time())),
            ).fetchone()
            if record and record[0]:
                expired_task = "mobile-" + record[0]
        # Match the explicit invitation transaction, which reaps expired
        # records before checking conflicts. Availability checks stay read-only.
        if any(task[0] != expired_task for task in tasks):
            return True
    return conn.execute("select 1 from router_xray_commands where router_id=? and status in ('queued','delivered','running')",
                        (router_id,)).fetchone() is not None


def install_options(conn, row, pending):
    modes = ["fresh"] if row["id"] in pending else ["migration"]
    reasons = {}
    if "fresh" in modes:
        reasons.update(migration="карточка ещё не подключалась", recovery="карточка ещё не подключалась")
    else:
        reasons["fresh"] = "устройство уже зарегистрировано"
    if "migration" in modes:
        if confirmed_identity(conn, row):
            modes.append("recovery")
        else:
            reasons["recovery"] = "индивидуальный токен ещё не подтверждён"
    if busy(conn, row["id"]):
        # Keep the active installation visible for progress and revocation.
        active_mode = None
        if has_enrollment_table(conn):
            active = conn.execute(
                """select e.mode from belt_mobile_enroll e join belt_agent_trials t
                   on t.router_id=e.router and t.task='mobile-' || e.session where e.router=?""",
                (row["id"],),
            ).fetchone()
            if active:
                active_mode = active[0]
        for mode in list(modes):
            if mode != active_mode:
                modes.remove(mode)
                reasons[mode] = "уже выполняется другая операция"
        if active_mode and active_mode not in modes:
            modes.append(active_mode)
    return modes, reasons


def issue(conn, row, mode, release):
    expire(conn)
    if mode not in {"migration", "fresh", "recovery"}:
        raise ValueError("Неизвестный режим")
    if mode == "recovery" and (release["sequence"] < 5 or not confirmed_identity(conn, row)):
        raise ValueError("Восстановление требует Router Orchestrator 5 и исторически подтверждённого индивидуального токена")
    prior = conn.execute("select * from belt_mobile_enroll where router=?", (row["id"],)).fetchone()
    if prior:
        if prior["phase"] not in {"complete", "failed", "expired", "cancelled"}:
            raise ValueError("Сначала завершите или отзовите действующее приглашение")
        retire(conn, prior)
    code = secrets.token_hex(32)
    build = f"{release['sequence']} {release['revision']}"
    conn.execute("insert into belt_mobile_enroll(router,binding,invite,mode,expires,build,phase) values(?,?,?,?,?,?,?)",
                 (row["id"], binding(row, release["sequence"]), secret_hash(code), mode, int(time.time()) + TTL, build, "issued"))
    return code


def process(handler, hub, action, payload, conn, *, witness=None):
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
    if (not row or binding(row, data["sequence"]) != record["binding"] or
            record["build"] != f"{data['sequence']} {data['revision']}" or payload.get("build") != record["build"]):
        raise ValueError("Карточка или подписанный каталог изменились")
    if record["phase"] == "revoked" and action != "abort":
        raise ValueError("Приглашение отозвано")
    mode = record["mode"]
    if invite:
        if payload.get("mode") != mode or record["phase"] != "issued":
            raise ValueError("Режим устройства отличается от приглашения")
        if mode in {"migration", "recovery"}:
            found, individual = authorize(conn, row["id"], "Bearer " + str(payload.get("token", "")),
                                 handler.app.belt_legacy_token, handler.app.agent_token, True)
            if (not found or (mode == "recovery" and not (individual and confirmed_identity(conn, row)))
                    or payload.get("id") != row["id"] or payload.get("luci") != row["vless_uuid"]
                    or payload.get("ssh") != row["ssh_vless_uuid"]):
                raise ValueError("Историческая идентичность не подтверждена")
        elif row["id"] not in hub.belt_pending_ids(conn):
            raise ValueError("Новая карточка уже использована")
        keys = enrollment_keys(payload.get("host_keys")) if data["sequence"] >= 5 else []
        session = secret_hash(payload.get("session"))
        if busy(conn, row["id"]):
            raise ValueError("Устройство занято другой операцией")
        conn.execute("insert into belt_agent_trials values(?,?)", (row["id"], "mobile-" + session))
        conn.execute("update belt_mobile_enroll set invite=null, session=?, phase='claimed', started=?, host_keys=? where router=?",
                     (session, int(time.time()), json.dumps(keys), row["id"]))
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
    confirmed = confirmed_identity(conn, row)
    new_heartbeat = confirmed and (row["last_seen"] or 0) > record["started"]
    if action == "finish" and record["phase"] == "complete":
        return {"phase": "complete"}
    if action == "begin":
        if record["phase"] == "trial" and payload.get("profile") == record["profile"]:
            return {"phase": "trial"}
        if (record["phase"] != "claimed" or (mode == "migration" and not new_heartbeat)
                or (mode == "recovery" and not confirmed)
                or not re.fullmatch(r"[a-f0-9]{64}", str(payload.get("profile", "")))):
            raise ValueError("Не подтверждены исходный профиль и индивидуальная авторизация")
        conn.execute("update belt_mobile_enroll set phase='trial',profile=?,started=?,expires=? where router=?",
                     (payload["profile"], int(time.time()), int(time.time()) + TTL, row["id"]))
        return {"phase": "trial"}
    if action == "progress":
        step = payload.get("step")
        if step not in STEPS or record["phase"] not in {"claimed", "trial", "approved"}:
            raise ValueError("Недействительный этап")
        conn.execute("update belt_mobile_enroll set step=? where router=?", (step, row["id"]))
        return {"phase": record["phase"]}
    if action in ("probe", "finish"):
        status = hub.row_to_router(row)
        live = status["status"]
        profile = live.get("belt_applied_profile") or {}
        ready = bool(new_heartbeat and status["online"] and live.get("belt_agent_build") == record["build"]
                     and profile.get("sha256") == record["profile"])
        if ready and (action, record["phase"]) in {("probe", "trial"), ("finish", "approved")}:
            snapshot = tuple(record[k] for k in ("session", "binding", "build", "phase", "profile", "started"))
            if witness is None:
                # Heartbeats, revoke and changes on other routers must be able
                # to commit while slow reverse channels are being measured.
                conn.commit()
                passed = reverse_ready(row)
                if passed and data["sequence"] >= 5:
                    passed = enrolled_ssh_ready(row, hub.STATE_DIR, enrollment_keys(json.loads(record["host_keys"])))
                return process(handler, hub, action, payload, conn, witness=(snapshot, passed))
            ready = witness == (snapshot, True)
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
        if record["phase"] == "complete":
            return {"phase": "complete"}
        conn.execute("delete from belt_agent_trials where router_id=? and task=?",
                     (row["id"], "mobile-" + record["session"]))
        step = payload.get("step", record["step"])
        if step not in STEPS:
            step = "preflight"
        conn.execute("update belt_mobile_enroll set phase='failed',session=null,step=? where router=?", (step, row["id"]))
        return {"phase": "cancelled"}
    raise ValueError("Неизвестное действие")


def allocate_card(hub, conn, name, url, router_id=None, request_id=None):
    """Allocate within the same SQLite write transaction as upstream upsert."""
    import socket
    name = str(name or "").strip()
    if not name or len(name) > 80 or any(ord(char) < 32 for char in name):
        raise ValueError("Введите имя роутера длиной до 80 символов")
    if router_id is None:
        router_id = "node-" + sha(name.encode())[:12]
    if not isinstance(router_id, str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?", router_id):
        raise ValueError("ID должен содержать 1–64 строчные латинские буквы, цифры, дефис или подчёркивание")
    if hub.is_vps_terminal_id(router_id):
        raise ValueError("ID зарезервирован для терминала")
    if request_id is None:
        request_id = sha(("legacy:" + router_id + ":" + name).encode())[:32]
    if not isinstance(request_id, str) or not re.fullmatch(r"[a-f0-9]{32}", request_id):
        raise ValueError("Некорректный номер запроса")
    conn.execute("create table if not exists router_install_requests "
                 "(request_id text primary key, router_id text not null, name text not null, instance text not null)")
    prior = conn.execute("select router_id,name,instance from router_install_requests where request_id=?",
                         (request_id,)).fetchone()
    current = hub.get_active_router(conn, router_id)
    if prior:
        if current and tuple(prior) == (router_id, name, current["vless_uuid"]):
            return router_id
        raise ValueError("Этот запрос уже использован для другой или удалённой карточки")
    if current:
        raise ValueError("Этот ID уже занят")
    parsed = urlsplit(origin(url))
    config = adapter("xray.current")["config"]
    used = {port for row in conn.execute("select entry_port,ssh_entry_port from routers") for port in row}
    for item in config["inbounds"]:
        port = str(item.get("port", ""))
        if not port.isdecimal():
            raise ValueError("Для диапазона портов Xray требуется проверка оператора")
        used.add(int(port))
    for port in range(18080, 19000, 10):
        if port in used or port + 1000 in used:
            continue
        try:
            with socket.socket() as luci, socket.socket() as ssh:
                luci.bind(("127.0.0.1", port))
                ssh.bind(("127.0.0.1", port + 1000))
        except OSError:
            continue
        hub.upsert_router(conn, dict(id=router_id, name=name, entry_port=port, ssh_entry_port=port + 1000,
                                    vps_host=parsed.hostname, vless_port=parsed.port or 443), commit=False)
        conn.execute("update routers set vps_transport='ws',transport_security='tls',custom_name=? where id=?",
                     (name, router_id))
        conn.execute("insert into router_install_requests select ?,id,?,vless_uuid from routers where id=?",
                     (request_id, name, router_id))
        return router_id
    raise ValueError("Нет свободной пары reverse-портов")


def enrollment_state(conn, router_id):
    if not has_enrollment_table(conn):
        return None
    row = conn.execute("select * from belt_mobile_enroll where router=?", (router_id,)).fetchone()
    if not row:
        return None
    phase = row["phase"]
    if row["expires"] <= int(time.time()) and phase not in {"complete", "failed", "cancelled"}:
        phase = "expired"
    return dict(phase=phase, expires=row["expires"], mode=row["mode"],
                step=row["step"] if "step" in row.keys() else "")


def admission(hub, conn, row, mode, state, url, *, checks=None):
    if checks is None:
        checks = {}
    if mode not in {"fresh", "migration", "recovery"}:
        raise ValueError("Выберите режим установки")
    if (row["id"] in hub.belt_pending_ids(conn)) != (mode == "fresh"):
        raise ValueError("Состояние карточки не подходит для выбранного режима")
    if busy(conn, row["id"]):
        raise ValueError("Для роутера уже выполняется операция")
    checks["card"] = "ok"
    checks["catalog"] = "blocked"
    release, _ = bundle(state)
    if release["sequence"] < 5:
        raise ValueError("Мастеру требуется подписанный каталог Router Orchestrator 5 или новее")
    checks["catalog"] = "ok"
    if mode == "recovery" and not confirmed_identity(conn, row):
        checks["card"] = "blocked"
        raise ValueError("Устройство ещё не подтвердило индивидуальный токен")
    checks["adapter"] = "blocked"
    config = adapter("xray.current")["config"]
    checks["adapter"] = "ok"
    checks["profile"] = "blocked"
    if mode == "fresh":
        try:
            verify_unassigned_reverse(config, row)
        except ValueError:
            pass  # Existing resources must pass full profile verification.
        else:
            checks["profile"] = "unprepared"
            raise ValueError("Для новой карточки нужно применить серверный профиль WSS/TLS")
    profile = export_profile(config, row, url)
    if mode == "fresh" and (not profile or profile.get("vps_transport") != "ws"):
        raise ValueError("Требуется применённый профиль WSS/TLS")
    checks["profile"] = "ok"
    return release
