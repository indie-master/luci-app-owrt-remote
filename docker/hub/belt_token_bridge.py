"""One-way Router Orchestrator credential rollover. Scoped tokens match upstream v126."""
from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
import time

MASTER = "agent-credentials-v2.key"
KEY = re.compile(r"[A-Za-z0-9_-]{32,128}")
ROSTER = "belt_agent_token_migration"
META = "belt_agent_token_migration_meta"


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def scoped(row, master):
    identity = str(row["id"]) + "\0" + str(row["vless_uuid"])
    return hmac.new(master.encode(), ("owrt-agent-v2\0" + identity).encode(), hashlib.sha256).hexdigest()


def read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_size > 256):
            raise ValueError(f"Unsafe credential file: {path.name}")
        return stream.read(257).decode("ascii").strip()


def create_master(path):
    token = secrets.token_urlsafe(32)
    fd, pending = tempfile.mkstemp(prefix=".agent-v2-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write((token + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
        # initialize() holds SQLite's exclusive writer slot while publishing
        # the file. A crash can leave a private temp file or the complete key.
        os.replace(pending, path)
    finally:
        Path(pending).unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def master_for(state):
    master = read_private(state / MASTER)
    if not KEY.fullmatch(master):
        raise ValueError("Invalid v126 credential master")
    return master


def legacy_for(state):
    path = state / "agent.token"
    return os.environ.get("OWRT_REMOTE_AGENT_TOKEN") or (read_private(path) if os.path.lexists(path) else "")


def initialize_belt_upgrade(conn, state):
    """Freeze the legacy roster before the first v126 schema migration."""
    meta = conn.execute("select 1 from sqlite_master where name=? and type='table'", (META,)).fetchone()
    if not meta and conn.execute("select 1 from sqlite_master where name=?", (ROSTER,)).fetchone():
        if not conn.execute("select 1 from sqlite_master where name='ro_individual_epoch'").fetchone():
            raise ValueError("Missing credential epoch")
    columns = {row[1] for row in conn.execute("pragma table_info(routers)")}
    if not meta and (not {"id", "vless_uuid", "deleted_at"} <= columns
                     or "heartbeat_requires_identity" in columns):
        return "", None
    legacy = legacy_for(state)
    if not legacy and not meta:
        return "", None
    return legacy, initialize(conn, state, legacy)


def active(conn, router_id):
    return conn.execute(
        "select id, vless_uuid, ssh_vless_uuid, ssh_entry_port from routers "
        "where id=? and coalesce(deleted_at, 0)=0", (router_id,),
    ).fetchone()


def native_epoch(conn, master):
    conn.execute("create table if not exists ro_individual_epoch "
                 "(singleton integer primary key check(singleton=1), master_hash text not null)")
    conn.execute("insert or ignore into ro_individual_epoch values(1,?)", (digest(master),))
    check_native_epoch(conn, master)


def check_native_epoch(conn, master):
    row = conn.execute("select master_hash from ro_individual_epoch where singleton=1").fetchone()
    if not row or not secrets.compare_digest(row[0], digest(master)):
        raise ValueError("Individual credential epoch differs from the installation")


def ensure_roster(conn):
    conn.execute(f"""create table if not exists {ROSTER} (
        id text not null, vless_uuid text not null, legacy_allowed integer not null,
        confirmed_at integer not null default 0,
        primary key(id, vless_uuid)
    )""")


def initialize(conn, state, legacy):
    # The allowlist is populated only once. Restarting or rolling back from
    # v126 must never re-enable a previously retired shared credential.
    conn.execute("begin immediate")
    conn.execute(f"""create table if not exists {META} (
        singleton integer primary key check(singleton=1), master_hash text not null, legacy_hash text not null
    )""")
    ensure_roster(conn)
    row = conn.execute(f"select master_hash, legacy_hash from {META} where singleton=1").fetchone()
    if row is None:
        if not os.path.lexists(state / MASTER):
            create_master(state / MASTER)
        master = master_for(state)
        if not legacy or master == legacy:
            raise ValueError("The bridge requires distinct legacy and v126 secrets")
        conn.execute(f"insert into {META} values (1, ?, ?)", (digest(master), digest(legacy)))
        conn.execute(f"""insert into {ROSTER} (id, vless_uuid, legacy_allowed)
            select id, vless_uuid, 1 from routers where coalesce(deleted_at, 0)=0 and vless_uuid<>''""")
        return master
    return verified_master(conn, state, legacy)


def verified_master(conn, state, legacy):
    master = master_for(state)
    row = conn.execute(f"select master_hash, legacy_hash from {META} where singleton=1").fetchone()
    if row is None or tuple(row) != (digest(master), digest(legacy)):
        raise ValueError("Router Orchestrator credential epoch differs from the original bridge")
    return master


def authorize(conn, router_id, authorization, legacy, master, https):
    if (not isinstance(router_id, str)
            or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?", router_id)
            or not authorization.startswith("Bearer ")):
        return None, False
    token = authorization[7:].strip()
    if not token.isascii() or not 1 <= len(token) <= 256:
        return None, False
    row = active(conn, router_id)
    if row is None or not row["vless_uuid"]:
        return None, False
    if https and hmac.compare_digest(token, scoped(row, master)):
        return row, True
    if not legacy or not hmac.compare_digest(token.encode(), legacy.encode()):
        return None, False
    entry = conn.execute(
        f"select m.legacy_allowed from {ROSTER} m join routers r on r.id=m.id and r.vless_uuid=m.vless_uuid "
        "where m.id=? and m.vless_uuid=? and m.confirmed_at=0 and r.heartbeat_requires_identity=0",
        (router_id, row["vless_uuid"]),
    ).fetchone()
    return (row if entry and type(entry[0]) is int and entry[0] == 1 else None), False


def confirm(conn, row):
    conn.execute(f"""insert into {ROSTER} (id, vless_uuid, legacy_allowed, confirmed_at)
        values (?, ?, 0, ?) on conflict(id, vless_uuid)
        do update set legacy_allowed=0, confirmed_at=excluded.confirmed_at
        where {ROSTER}.confirmed_at=0""",
        (row["id"], row["vless_uuid"], int(time.time())),
    )


def inventory(conn):
    return [dict(row) for row in conn.execute(f"""select r.id, r.ssh_entry_port,
        coalesce(m.confirmed_at, 0) as confirmed_at, coalesce(m.legacy_allowed, 0) as legacy_allowed
        from routers r left join {ROSTER} m on m.id=r.id and m.vless_uuid=r.vless_uuid
        where coalesce(r.deleted_at, 0)=0 order by r.id""")]


def main():
    # This private CLI is invoked over the operator's local Docker socket.
    # stdout is parsed by the operator tool, never exposed by the HUB HTTP API.
    state = Path(os.environ.get("OWRT_REMOTE_STATE_DIR", "/var/lib/owrt-remote"))
    database = Path(os.environ.get("OWRT_REMOTE_DB", str(state / "hub.db")))
    legacy = legacy_for(state)
    query = sys.argv[1:]
    with closing(sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        if conn.execute("select 1 from sqlite_master where name=?", (META,)).fetchone():
            master = verified_master(conn, state, legacy)
        else:
            master = master_for(state)
            check_native_epoch(conn, master)
            if query != ["status"]:
                raise ValueError("This installation already uses individual credentials")
        if query == ["status"]:
            result = inventory(conn)
        elif len(query) == 2 and query[0] == "credentials":
            row = active(conn, query[1])
            if row is None or not row["vless_uuid"] or not row["ssh_vless_uuid"]:
                raise ValueError("Missing or incomplete Router Orchestrator router identity")
            result = dict(row, token=scoped(row, master), legacy_hash=digest(legacy),
                          public_url=os.environ.get("OWRT_REMOTE_PUBLIC_URL", ""))
        else:
            raise ValueError("Unsupported transition operation")
    print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except (OSError, sqlite3.Error, ValueError):
        sys.exit("Router Orchestrator credential bridge unavailable or state identity differs")
