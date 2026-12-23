#!/usr/bin/env python3
"""Replace only the Router Orchestrator HUB from a pinned, clean v126 checkout."""
import argparse
import base64
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import tarfile
import time
import uuid
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler

ROOT = Path("/opt/router-orchestrator")
SOURCE = Path(__file__).resolve().parents[1]
HUB = "router-orchestrator-hub"
PEERS = ("router-orchestrator-xray", "router-orchestrator-nginx")
XCONFIG = Path("/etc/xray/owrt-remote.json")
ADAPTER = Path("/run/router-orchestrator/control.sock")
ADAPTER_UNIT = "router-orchestrator-host-adapter.service"
LOCK = "/run/lock/belt-agent-token-migration.lock"
OLD_TAG = "router-orchestrator-hub:unified-7ff2cf43e2b4"
OLD_SOURCE = "7518228147dd54164bdbbdd5266ee2158429c7d0ad3585467a5e97fd7c04d4b2"
BRIDGE_REV = "daca8a5d35b7dbaf9959a379d19ed986aa942cc2"
BRIDGE_SOURCE = "3d5410dae5748e5e20e9c5c3b74d8175a3cd3496875fe8b82583aa825544d890"
BRIDGE_TAG = "router-orchestrator-hub:belt-token-bridge-" + BRIDGE_REV[:12]
BRIDGE_TOOL = "/opt/owrt-remote/belt_token_bridge.py"
IMAGE_LABEL = "org.router-orchestrator.hub-source-sha256"
REV_LABEL = "org.opencontainers.image.revision"
NO_PROXY = build_opener(ProxyHandler({}))


COMPOSE_TARGET = None
STATE_DIRECTORY = None
EXPECT_HOLD_DISABLED = False


def load_installation(path):
    """Privileged settings are accepted only from an explicitly selected root-owned file."""
    global ROOT, HUB, PEERS, XCONFIG, ADAPTER, ADAPTER_UNIT, COMPOSE_TARGET, STATE_DIRECTORY
    if not path.is_absolute() or path!=path.resolve():
        raise Stop("Use an absolute installation configuration without symlinks")
    for parent in path.parents:
        info=parent.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:
            raise Stop("Untrusted installation configuration directory")
    with os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)) as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o022 or info.st_size>16384:
            raise Stop("Untrusted installation configuration file")
        cfg=json.load(stream)
    keys={"root","hub","xray","nginx","xray_config","adapter_socket","adapter_unit"}
    if cfg.keys()-{"compose_target", "state"}!=keys:
        raise Stop("Unexpected installation settings")
    for key in ("hub","xray","nginx","adapter_unit"):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}",cfg[key]):
            raise Stop("Invalid service name")
    paths=[Path(cfg[key]) for key in ("root","xray_config","adapter_socket")]
    if not all(p.is_absolute() and ".." not in p.parts for p in paths):
        raise Stop("Invalid installation path")
    ROOT,XCONFIG,ADAPTER=paths
    HUB,PEERS,ADAPTER_UNIT=cfg["hub"],(cfg["xray"],cfg["nginx"]),cfg["adapter_unit"]
    if len(set((HUB,*PEERS)))!=3:
        raise Stop("Service names must be distinct")
    STATE_DIRECTORY = Path(cfg["state"]) if "state" in cfg else None
    if STATE_DIRECTORY and (not STATE_DIRECTORY.is_absolute() or STATE_DIRECTORY != STATE_DIRECTORY.resolve()
                            or STATE_DIRECTORY == ROOT or STATE_DIRECTORY in ROOT.parents):
        raise Stop("State must be a dedicated absolute path outside any ancestor of the installation root")
    COMPOSE_TARGET=Path(cfg["compose_target"]) if cfg.get("compose_target") else None
    if COMPOSE_TARGET and (not COMPOSE_TARGET.is_absolute() or ROOT not in COMPOSE_TARGET.parents
                           or ".." in COMPOSE_TARGET.parts):
        raise Stop("Compose target must belong to this installation")


class Stop(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Stop(reason)


def run(*argv, show=False):
    result = subprocess.run(argv, text=True, stdout=None if show else subprocess.PIPE,
                            stderr=None if show else subprocess.PIPE, check=False)
    require(result.returncode == 0, f"{argv[0]} {argv[1]} failed (exit {result.returncode})")
    return result.stdout


def docker_json(*argv):
    return json.loads(run("docker", *argv))


def image(reference, revision=None, source=None):
    item, = docker_json("image", "inspect", reference)
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", item["Id"]), "Invalid image ID")
    if revision:
        labels = item["Config"]["Labels"] or {}
        require(item["Architecture"] == "amd64" and labels.get(REV_LABEL) == revision
                and labels.get(IMAGE_LABEL) == source, "HUB image provenance differs from the reviewed build")
    return item


def compose(settings, *argv, baseline, show=False):
    target, checksum, link = compose_snapshot()
    require(checksum == baseline["files"][str(ROOT / "docker-compose.yml")]
            and link == baseline.get("compose_link"), "Router Orchestrator Compose file or symlink changed")
    return run("docker", "compose", "--project-directory", str(ROOT), "-f",
               str(target), "--env-file", str(settings), *argv, show=show)


def stream_hash(stream):
    checksum = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        checksum.update(chunk)
    return checksum.hexdigest()


def contents_hash(path):
    with path.open("rb") as stream:
        return stream_hash(stream)


def file_identity(info):
    return [info.st_dev, info.st_ino, info.st_ctime_ns]


def compose_snapshot():
    entry = ROOT / "docker-compose.yml"
    info = entry.lstat()
    link = None
    target = entry
    if stat.S_ISLNK(info.st_mode):
        require(info.st_uid == 0, "Router Orchestrator Compose symlink must be owned by root")
        destination = os.readlink(entry)
        target = entry.parent / destination
        # This is the live entry point installed by Router Orchestrator's deploy/apply_belt.py.
        require(target == (COMPOSE_TARGET or ROOT / "src/deploy/docker-compose.yml"),
                "Router Orchestrator Compose symlink must point to the installed src/deploy/docker-compose.yml")
        link = {"destination": destination, "entry": file_identity(info), "target": str(target)}
    for directory in reversed(target.parents):
        parent = directory.lstat()
        protected = not parent.st_mode & 0o022 or (directory in ROOT.parents and parent.st_mode & stat.S_ISVTX)
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and protected,
                f"Untrusted Router Orchestrator Compose directory: {directory}")
    expected = target.lstat()
    require(stat.S_ISREG(expected.st_mode) and expected.st_uid == 0 and not expected.st_mode & 0o022,
            f"Router Orchestrator Compose target must be a root-owned regular file writable only by root: {target}")
    with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        identity = file_identity(expected)
        require(file_identity(os.fstat(stream.fileno())) == identity, "Router Orchestrator Compose target changed before reading")
        checksum = stream_hash(stream)
        require(file_identity(os.fstat(stream.fileno())) == identity, "Router Orchestrator Compose target changed while reading")
    require(file_identity(target.lstat()) == identity and file_identity(entry.lstat()) == file_identity(info),
            "Router Orchestrator Compose file or symlink changed while reading")
    if link is not None:
        link["target_identity"] = identity
    return target, checksum, link


def check_adapter_socket():
    if ADAPTER.is_socket():
        return
    require(not ADAPTER.exists() and not ADAPTER.is_symlink(),
            f"Host Adapter control path is not a Unix socket: {ADAPTER}")
    properties = ("LoadState", "ActiveState", "UnitFileState")
    try:
        result = subprocess.run(["systemctl", "show", *(f"--property={key}" for key in properties), ADAPTER_UNIT],
                                capture_output=True, text=True, timeout=5, check=False)
        states = [line for line in result.stdout.splitlines()
                  if line.partition("=")[0] in properties and line.partition("=")[2]]
    except (OSError, subprocess.TimeoutExpired):
        states = []
    detail = ", ".join(states) if states else f"check systemctl status {ADAPTER_UNIT}"
    raise Stop(f"Host Adapter control socket is missing: {ADAPTER} ({ADAPTER_UNIT}: {detail})")


def invariants():
    check_adapter_socket()
    state = STATE_DIRECTORY or ROOT / "data"
    hold = state / ".xray-maintenance-hold"
    files = [hold, XCONFIG]
    if EXPECT_HOLD_DISABLED:
        require(state.is_dir() and not state.is_symlink(), "Invalid HUB state directory")
        try:
            hold.lstat()
        except FileNotFoundError:
            files = [XCONFIG]
        else:
            raise Stop("Expected disabled Xray maintenance HOLD, but the path exists")
    for path in files:
        require(path.is_file() and not path.is_symlink(), f"Required Router Orchestrator file must be intact: {path}")
    _, checksum, link = compose_snapshot()
    peers = docker_json("inspect", *PEERS)
    require(all(item["State"]["Running"] for item in peers), "Existing Xray and nginx must be running")
    checksums = {str(p): contents_hash(p) for p in files}
    if EXPECT_HOLD_DISABLED:
        checksums[str(hold)] = None  # Explicit absence survives checkpoint JSON round trips.
    checksums[str(ROOT / "docker-compose.yml")] = checksum
    snapshot = {"files": checksums, "peers": [[p["Id"], p["Image"], p["State"]["Pid"]] for p in peers]}
    if link is not None:
        snapshot["compose_link"] = link
    return snapshot


def db_snapshot(state):
    database = state / "hub.db"
    require(database.is_file() and not database.is_symlink(), "Router Orchestrator SQLite state is missing")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        require(db.execute("pragma integrity_check").fetchall() == [("ok",)], "SQLite integrity check failed")
        require(db.execute("select 1 from sqlite_master where type='table' and name='router_logs'").fetchone(),
                "Router Orchestrator Global Logs archive is missing")
        db.execute("begin")
        columns = {row[1] for row in db.execute("pragma table_info(routers)")}
        identity_required = "heartbeat_requires_identity" if "heartbeat_requires_identity" in columns else "0"
        rows = db.execute("select id, vless_uuid, ssh_vless_uuid, ssh_entry_port, last_seen "
                          f", {identity_required} from routers where coalesce(deleted_at,0)=0 order by id").fetchall()
        tables = {name for name, in db.execute("select name from sqlite_master where type='table'")}
        epoch = None
        grants = {}
        meta, migration = "belt_agent_token_migration_meta", "belt_agent_token_migration"
        native = "ro_individual_epoch" in tables
        require(not (native and meta in tables), "Ambiguous credential epoch")
        require((meta in tables or native) == (migration in tables), "Incomplete Router Orchestrator credential epoch")
        if meta in tables:
            epochs = db.execute(f"select singleton, master_hash, legacy_hash from {meta}").fetchall()
            require(len(epochs) == 1 and epochs[0][0] == 1
                    and all(isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) for value in epochs[0][1:])
                    and epochs[0][1] != epochs[0][2], "Invalid Router Orchestrator credential epoch")
            epoch = list(epochs[0][1:])
        if native:
            records = db.execute("select singleton,master_hash from ro_individual_epoch").fetchall()
            require(len(records)==1 and records[0][0]==1 and re.fullmatch(r"[a-f0-9]{64}",records[0][1]),
                    "Invalid individual credential epoch")
            epoch = [records[0][1], "individual"]
        if epoch is not None:
            for name, identity, legacy, confirmed in db.execute(
                    f"select id, vless_uuid, legacy_allowed, confirmed_at from {migration}"):
                require((not native or legacy==0) and type(legacy) is int and type(confirmed) is int
                        and ((legacy == 1 and confirmed == 0) or (legacy == 0 and confirmed > 0)),
                        f"Invalid Router Orchestrator credential state for {name}")
                require((name, identity) not in grants, "Duplicate Router Orchestrator credential grant")
                grants[name, identity] = [legacy, confirmed]
        roster = {}
        for name, identity, ssh_identity, ssh_port, last_seen, requires_identity in rows:
            require(isinstance(name, str) and bool(name) and name not in roster
                    and all(isinstance(value, str) and str(uuid.UUID(value)) == value
                            for value in (identity, ssh_identity))
                    and type(ssh_port) is int and 0 <= ssh_port <= 65535, "Invalid Router Orchestrator router identity")
            auth = grants.get((name, identity), [0, 0])
            if epoch is not None:
                compatible = (requires_identity == 0 if auth[0] else
                              bool(auth[1]) == bool(last_seen) and (auth[1] or requires_identity == 1))
                require(compatible, f"Router Orchestrator credential state disagrees with registration for {name}")
            roster[name] = {"uuid": identity, "ssh_uuid": ssh_identity, "ssh_entry_port": ssh_port,
                            "legacy_allowed": auth[0], "confirmed_at": auth[1]}
        return {"epoch": epoch, "routers": roster}


def atomically(path, data):
    fd, pending = tempfile.mkstemp(prefix=".belt-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(pending).unlink(missing_ok=True)


def save_json(path, value):
    atomically(path, json.dumps(value).encode() + b"\n")


def settings_for(checkpoint, name, old, target, model, baseline):
    updated, count = re.subn(rb"(?m)^RO_HUB_IMAGE=[^\r\n]*$", b"RO_HUB_IMAGE=" + target.encode(), old)
    require(count == 1, "Exactly one RO_HUB_IMAGE assignment is required")
    settings = checkpoint / (name + ".env")
    atomically(settings, updated)
    result = json.loads(compose(settings, "config", "--format", "json", baseline=baseline))
    require(result["services"]["hub"]["image"] == target, "Compose image override failed")
    result["services"]["hub"]["image"] = model["services"]["hub"]["image"]
    require(model == result, "The resolved Compose model must change only the HUB image")
    return settings


def wait_health(port, expected_image, expected_source, origin):
    deadline = time.monotonic() + 105
    while time.monotonic() < deadline:
        try:
            endpoints = (f"http://127.0.0.1:{port}", origin)
            for endpoint in endpoints:
                url = endpoint.rstrip("/") + "/health?panel-update=1"
                with NO_PROXY.open(url, timeout=3) as response:
                    health = json.load(response)
                    if response.geturl() != url or health.get("ok") is not True or health.get("revision") != expected_source:
                        break
            else:
                item, = docker_json("inspect", HUB)
                if item["State"]["Running"] and item["Image"] == expected_image:
                    return
        except (OSError, ValueError, Stop):
            pass
        time.sleep(2)
    raise Stop("HUB health or running image did not match the reviewed build")


def recreate(settings, baseline):
    compose(settings, "up", "-d", "--no-deps", "--no-build", "--pull", "never",
            "--force-recreate", "hub", baseline=baseline, show=True)


def compare_rosters(before, after, *, allow_confirmation=False):
    require(before["routers"].keys() == after["routers"].keys(), "Router Orchestrator router roster changed")
    if before["epoch"] is not None:
        require(before["epoch"] == after["epoch"], "Router Orchestrator credential epoch changed")
    for name, previous in before["routers"].items():
        current = after["routers"][name]
        require(all(previous[key] == current[key] for key in ("uuid", "ssh_uuid", "ssh_entry_port")),
                f"Router Orchestrator router identity changed for {name}")
        # v119 has no epoch. Its initial frozen roster is created by v126.
        if before["epoch"] is None:
            continue
        old_auth = previous["legacy_allowed"], previous["confirmed_at"]
        new_auth = current["legacy_allowed"], current["confirmed_at"]
        confirmed_now = allow_confirmation and old_auth[1] == 0 and new_auth[0] == 0 and new_auth[1] > 0
        require(old_auth == new_auth or confirmed_now, f"Router Orchestrator credential state changed for {name}")


def check_status(status, snapshot):
    expected = [{"id": name, **{key: row[key] for key in ("ssh_entry_port", "confirmed_at", "legacy_allowed")}}
                for name, row in snapshot["routers"].items()]
    require(snapshot["epoch"] is not None and isinstance(status, list)
            and all(isinstance(row, dict) and isinstance(row.get("id"), str)
                    and all(type(row.get(key)) is int for key in ("ssh_entry_port", "confirmed_at", "legacy_allowed"))
                    for row in status)
            and sorted(status, key=lambda row: row["id"]) == expected,
            "Running HUB credential roster differs from SQLite")


def verify_roster(state, expected):
    for _ in range(3):
        before = db_snapshot(state)
        compare_rosters(expected, before, allow_confirmation=True)
        status = json.loads(run("docker", "exec", HUB, "python", BRIDGE_TOOL, "status"))
        after = db_snapshot(state)
        compare_rosters(before, after, allow_confirmation=True)
        if before == after:
            check_status(status, after)
            return
    raise Stop("Router Orchestrator credential roster changed repeatedly during verification")


def rehearse_images(state, versions, roster):
    # Both processes see the same disposable copy. The rollback image must boot
    # on the schema left by the candidate, with the original credential epoch.
    program = """import json, subprocess, sys, time, urllib.request
process = subprocess.Popen([sys.executable, '/opt/owrt-remote/owrt-remote-hub.py',
                            'serve', '--host', '127.0.0.1', '--port', '18088'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    deadline = time.monotonic() + 70
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with urllib.request.urlopen('http://127.0.0.1:18088/health?panel-update=1', timeout=2) as reply:
                status = json.load(reply)
            if status.get('ok') and status.get('revision') == sys.argv[1]:
                break
        except (OSError, ValueError):
            pass
        time.sleep(0.5)
    else:
        sys.exit('HUB rehearsal health failed')
    print(subprocess.check_output([sys.executable, '/opt/owrt-remote/belt_token_bridge.py', 'status'], text=True))
finally:
    process.terminate()
    process.wait(timeout=10)
"""
    for target, source in versions:
        status = json.loads(run("docker", "run", "--rm", "--network", "none", "--read-only",
                                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                                "--env", "OWRT_REMOTE_RUNTIME=docker",
                                "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
                                "--mount", f"type=bind,source={state},target=/var/lib/owrt-remote",
                                target, "python", "-c", program, source))
        snapshot = db_snapshot(state)
        compare_rosters(roster, snapshot)
        check_status(status, snapshot)


def verified_backup(checkpoint, state, images, versions=()):
    archive = checkpoint / "state.tar"
    flags = ("--acls", "--xattrs", "--numeric-owner")
    run("tar", *flags, "--one-file-system", "-C", str(state), "-cpf", str(archive), ".")
    with tempfile.TemporaryDirectory(prefix="restore-check-", dir=checkpoint) as restore:
        run("tar", *flags, "-C", restore, "-xpf", str(archive))
        run("diff", "-qr", "--no-dereference", str(state), restore)
        roster = db_snapshot(Path(restore))
        if versions:
            rehearse_images(Path(restore), versions, roster)
    archive_paths = [archive]
    for name, tag in images.items():
        path = checkpoint / (name + "-image.tar")
        run("docker", "image", "save", "-o", str(path), tag)
        archive_paths.append(path)
    for path in archive_paths:
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
    save_json(checkpoint / "archives.json", {p.name: contents_hash(p) for p in archive_paths})
    return roster


def port_and_mount(item):
    variables = dict(entry.split("=", 1) for entry in item["Config"]["Env"])
    matches = [mount for mount in item["Mounts"] if mount["Destination"] == "/var/lib/owrt-remote"]
    state = STATE_DIRECTORY or ROOT / "data"
    require(len(matches) == 1 and matches[0]["Type"] == "bind" and matches[0]["RW"]
            and matches[0]["Source"] == str(state) and state.is_dir() and not state.is_symlink(),
            "Router Orchestrator state mount differs from the reviewed layout")
    url = urlsplit(variables.get("OWRT_REMOTE_PUBLIC_URL", ""))
    require(url.scheme == "https" and url.hostname and not url.username and not url.password
            and url.path in ("", "/") and not url.query and not url.fragment,
            "The live HUB must use its existing canonical HTTPS origin")
    port = int(variables.get("OWRT_REMOTE_PORT", "8088"))
    require(1 <= port <= 65535 and variables.get("OWRT_REMOTE_BIND") == "127.0.0.1",
            "The live HUB backend must listen on loopback")
    return port, state, variables


def finish(checkpoint, phase, settings):
    current = (ROOT / ".env").read_bytes()
    require(any(current == (checkpoint / name).read_bytes() for name in ("previous.env", "candidate.env", "rollback.env")),
            "The active .env changed outside this upgrade")
    atomically(ROOT / ".env", settings.read_bytes())
    atomically(checkpoint / "phase", (phase + "\n").encode())


def rollback(checkpoint, record, *, previous=False, expected=None):
    name = "previous" if previous else "rollback"
    target = record[name]
    require(invariants() == record["invariants"], "HOLD, Xray, nginx or Compose changed during the operation")
    state = STATE_DIRECTORY or ROOT / "data"
    before = db_snapshot(state)
    if expected is not None:
        compare_rosters(expected, before, allow_confirmation=True)
    settings = checkpoint / (name + ".env")
    recreate(settings, record["invariants"])
    fallback = OLD_SOURCE if previous else BRIDGE_SOURCE
    wait_health(record["port"], target, record.get(name + "_source", fallback), record["origin"])
    if not previous or record.get("previous_source", OLD_SOURCE) != OLD_SOURCE:
        verify_roster(state, before)
    else:
        compare_rosters(before, db_snapshot(state))
    require(invariants() == record["invariants"], "HOLD, Xray, nginx or Compose changed during rollback")
    finish(checkpoint, "rolled-back", settings)


def verified_release(path, state, revision):
    sys.path.insert(0, str(SOURCE / "docker/hub"))
    from belt_release import ASSETS, verify, verify_asset
    key = state / "belt-agent-public-key.pem"
    raw = (path / "belt-release.json").read_bytes()
    signature = (path / "belt-release.json.sig").read_bytes()
    marker = state / "belt-hub-release.json"
    previous = json.loads(marker.read_text()) if marker.exists() else {}
    data = verify(raw, signature, key, minimum=previous.get("sequence", 0),
                  previous_digest=previous.get("sha256"))
    require(data["revision"] == revision, "Signed HUB does not match the reviewed Git SHA")
    for name in ASSETS:
        require((path / name).is_file() and not (path / name).is_symlink(), "Invalid signed release asset")
        verify_asset(data, path / name)
    policy = path / "host-requirements.json"
    require(policy.read_bytes() == (SOURCE / "deploy/belt/host-requirements.json").read_bytes(),
            "Signed host requirements differ from the checkout")
    return data, {"sequence": data["sequence"], "sha256": hashlib.sha256(raw).hexdigest()}


def signed_image(path, state, revision, source_hash):
    data, marker = verified_release(path, state, revision)
    from belt_release import verify_asset
    archive = path / "belt-hub.tar.gz"
    with tempfile.TemporaryDirectory(prefix="ro-verify-", dir=ROOT) as folder:
        save_json(Path(folder) / ".ro-stage.json", {
            "purpose": "verify-hub-image", "directory": Path(folder).name,
            "asset": data["assets"][archive.name],
        })
        private = Path(folder) / archive.name
        shutil.copyfile(archive, private)
        verify_asset(data, private)
        run("docker", "load", "--input", str(private), show=True)
    identity = image(data["docker_image_id"], revision, source_hash)["Id"]
    require(identity == data["docker_image_id"], "Loaded Docker image differs from the signed candidate")
    return identity, marker


def activate_catalogue(path, state, revision, source_hash, baseline, port, origin):
    """Finish the catalogue phase only after the signed HUB is committed."""
    data, marker = verified_release(path, state, revision)
    require(json.loads((state / "belt-hub-release.json").read_bytes()) == marker,
            "HUB high-water mark does not match the signed release")
    wait_health(port, data["docker_image_id"], source_hash, origin)
    require(invariants() == baseline, "HOLD, Xray, nginx or Compose changed before catalogue activation")
    from belt_release import ASSETS
    # Use a private temporary archive on the installation filesystem. Only the
    # HUB user writes the release cache; the container validates every byte.
    with tempfile.TemporaryFile(dir=ROOT) as delivery:
        with tarfile.open(fileobj=delivery, mode="w") as archive:
            for name in ("belt-release.json", "belt-release.json.sig", *ASSETS):
                require((path / name).is_file() and not (path / name).is_symlink(), "Invalid signed release delivery")
                archive.add(path / name, arcname=name, recursive=False)
        delivery.seek(0)
        subprocess.run(["docker", "exec", "-i", "-u", "23088:23088", "-w", "/opt/owrt-remote", HUB,
                        "python", "-B", "/opt/owrt-remote/belt_catalogue_activation.py",
                        "--sequence", str(marker["sequence"]), "--digest", marker["sha256"]],
                       stdin=delivery, check=True, timeout=300)
    # Verify the real HTTP contract, including public reverse proxy/TLS.
    raw = (path / "belt-release.json").read_bytes()
    signature = (path / "belt-release.json.sig").read_bytes()
    for endpoint in (f"http://127.0.0.1:{port}", origin):
        url = endpoint.rstrip("/") + "/api/belt-release/catalog"
        with NO_PROXY.open(url, timeout=8) as response:
            payload = response.read(24577)
            require(len(payload) <= 24576, "HUB HTTP catalogue proof exceeds size limit")
            proof = json.loads(payload)
            require(response.geturl() == url
                    and base64.b64decode(proof["catalog"], validate=True) == raw
                    and base64.b64decode(proof["signature"], validate=True) == signature,
                    "HUB HTTP catalogue proof differs from the signed release")
    require(invariants() == baseline, "HOLD, Xray, nginx or Compose changed during catalogue activation")
    print(f"Catalogue {marker['sequence']} verified through local and public HUB. Agents unchanged.", flush=True)


def finish_catalogue(args, state, source_hash, baseline, port, origin):
    try:
        activate_catalogue(args.release.absolute(), state, args.revision, source_hash, baseline, port, origin)
    except (Exception, KeyboardInterrupt) as error:
        raise Stop("HUB committed; catalogue activation or HTTP verification incomplete. "
                   "Repeat the same signed upgrade command to resume without restarting HUB. "
                   + str(error)) from None


def upgrade(args):
    require(re.fullmatch(r"[a-f0-9]{40}", args.revision or ""), "Supply the reviewed --revision")
    require(run("git", "-C", str(SOURCE), "rev-parse", "HEAD").strip() == args.revision
            and not run("git", "-C", str(SOURCE), "status", "--porcelain").strip(),
            "Use a clean checkout at the exact reviewed revision")
    current, = docker_json("inspect", HUB)
    require(current["State"]["Running"], "Expected a running Router Orchestrator HUB")
    port, state, variables = port_and_mount(current)
    baseline = invariants()

    origin = variables["OWRT_REMOTE_PUBLIC_URL"]
    previous = image(current["Image"])
    legacy = current["Config"]["Image"] == OLD_TAG
    labels = previous["Config"]["Labels"] or {}
    previous_source = OLD_SOURCE if legacy else labels.get(IMAGE_LABEL, "")
    require(re.fullmatch(r"[a-f0-9]{64}", previous_source) and
            (legacy or re.fullmatch(r"[a-f0-9]{40}", labels.get(REV_LABEL, ""))),
            "Running Router Orchestrator HUB does not identify a reviewed Docker build")
    wait_health(port, current["Image"], previous_source, origin)
    roster = db_snapshot(state)
    native = bool(roster["epoch"] and roster["epoch"][1] == "individual")
    require(native or bool(variables.get("OWRT_REMOTE_AGENT_TOKEN")) or (state / "agent.token").is_file(),
            "Original credential is unavailable")
    if not legacy:
        require((roster["epoch"] and roster["epoch"][1] == "individual" or (state / "agent.token").is_file()) and not variables.get("OWRT_REMOTE_AGENT_TOKEN"),
                "The isolated upgrade rehearsal requires the original Router Orchestrator agent.token file")
        verify_roster(state, roster)
    recovery = image(args.bridge_image, BRIDGE_REV, BRIDGE_SOURCE) if legacy else previous
    recovery_source = BRIDGE_SOURCE if legacy else previous_source
    settings = ROOT / ".env"
    require(settings.is_file() and not settings.is_symlink(), "Expected the original Router Orchestrator .env")
    old = settings.read_bytes()
    model = json.loads(compose(settings, "config", "--format", "json", baseline=baseline))
    require(image(model["services"]["hub"]["image"])["Id"] == current["Image"],
            "Live HUB image differs from the resolved Compose model")
    current_hash = current["Config"]["Labels"].get("com.docker.compose.config-hash")
    require(bool(current_hash) and compose(settings, "config", "--hash", "hub", baseline=baseline).split() == ["hub", current_hash],
            "Live HUB configuration differs from the existing Compose settings")
    source_hash = contents_hash(SOURCE / "vps/owrt-remote-hub.py")
    release_marker = None
    if getattr(args, "activate_catalogue", False):
        manifest, marker = verified_release(args.release.absolute(), state, args.revision)
        current_marker = state / "belt-hub-release.json"
        if (current["Image"] == manifest["docker_image_id"] and current_marker.is_file()
                and json.loads(current_marker.read_bytes()) == marker):
            wait_health(port, current["Image"], source_hash, origin)
            print("HUB already committed. Resuming catalogue activation without restart.", flush=True)
            finish_catalogue(args, state, source_hash, baseline, port, origin)
            return
    if getattr(args, "release", None):
        run(sys.executable, str(SOURCE / "tools/belt_host_preflight.py"), show=True)
        candidate, release_marker = signed_image(args.release.absolute(), state, args.revision, source_hash)
    else:
        tag = "router-orchestrator-hub:v126-r10-" + args.revision[:12]
        run("docker", "build", "--platform", "linux/amd64", "-f", str(SOURCE / "docker/hub/Dockerfile"),
            "--build-arg", "HUB_SOURCE_SHA256=" + source_hash, "--build-arg", "HUB_GIT_SHA=" + args.revision,
            "-t", tag, str(SOURCE), show=True)
        candidate = image(tag, args.revision, source_hash)["Id"]
    state_size = int(run("du", "-sb", str(state)).split()[0])
    require(shutil.disk_usage(ROOT).free > state_size * 2 + recovery["Size"] + previous["Size"] + 32 * 1024**2,
            "Not enough space for the backup and verification copy")

    checkpoint = Path(tempfile.mkdtemp(prefix="v126-checkpoint.", dir=ROOT))
    print(f"Checkpoint {checkpoint}", flush=True)
    record = {"port": port, "origin": origin, "invariants": baseline, "previous": current["Image"],
              "candidate": candidate, "rollback": recovery["Id"], "previous_source": previous_source,
              "rollback_source": recovery_source}
    # Keep the original tagged Compose setting for a pre-cutover recovery.
    atomically(checkpoint / "previous.env", old)
    next_settings = settings_for(checkpoint, "candidate", old, candidate, model, baseline)
    settings_for(checkpoint, "rollback", old, recovery["Id"], model, baseline)
    save_json(checkpoint / "upgrade.json", record)
    require(settings.read_bytes() == old and invariants() == baseline
            and docker_json("inspect", HUB)[0]["Id"] == current["Id"], "Router Orchestrator changed during preflight")
    print(f"Preflight passed: running {current['Image']}; candidate {candidate}; rollback {recovery['Id']}. "
          "HOLD, Compose, Host Adapter, Xray and nginx checked.", flush=True)

    candidate_attempted = False
    before_upgrade = roster
    try:
        atomically(checkpoint / "phase", b"stopping\n")
        compose(checkpoint / "previous.env", "stop", "hub", baseline=baseline, show=True)
        require(not docker_json("inspect", HUB)[0]["State"]["Running"], "Failed to stop the SQLite writer")
        images = {"previous": current["Image"]}
        if legacy:
            images["bridge"] = recovery["Id"]
        versions = () if legacy else ((candidate, source_hash), (recovery["Id"], recovery_source))
        roster = verified_backup(checkpoint, state, images, versions)
        compare_rosters(before_upgrade, roster, allow_confirmation=True)
        atomically(checkpoint / "phase", b"candidate\n")
        candidate_attempted = True
        recreate(next_settings, baseline)
        wait_health(port, candidate, source_hash, origin)
        verify_roster(state, roster)
        require(invariants() == baseline, "HOLD, Xray, nginx or Compose changed during the operation")
        if release_marker:
            marker = state / "belt-hub-release.json"
            save_json(marker, release_marker)
            os.chmod(marker, 0o644)  # Non-secret high-water metadata read by the HUB.
        finish(checkpoint, "committed", next_settings)
    except (Exception, KeyboardInterrupt):
        print("Upgrade stopped. Returning the HUB to a compatible image.", file=sys.stderr, flush=True)
        try:
            rollback(checkpoint, record, previous=not candidate_attempted, expected=roster)
        except (Exception, KeyboardInterrupt) as error:
            raise Stop(f"Automatic rollback could not be verified. Preserve live state and use {checkpoint}. {error}") from None
        print("Automatic HUB rollback verified", file=sys.stderr, flush=True)
        raise
    print("v126 HUB ready. Offline routers retain their rostered shared token. Token changes are a separate step.")
    if getattr(args, "activate_catalogue", False):
        finish_catalogue(args, state, source_hash, baseline, port, origin)


def manual_rollback(path):
    require(path.parent == ROOT and path.name.startswith("v126-checkpoint.") and not path.is_symlink(),
            "Use the checkpoint printed by this command")
    phase = (path / "phase").read_text().strip()
    require(phase in {"stopping", "candidate", "committed"}, "Checkpoint has no rollback pending or available")
    record = json.loads((path / "upgrade.json").read_text())
    current = (ROOT / ".env").read_bytes()
    require(any(current == (path / name).read_bytes() for name in ("previous.env", "candidate.env", "rollback.env")),
            "The active .env no longer belongs to this checkpoint")
    rollback(path, record, previous=phase == "stopping")
    print("HUB rollback verified")


def interrupt(*_):
    raise KeyboardInterrupt


def main():
    global SOURCE, EXPECT_HOLD_DISABLED
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision")
    parser.add_argument("--release", type=Path, help="Local verified Router Orchestrator release directory")
    parser.add_argument("--bridge-image", default=BRIDGE_TAG)
    parser.add_argument("--accept-read-only-logs", action="store_true")
    parser.add_argument("--rollback", type=Path, metavar="CHECKPOINT")
    parser.add_argument("--installation",type=Path,help="Owner-reviewed installation JSON")
    parser.add_argument("--expect-hold-disabled", action="store_true",
                        help="Require absent Xray HOLD throughout upgrade or rollback")
    parser.add_argument("--activate-catalogue", action="store_true",
                        help="Activate and verify the same signed catalogue after HUB commit; safe to repeat")
    parser.add_argument("--release-source", type=Path,
                        help="Separate clean checkout of the signed revision for --release")
    args = parser.parse_args()
    EXPECT_HOLD_DISABLED = args.expect_hold_disabled
    if args.activate_catalogue and (not args.release or args.rollback):
        parser.error("--activate-catalogue requires a signed upgrade")
    if args.release_source:
        if not args.release or args.rollback:
            parser.error("--release-source requires a signed upgrade")
        SOURCE = args.release_source.resolve(strict=True)
    if args.installation:
        load_installation(args.installation)
    require(os.geteuid() == 0, "Run this command as root on the approved Router Orchestrator host")
    os.umask(0o077)
    for key in ("RO_HUB_IMAGE", "COMPOSE_FILE", "COMPOSE_PROJECT_NAME", "COMPOSE_ENV_FILES", "COMPOSE_PROFILES"):
        os.environ.pop(key, None)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.rollback:
            manual_rollback(args.rollback.absolute())
        else:
            upgrade(args)


if __name__ == "__main__":
    try:
        main()
    except (Stop, OSError, ValueError, KeyError, sqlite3.Error) as error:
        sys.exit(str(error))
    except KeyboardInterrupt:
        sys.exit("Interrupted")
