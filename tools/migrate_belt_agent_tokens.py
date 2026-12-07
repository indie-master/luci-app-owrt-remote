#!/usr/bin/env python3
"""Stage one existing Router Orchestrator router credential at a time over pinned reverse SSH."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
import uuid

CONTAINER = "router-orchestrator-hub"
BRIDGE = "/opt/owrt-remote/belt_token_bridge.py"
REMOTE = Path(__file__).with_name("set_belt_agent_token.sh")


class Blocked(RuntimeError):
    pass


def private(path, secret=False):
    mode = path.stat()
    if not path.is_file() or path.is_symlink() or mode.st_uid != os.geteuid() or mode.st_mode & (0o077 if secret else 0o022):
        raise Blocked(f"Unsafe SSH file: {path}")
    return str(path.resolve())


def run(argv, *, data=None, timeout=15):
    return subprocess.run(argv, input=data, text=True, capture_output=True, timeout=timeout)


def bridge(*args):
    result = run(["docker", "exec", CONTAINER, "python", BRIDGE, *args])
    if result.returncode:
        # The private CLI never writes a credential to stderr, but consume
        # only its success response so transient Docker output isn't exposed.
        raise Blocked("Active HUB or its Router Orchestrator credential epoch could not be verified")
    return json.loads(result.stdout)


def rows_by_id():
    return {row["id"]: row for row in bridge("status")}


def ssh_argv(args, port):
    if type(port) is not int or not 1 <= port <= 65535:
        raise Blocked("No valid reverse SSH port")
    argv = [
        "ssh", "-F", "/dev/null", "-T", "-p", str(port),
        "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + args.known_hosts,
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
        "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=5",
    ]
    if args.password:
        argv += ["-o", "PreferredAuthentications=password,keyboard-interactive",
                 "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1"]
    else:
        argv += ["-o", "BatchMode=yes"]
    if args.identity:
        argv += ["-o", "IdentitiesOnly=yes", "-i", args.identity]
    return argv + ["root@127.0.0.1"]


def wire(record, router_id):
    if record["id"] != router_id or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", router_id):
        raise Blocked("Router identity mismatch")
    for field in ("vless_uuid", "ssh_vless_uuid"):
        if str(uuid.UUID(record[field])) != record[field]:
            raise Blocked("Noncanonical Router Orchestrator identity")
    url = record["public_url"]
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in ("", "/")
            or re.search(r"\s", url)):
        raise Blocked("Existing HUB needs a canonical HTTPS origin")
    for field in ("token", "legacy_hash"):
        if not re.fullmatch(r"[a-f0-9]{64}", record[field]):
            raise Blocked("Invalid bridge credential format")
    return "\n".join([router_id, record["vless_uuid"], record["ssh_vless_uuid"],
                      url, record["legacy_hash"], record["token"], ""])


def wait_confirmed(router_id, seconds):
    deadline = time.monotonic() + seconds
    while True:
        row = rows_by_id().get(router_id)
        if not row:
            raise Blocked("Router disappeared while awaiting individual heartbeat")
        if row["confirmed_at"] and not row["legacy_allowed"]:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(2)


def stage_one(args, row, command):
    router_id = row["id"]
    if not row["ssh_entry_port"]:
        print(f"{router_id}  No reverse SSH port")
        return
    argv = ssh_argv(args, row["ssh_entry_port"])
    if args.password:
        return stage_with_password(args, row, command, argv)
    try:
        # Distinguish unavailable SSH before a write from a lost reply after it.
        probe = run(argv + ["true"], data="", timeout=8)
    except subprocess.TimeoutExpired:
        probe = None
    if not probe or probe.returncode:
        print(f"{router_id}  SSH unavailable or host identity unverified")
        return
    stage_authenticated(args, row, command, argv)


def stage_with_password(args, row, command, argv):
    router_id = row["id"]
    print(f"{router_id}  SSH password requested for reverse port {row['ssh_entry_port']}", flush=True)
    with tempfile.TemporaryDirectory(prefix="belt-ssh-", dir="/run") as directory:
        options, destination = argv[:-1], argv[-1]
        socket_args = ["-S", directory + "/ssh"]
        control = options + socket_args
        # OpenSSH uses the controlling terminal for input with echo disabled.
        # The authenticated master avoids a second password prompt or a new connection during the write.
        env = dict(os.environ, SSH_ASKPASS_REQUIRE="never")
        try:
            try:
                status = subprocess.run(control + ["-M", "-N", "-f", "-o", "ControlPersist=60",
                                                   "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
                                                   destination],
                                        stdin=subprocess.DEVNULL, env=env, timeout=120).returncode
            except subprocess.TimeoutExpired:
                status = 255
            if status:
                print(f"{router_id}  SSH unavailable or authentication failed, token untouched")
                return
            # If the master disappears, refuse any fallback connection.
            mux = control + ["-o", "BatchMode=yes", "-o", "ProxyCommand=/bin/false", destination]
            stage_authenticated(args, row, command, mux)
        finally:
            try:
                run(control + ["-O", "exit", destination], timeout=8)
            except subprocess.TimeoutExpired:
                pass  # The unaffiliated connection expires via ControlPersist.


def stage_authenticated(args, row, command, argv):
    router_id = row["id"]
    record = bridge("credentials", router_id)
    if record["ssh_entry_port"] != row["ssh_entry_port"]:
        raise Blocked("Reverse SSH port changed after the probe")
    try:
        result = run(argv + [command], data=wire(record, router_id), timeout=30)
    except subprocess.TimeoutExpired:
        result = None
    if result is None or result.returncode or result.stdout.strip() != "TOKEN_STAGED":
        if result is not None and result.returncode in (2, 3, 4):
            print(f"{router_id}  Rejected by the router preflight, token untouched")
            return
        raise Blocked(f"{router_id}  Router reply uncertain. Re-run the same command with the same credential epoch.")
    if not wait_confirmed(router_id, args.wait):
        raise Blocked(f"{router_id}  Token staged. Await its ordinary HTTPS heartbeat and retry.")
    print(f"{router_id}  Individual heartbeat confirmed")


def report(rows):
    for router_id, row in rows.items():
        state = ("scoped" if row["confirmed_at"] and not row["legacy_allowed"]
                 else "pending (shared)" if row["legacy_allowed"] else "pending (scoped only)")
        print(f"{router_id}\t{state}")
    return bool(rows) and all(row["confirmed_at"] and not row["legacy_allowed"] for row in rows.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("status", "migrate", "ready"))
    parser.add_argument("--known-hosts", type=Path)
    authentication = parser.add_mutually_exclusive_group()
    authentication.add_argument("--identity", type=Path)
    authentication.add_argument("--password", action="store_true", help="prompt using OpenSSH on the terminal")
    parser.add_argument("--router", action="append", default=[])
    parser.add_argument("--wait", type=int, default=90)
    parser.add_argument("--accept-read-only-logs", action="store_true")
    args = parser.parse_args()
    if args.action == "migrate":
        if os.geteuid() or not args.known_hosts or not 10 <= args.wait <= 300:
            parser.error("Migration requires root, --known-hosts and --wait between 10 and 300 seconds")
        if args.password:
            # OpenSSH requires a real terminal and never receives the password through our data pipe.
            with open("/dev/tty", "rb"):
                pass
        args.known_hosts = private(args.known_hosts)
        args.identity = private(args.identity, secret=True) if args.identity else None
        command = "sh -c " + shlex.quote(REMOTE.read_text())
        fd = os.open("/run/lock/belt-agent-token-migration.lock",
                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rows = rows_by_id()
            if set(args.router) - set(rows):
                raise Blocked("Unknown router in requested selection")
            for router_id in args.router or rows:
                row = rows_by_id().get(router_id)
                if not row:
                    raise Blocked("Router roster changed during migration")
                if not row["confirmed_at"]:
                    stage_one(args, row, command)
        return 0 if report(rows_by_id()) else 2
    ready = report(rows_by_id())
    if args.action == "ready":
        if not ready:
            raise Blocked("Token migration is incomplete; pending routers can use their rostered shared token on v126")
        if not args.accept_read_only_logs:
            raise Blocked("v126 preserves the Global Logs archive and pauses intake. Archive the state and acknowledge the change.")
        print("Every active router has confirmed its individual token")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Blocked, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        sys.exit(str(error))
