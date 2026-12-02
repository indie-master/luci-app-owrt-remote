"""Run the scoped SQLite transaction as the HUB user, under the adapter lock."""

import encodings.idna  # socket.getaddrinfo imports this codec even for numeric hosts.
from importlib import import_module
import json
import os
from pathlib import Path
import socket
import subprocess
import sys


MAX_LINE = 4096


def receive(stream):
    line = stream.readline(MAX_LINE + 1)
    if len(line) > MAX_LINE or not line.endswith(b"\n"):
        raise ValueError("Invalid transport transaction frame")
    return json.loads(line)


def send(channel, value):
    channel.sendall(json.dumps(value).encode() + b"\n")


def run(state, payload, portals, uid, gid, *, lock=()):
    # SQLite's journal and every write use the same credentials as the HUB.
    # Keep the deployment lock through the SQLite commit even if the adapter
    # exits after the final gate. The helper has no privileged sockets.
    parent, child = socket.socketpair()
    with parent, child:
        parent.settimeout(8)
        with subprocess.Popen(
                [sys.executable, "-I", str(Path(__file__).resolve()), str(child.fileno()), str(uid), str(gid)],
                pass_fds=(child.fileno(), *lock),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd=state, umask=0o077) as process:
            child.close()
            try:
                send(parent, payload)
                with parent.makefile("rb") as stream:
                    response = receive(stream)
                    # At most the source and two target lookups, with a final
                    # HOLD check immediately before a durable decision.
                    for _ in range(4):
                        if "gate" not in response:
                            break
                        send(parent, {"ports": portals(response["gate"])})
                        response = receive(stream)
                if process.wait(timeout=1) != 0 or set(response) != {"trial", "state"}:
                    raise RuntimeError("Offline transport transaction rejected")
                return response
            finally:
                # A child which is waiting for a gate observes EOF and rolls
                # back. The root adapter needs no signal permission after the
                # worker drops to the HUB UID.
                try:
                    parent.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vps"))
    hub = import_module("owrt-remote-hub")
    boot = hub.offline_transport_boot()
    fd, uid, gid = map(int, sys.argv[1:])
    if os.geteuid() == 0:
        # Stack env directories are private to root. Enter the selected state
        # directory before dropping all privileges so SQLite can traverse it.
        if uid == 0 or gid == 0:
            raise PermissionError("Transport data must use the unprivileged HUB credentials")
        os.chroot(".")
        os.chdir("/")
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    if (os.geteuid(), os.getegid()) != (uid, gid):
        raise PermissionError("Transport data credentials differ")
    with socket.socket(fileno=fd) as channel:
        channel.settimeout(8)
        with channel.makefile("rb") as stream:
            payload = receive(stream)

            def portals(ref):
                send(channel, {"gate": ref})
                return receive(stream)["ports"]

            with hub.offline_transport_db(Path("hub.db")) as conn:
                result = hub.offline_transport_transaction(conn, payload, portals, boot=boot)
            send(channel, result)


if __name__ == "__main__":
    main()
