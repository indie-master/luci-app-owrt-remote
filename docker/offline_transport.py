"""Run the scoped SQLite transaction as the HUB user, under the adapter lock."""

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
                [sys.executable, "-I", str(Path(__file__).resolve()), str(child.fileno())],
                pass_fds=(child.fileno(), *lock), user=uid, group=gid,
                extra_groups=[] if os.geteuid() == 0 else None,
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
                if process.poll() is None:
                    process.kill()


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vps"))
    hub = import_module("owrt-remote-hub")
    with socket.socket(fileno=int(sys.argv[1])) as channel:
        channel.settimeout(8)
        with channel.makefile("rb") as stream:
            payload = receive(stream)

            def portals(ref):
                send(channel, {"gate": ref})
                return receive(stream)["ports"]

            with hub.offline_transport_db(Path("hub.db")) as conn:
                result = hub.offline_transport_transaction(conn, payload, portals)
            send(channel, result)


if __name__ == "__main__":
    main()
