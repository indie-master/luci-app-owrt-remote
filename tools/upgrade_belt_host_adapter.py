#!/usr/bin/env python3
"""Opt-in Router Orchestrator host-adapter update. Restarts only the adapter service."""
import argparse
import fcntl
import hashlib
import json
import os
import signal
import subprocess
from pathlib import Path
import tempfile
import time

import upgrade_belt_hub as belt

BASE_SHA = "428a82933d1728fe9c2cf7795d5a20acedf4432ded2c34f8dcf8cab720379346"
VERSION_ANCHOR = '''        if op == "xray.status":
            return {"ok": True, "active": active_xray(), "service": XRAY_CONTAINER, "runtime": "docker"}
'''
VERSION_STATUS = '''        if op == "xray.status":
            state = _container_state()
            version = None
            if state is True:
                result = docker("exec", XRAY_CONTAINER, "xray", "version", timeout=5)
                match = re.match(r"Xray ([0-9]+\\.[0-9]+\\.[0-9]+)\\b", result.stdout)
                if result.returncode == 0 and match:
                    version = match[1]
            return {"ok": True, "active": active_xray(), "container_running": state,
                    "version": version, "service": XRAY_CONTAINER, "runtime": "docker"}
'''


def prepare(source, retirement_preview=False):
    # The version-only patch is already deployed on some hosts. Normalize it
    # to the exact original bytes; never accept an arbitrary modified adapter.
    if retirement_preview and source.count(VERSION_STATUS.encode()) == 1:
        baseline = source.replace(VERSION_STATUS.encode(), VERSION_ANCHOR.encode())
    else:
        baseline = source
    belt.require(hashlib.sha256(baseline).hexdigest() == BASE_SHA,
                 "Host Adapter source is outside the reviewed Router Orchestrator baseline")
    belt.require(baseline.count(VERSION_ANCHOR.encode()) == 1, "Host Adapter status anchor differs")
    revised = baseline.replace(VERSION_ANCHOR.encode(), VERSION_STATUS.encode())
    if retirement_preview:
        from retirement_adapter_patch import embed_preview
        revised = embed_preview(revised)
    compile(revised, "host_adapter.py", "exec")
    return revised


def confirm_ipc(operation="xray.status"):
    belt.require(operation in {"xray.status", "health"}, "Unsupported IPC verification")
    payload = (json.dumps({"op": operation}) + "\n").encode()
    command = ("import json,socket; s=socket.socket(socket.AF_UNIX); s.settimeout(15); "
               "s.connect('/run/router-orchestrator/control.sock'); "
               f"s.sendall({payload!r}); "
               "print(json.dumps(json.loads(s.makefile('rb').readline())))")
    for _ in range(10):
        try:
            result = json.loads(belt.run("docker", "exec", "--user", "23088:23088", belt.HUB,
                                         "python", "-c", command))
            if result.get("ok") is True:
                return result
        except (ValueError, belt.Stop):
            time.sleep(0.5)
    raise belt.Stop("HUB UID 23088 did not verify Host Adapter IPC")


def same_runtime(before, directory):
    stat = directory.stat()
    belt.require([stat.st_dev, stat.st_ino] == before["runtime_inode"],
                 "Host Adapter runtime directory was replaced")
    belt.require(belt.invariants() == before["invariants"], "HOLD, Xray, nginx or Compose changed")


def enablement():
    result = subprocess.run(["systemctl", "is-enabled", belt.ADAPTER_UNIT], capture_output=True, text=True, timeout=10)
    state = result.stdout.strip()
    belt.require(state in {"enabled", "disabled"}, f"Unsupported Host Adapter enablement: {state or 'unknown'}")
    return state


def set_enablement(expected):
    if expected is not None and enablement() != expected:
        belt.run("systemctl", "enable" if expected == "enabled" else "disable", belt.ADAPTER_UNIT)
        belt.require(enablement() == expected, "Host Adapter enablement did not match the checkpoint")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument("--rollback", type=Path)
    operation.add_argument("--enable-autostart", action="store_true",
                           help="After a verified update, enable the adapter for the next boot")
    operation.add_argument("--retirement-preview", action="store_true",
                           help="Install only the root-side read-only WSS retirement preview")
    args = parser.parse_args()
    belt.require(os.geteuid() == 0, "Run from an approved Router Orchestrator root session")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, belt.interrupt)
    signal.signal(signal.SIGHUP, belt.interrupt)
    fd = os.open(belt.LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        update(args.rollback, args.enable_autostart, args.retirement_preview)


def update(rollback, enable_autostart=False, retirement_preview=False):
    source = belt.ROOT / "src/docker/host_adapter.py"
    directory = belt.ADAPTER.parent
    dropin = Path("/etc/systemd/system") / (belt.ADAPTER_UNIT + ".d") / "10-preserve-runtime.conf"
    tmpfiles = Path("/etc/tmpfiles.d/router-orchestrator.conf")
    assets = belt.SOURCE / "deploy/belt"
    desired = {dropin: (assets / dropin.name).read_bytes(), tmpfiles: (assets / tmpfiles.name).read_bytes()}
    for path in [source, *desired]:
        for parent in path.parents:
            if parent.exists():
                belt.require(not parent.is_symlink() and parent.is_dir() and parent.stat().st_uid == 0
                             and not parent.stat().st_mode & 0o022, f"Untrusted directory: {parent}")
        belt.require(not path.is_symlink() and (not path.exists() or
                     (path.is_file() and path.stat().st_uid == 0 and not path.stat().st_mode & 0o022)),
                     f"Untrusted Host Adapter update path: {path}")
    if rollback:
        checkpoint = rollback.absolute()
        belt.require(checkpoint.parent == belt.ROOT and checkpoint.name.startswith("adapter-checkpoint.")
                     and not checkpoint.is_symlink(), "Use the printed Host Adapter checkpoint")
        original = (checkpoint / "host_adapter.py").read_bytes()
        installed = source.read_bytes()
        # Record the capability in new checkpoints; old checkpoints retain
        # their previous version-only rollback semantics.
        expected = json.loads((checkpoint / "invariants.json").read_text())
        belt.require(installed == prepare(original, expected.get("retirement_preview", False)),
                     "Installed adapter differs from this update")
        same_runtime(expected, directory)
        before_enablement = enablement() if "enablement" in expected else None
        try:
            belt.atomically(source, original)
            belt.run("systemctl", "restart", belt.ADAPTER_UNIT)
            confirm_ipc()
            set_enablement(expected.get("enablement"))
            same_runtime(expected, directory)
        except (Exception, KeyboardInterrupt):
            belt.atomically(source, installed)
            belt.run("systemctl", "restart", belt.ADAPTER_UNIT)
            confirm_ipc()
            set_enablement(before_enablement)
            same_runtime(expected, directory)
            raise
        print("Previous Host Adapter source restored. Verified runtime preservation settings remain installed.")
        return
    original = source.read_bytes()
    updated = prepare(original, retirement_preview)
    for path, content in desired.items():
        belt.require(not path.exists() or path.read_bytes() == content, f"Existing setting differs: {path}")
    confirm_ipc()
    stat = directory.stat()
    before = {"runtime_inode": [stat.st_dev, stat.st_ino], "invariants": belt.invariants()}
    if retirement_preview:
        before["retirement_preview"] = True
    if enable_autostart:
        before["enablement"] = enablement()
    checkpoint = Path(tempfile.mkdtemp(prefix="adapter-checkpoint.", dir=belt.ROOT))
    belt.atomically(checkpoint / "host_adapter.py", original)
    belt.save_json(checkpoint / "invariants.json", before)
    print(f"Host Adapter checkpoint {checkpoint}", flush=True)
    for path, content in desired.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            belt.atomically(path, content)
    belt.run("systemctl", "daemon-reload")
    same_runtime(before, directory)
    try:
        belt.atomically(source, updated)
        belt.run("systemctl", "restart", belt.ADAPTER_UNIT)
        result = confirm_ipc()
        belt.require(result.get("container_running") is True and result.get("version"), "Xray version not verified")
        if retirement_preview:
            belt.require(confirm_ipc("health").get("wss_retirement_preview") is True,
                         "Read-only retirement preview capability not verified")
        same_runtime(before, directory)
        if enable_autostart:
            set_enablement("enabled")
    except (Exception, KeyboardInterrupt):
        belt.atomically(source, original)
        belt.run("systemctl", "restart", belt.ADAPTER_UNIT)
        confirm_ipc()
        set_enablement(before.get("enablement"))
        same_runtime(before, directory)
        raise
    print("Host Adapter IPC and Xray version verified. " +
          ("Autostart enabled." if enable_autostart else "Service enablement unchanged."))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, belt.Stop) as exc:
        raise SystemExit(str(exc))
    except KeyboardInterrupt:
        raise SystemExit("Interrupted")
