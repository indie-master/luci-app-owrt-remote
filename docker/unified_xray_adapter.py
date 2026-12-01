"""Opt-in Xray control service for one root-configured unified Compose stack."""

from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time

import manager as m
import unified_transport_catalog as transport_catalog
from stack_runtime import OWNER, REVISION, Stack, open_settings, protected
from unified_xray_state import BACKEND, MAX_CONFIG, ROUTER_ID, TOKEN, XrayState, profile_ports, read_private, router_spec
from unified_transport_runtime import Runtime

MAX_REQUEST = 8192
XRAY_TMPFS = {
    "/tmp": "rw,nosuid,nodev,size=32m",
    "/usr/local/etc/xray": "ro,nosuid,nodev,noexec,size=1m",
    "/var/log/xray": "rw,nosuid,nodev,noexec,size=32m,uid=23088,gid=23088,mode=0700",
}
OPERATIONS = {
    "status": {frozenset()},
    "core.info": {frozenset()},
    "core.start": {frozenset({"action", "version", "confirmed"}),
                   frozenset({"action", "version", "confirmed", "channel", "request_id", "confirm_disconnect"})},
    "core.job": {frozenset({"job_id"})},
    "version": {frozenset()},
    "health": {frozenset()},
    "validate_config": {frozenset({"router_id", "router"})},
    "apply_config": {frozenset({"router_id", "router", "transaction"}), frozenset({"commit"})},
    "restart": {frozenset()},
    "rollback": {frozenset({"transaction"})},
    "transport.recover": {frozenset()},
    "transport.offline": {frozenset({"payload"})},
    "transport.health_portals": {frozenset({"router_id", "profile"})},
    **{op: {frozenset(fields)} for op, fields in transport_catalog.OPERATIONS.items()},
}


def docker(*args, timeout=12):
    return m.call("docker", "--host", "unix:///var/run/docker.sock", *args,
                  env=m.local_docker_env(), timeout=timeout).stdout


def socket_address(stack):
    return "\0router-orchestrator-xray-" + str(stack.plan["hub"])


def peer_is_hub(pid, uid, gid, hub):
    if (uid, gid) != (m.HUB_UID, m.HUB_GID) or pid <= 0:
        return False
    init = hub["State"]["Pid"]
    if hub["State"]["Status"] != "running" or init <= 0:
        return False
    try:
        client_proc, hub_proc = Path(f"/proc/{pid}"), Path(f"/proc/{init}")
        return (os.path.samefile(client_proc / "ns/pid", hub_proc / "ns/pid") and
                not os.path.samefile(hub_proc / "ns/pid", "/proc/self/ns/pid") and
                (client_proc / "cgroup").read_bytes() == (hub_proc / "cgroup").read_bytes())
    except OSError:
        return False


def read_request(channel):
    # An idle timeout alone lets a slow peer hold the listener indefinitely.
    deadline = time.monotonic() + 4
    raw = bytearray()
    while len(raw) < MAX_REQUEST:
        remaining = deadline - time.monotonic()
        m.require(remaining > 0, "IPC deadline exceeded")
        channel.settimeout(remaining)
        block = channel.recv(MAX_REQUEST - len(raw))
        if not block:
            break
        raw.extend(block)
        if b"\n" in block:
            m.require(raw.count(b"\n") == 1 and raw.endswith(b"\n"), "Invalid IPC framing")
            return json.loads(raw)
    raise m.Blocked("Invalid IPC framing")


def parameters(request):
    m.require(isinstance(request, dict), "Invalid request")
    args = dict(request)
    op = args.pop("op", None)
    m.require(isinstance(op, str) and frozenset(args) in OPERATIONS.get(op, ()),
              "Operation or parameters denied")
    for name in ("transaction", "commit"):
        if name in args:
            m.require(isinstance(args[name], str) and TOKEN.fullmatch(args[name]),
                      "Invalid transaction identifier")
    if "router_id" in args:
        name = args["router_id"]
        m.require(isinstance(name, str) and ROUTER_ID.fullmatch(name), "Invalid router ID")
        if "router" in args and args["router"] is not None:
            m.require(router_spec(args["router"])["id"] == name, "Router IDs differ")
    if op == "transport.health_portals":
        transport_catalog.validate_request("transport.router_portals", args)
    if op in transport_catalog.OPERATIONS:
        transport_catalog.validate_request(op, args)
    return op, args


class Adapter:
    def __init__(self, env):
        self.env = env
        self.core_worker = None

    def open_project(self, *, allow_core_pending=False):
        stack = Stack(self.env, open_settings(self.env), command_timeout=6)
        m.require(stack.config["RO_XRAY_BACKEND"] == BACKEND, "Xray adapter is disabled")
        from unified_core_manager import load_record
        journal = load_record(stack)
        release = journal["current"]
        pending = journal["pending"]
        m.require(pending is None or (allow_core_pending and pending.get("kind") == "core"),
                  "Stack release unavailable or pending")
        allowed = (release, pending["target"]) if pending else (release,)
        m.require(any(item["config"] == stack.config for item in allowed), "Active stack env changed")
        records = stack.inspect(*allowed)
        hub = records.get("hub")
        m.require(hub is not None or "verifier" in records, "Stack API peers unavailable")
        if hub is not None:
            m.require(hub["HostConfig"].get("PidMode", "") in {"", "private"},
                      "HUB requires a private PID namespace")
        return stack, release, records

    @staticmethod
    def owned_xray(stack, release, record):
        host, config = record["HostConfig"], record["Config"]
        labels = config["Labels"]
        mounts = [mount for mount in record["Mounts"]
                  if not (mount["Type"] == "tmpfs" and mount["Destination"] in XRAY_TMPFS)]
        expected = {"/etc/xray": stack.config["RO_XRAY_CONFIG_DIR"],
                    "/usr/local/share/xray": stack.config["RO_XRAY_ASSET_DIR"],
                    "/etc/router-orchestrator/tls": stack.config["RO_TLS_DIR"]}
        m.require(record["Image"] == release["images"]["xray"] and
                  labels.get(OWNER) == stack.owner and labels.get(REVISION) == release["revision"] and
                  labels.get("com.docker.compose.project") == stack.name and
                  labels.get("com.docker.compose.service") == "xray" and
                  record["Name"] == "/" + stack.name + "-xray" and
                  re.fullmatch(r"[a-f0-9]{64}", record["Id"]),
                  "Xray ownership verification failed: identity")
        m.require(host["NetworkMode"] == "host" and host["ReadonlyRootfs"] is True and
                  not host["Privileged"] and not host.get("CapAdd") and not host.get("Devices") and
                  host.get("PidMode", "") in {"", "private"} and config["User"] == f"{m.HUB_UID}:{m.HUB_GID}" and
                  config["Cmd"] == ["run", "-config", "/etc/xray/owrt-remote.json"],
                  "Xray ownership verification failed: runtime")
        tmpfs = host.get("Tmpfs") or {}
        m.require(set(tmpfs) == set(XRAY_TMPFS) and
                  all(set(options.split(",")) == set(XRAY_TMPFS[path].split(","))
                      for path, options in tmpfs.items()),
                  "Xray ownership verification failed: tmpfs")
        m.require(len(mounts) == len(expected) and
                  all(mount["Type"] == "bind" and mount["RW"] is False and
                      expected.get(mount["Destination"]) == mount["Source"] for mount in mounts) and
                  {mount["Destination"] for mount in mounts} == expected.keys(),
                  "Xray ownership verification failed: bind-mounts")
        return record["Id"]

    def probe(self, stack, release, routers, *, extra_ports=None):
        try:
            item, = json.loads(docker("container", "inspect", stack.name + "-xray", timeout=4))
            self.owned_xray(stack, release, item)
            ports = [port for spec in routers.values() for port in spec["ports"]]
            if extra_ports is None:
                record = XrayState(stack).load()
                extra_ports = profile_ports(record.get("profiles", []))
            ports.extend(extra_ports)
            return item["State"]["Status"] == "running" and stack.xray_ready(item, ports)
        except (OSError, http.client.HTTPException):
            return False

    def restart(self, stack, release, container, routers, *, extra_ports=None):
        stack.guard()
        m.require(self.owned_xray(stack, release, stack.inspect(release)["xray"]) == container,
                  "Xray container changed")
        docker("restart", "--time", "3", container)
        deadline = time.monotonic() + 12
        while not (self.probe(stack, release, routers) if extra_ports is None else
                   self.probe(stack, release, routers, extra_ports=extra_ports)):
            m.require(time.monotonic() < deadline, "Xray readiness failed")
            time.sleep(0.2)

    def core_version(self, container):
        output = docker("exec", container, "xray", "version")
        match = re.match(r"Xray ([0-9]+\.[0-9]+\.[0-9]+)(?=\s|$)", output)
        m.require(match, "Xray version unavailable")
        return "v" + match[1]

    def set_running(self, stack, release, running, *, expected_container=None):
        stack.guard()
        item = stack.inspect(release)["xray"]
        container = self.owned_xray(stack, release, item)
        m.require(expected_container is None or expected_container == container, "Xray container changed")
        status = item["State"]["Status"]
        if running and status != "running":
            m.require(status in {"created", "exited"}, "Xray is not stopped")
            docker("start", container)
        elif not running and status not in {"created", "exited"}:
            docker("stop", "--time", "3", container)
        item = stack.inspect(release)["xray"]
        m.require(self.owned_xray(stack, release, item) == container and
                  item["State"]["Status"] in ({"running"} if running else {"created", "exited"}),
                  "Xray power state is unverified")

    def core_info(self, stack, release, records):
        from core_job_runner import HISTORY_LIMIT, unified_history
        from unified_core_manager import CoreManager, PINNED_CORE, cached_catalog, load_record
        from xray_releases import version_key

        record = load_record(stack)
        pending = record["pending"]
        item = records.get("xray")
        active = item is not None and item["State"]["Status"] == "running"
        running_release = release
        if item and pending and item["Config"]["Labels"][REVISION] == pending["target"]["revision"]:
            running_release = pending["target"]
        container = self.owned_xray(stack, running_release, item) if item else None
        stopped = record.get("core_stopped") is not None
        version = record.get("core_stopped_version") if stopped else None
        if active:
            try:
                version = self.core_version(container)
            except (m.Blocked, OSError, subprocess.SubprocessError):
                # A simultaneous lifecycle operation may have stopped the container.
                version = None
        history = unified_history(stack, record)
        current_job = next((job for job in history if job["status"] in ("pending", "running")), None)
        hold = stack.xray_hold()
        enabled = not (hold or pending or current_job) and bool(
            container and PINNED_CORE.fullmatch(release["config"]["RO_XRAY_IMAGE"]))
        transport_pending = False
        if enabled:
            try:
                CoreManager(self).guard(stack)
                stack.verify_release(release)
            except (m.Blocked, OSError, ValueError, subprocess.SubprocessError):
                enabled = False
                transport_pending = True
        try:
            cache = cached_catalog(stack)
            entries = cache["releases"]
            last_success = cache["last_success"]
            release_check_failed = bool(cache.get("failures"))
        except (m.Blocked, OSError, ValueError, TypeError, KeyError):
            entries, last_success, release_check_failed = [], None, True
        manager = CoreManager(self)
        for entry in entries:
            try:
                _, expected = manager.candidate(stack, entry["version"],
                                                channel="testing" if entry["testing"] else "stable")
                entry["prepared"] = expected != release["images"]["xray"]
            except (m.Blocked, OSError, ValueError, TypeError, KeyError):
                entry["prepared"] = False
            entry["update"] = bool(version and version_key(entry["version"]) > version_key(version))
        choices = [entry for entry in record.get("core_known_good", [])
                   if entry["image_id"] != release["images"]["xray"]]
        return {"active": active, "intentionally_stopped": stopped,
                "image": running_release["config"]["RO_XRAY_IMAGE"],
                "image_id": running_release["images"]["xray"] if item else "",
                "version": version[1:] if version else "", "architecture": "amd64", "runtime": "docker",
                "maintenance_hold": hold, "recovery_pending": bool(pending or transport_pending),
                "active_job": current_job, "history": history[:HISTORY_LIMIT], "rollbacks": choices,
                "request_time_ms": int(time.time() * 1000),
                "releases": entries, "last_success": last_success, "release_check_failed": release_check_failed,
                "may_start": bool(enabled and item["State"]["Status"] in {"created", "exited"}), "may_stop": enabled and active and not stopped,
                "may_prepare": enabled and active and not stopped, "may_upgrade": enabled and active and not stopped,
                "may_downgrade": enabled and active and not stopped, "may_restart": enabled and active and not stopped,
                "may_rollback": enabled and active and not stopped and bool(choices)}

    def test_config(self, stack, release, data, *, image=None):
        with tempfile.TemporaryDirectory(prefix=".xray-test-", dir=stack.path.parent) as directory:
            candidate = Path(directory) / "candidate.json"
            candidate.write_bytes(data)
            os.chown(candidate, 0, m.HUB_GID)
            candidate.chmod(0o640)
            mounts = []
            for source, target in ((stack.config["RO_XRAY_CONFIG_DIR"], "/etc/xray"),
                                   (candidate, "/etc/xray/owrt-remote.json"),
                                   (stack.config["RO_XRAY_ASSET_DIR"], "/usr/local/share/xray"),
                                   (stack.config["RO_TLS_DIR"], "/etc/router-orchestrator/tls")):
                mounts.extend(("--mount", f"type=bind,src={source},dst={target},readonly"))
            docker("run", "--rm", "--pull=never", "--network=none", "--read-only",
                   "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                   "--pids-limit=64", "--memory=128m", "--user", f"{m.HUB_UID}:{m.HUB_GID}",
                   "--env", "XRAY_LOCATION_ASSET=/usr/local/share/xray",
                   *(arg for path, options in XRAY_TMPFS.items()
                     for arg in ("--tmpfs", path + ":" + options)),
                   *mounts, image or release["images"]["xray"], "run", "-test", "-config", "/etc/xray/owrt-remote.json")

    def require_offline_idle(self, stack):
        if "verifier" not in stack.plan:
            return
        db = stack.state / "hub.db"
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=0.25)) as conn:
            if not conn.execute("select 1 from sqlite_master where name='transport_offline_trial'").fetchone():
                return  # Pre-existing database before the HUB creates the table.
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            m.require(not conn.execute("""select 1 from transport_offline_trial where state='committed'
                      or (state='authorized' and boot=? and deadline>?) limit 1""",
                      (boot, time.monotonic())).fetchone(), "Autonomous router transport trial pending")

    def offline(self, stack, release, records, payload):
        from offline_transport import run

        m.require("verifier" in stack.plan and isinstance(payload, dict), "Offline transport is disabled")
        router_id = payload.get("id")
        m.require(isinstance(router_id, str) and ROUTER_ID.fullmatch(router_id), "Invalid router ID")

        runtime = None

        def portals(profile):
            nonlocal runtime
            m.require(not stack.xray_hold(), "Transport operations are held")
            transport_catalog.validate_request("transport.router_portals", {"router_id": router_id, "profile": profile})
            if runtime is None:
                container = self.owned_xray(stack, release, records["xray"])
                state = XrayState(stack)
                record = state.load()
                stack.verify_release(release)
                from unified_core_manager import load_record
                core = load_record(stack)
                m.require(not record["pending"] and not record.get("profile_pending") and
                          not core["pending"] and core.get("core_stopped") is None and
                          records["xray"]["State"]["Status"] == "running",
                          "Reverse-channel inspection is unavailable")
                runtime = Runtime(self, stack, release, state, container, docker)
            if profile is not None:
                assignments = transport_catalog.handle(self, stack, release, runtime.state, "transport.router_profiles",
                                                       {"router_id": router_id}, runtime=runtime)["profiles"]
                m.require(any(all(item.get(key) == value for key, value in profile.items())
                              for item in assignments), "Profile assignment changed")
            ports = runtime.router_portals(router_id, profile)["ports"]
            m.require(not stack.xray_hold(), "Transport operations are held")
            return ports

        stack.state_permissions()
        return run(stack.state, payload, portals, m.HUB_UID, m.HUB_GID, lock=m.inherited_lock())

    def handle(self, stack, release, records, request):
        op, args = parameters(request)
        container = self.owned_xray(stack, release, records["xray"])
        state = XrayState(stack)
        record = state.load()
        pending = record["pending"]
        profile_pending = record.get("profile_pending")
        stack.verify_release(release, recover_xray=bool(pending or profile_pending))
        hold = stack.xray_hold()
        runtime = Runtime(self, stack, release, state, container, docker)
        if op == "transport.health_portals":
            from unified_core_manager import load_record
            m.require(not hold and not pending and not profile_pending and
                      load_record(stack).get("core_stopped") is None and
                      records["xray"]["State"]["Status"] == "running",
                      "Reverse-channel inspection is unavailable")
            profile = args["profile"]
            if profile is not None:
                assignments = transport_catalog.handle(
                    self, stack, release, state, "transport.router_profiles",
                    {"router_id": args["router_id"]}, runtime=runtime)["profiles"]
                m.require(any(all(item.get(key) == value for key, value in profile.items())
                              for item in assignments), "Profile assignment changed")
            return runtime.router_portals(args["router_id"], profile)
        if op == "status":
            operations = {"status", "version", "health"}
            from unified_core_manager import load_record
            if not hold and load_record(stack).get("core_stopped") is None:
                if profile_pending:
                    operations.add("transport.recover")
                elif pending:
                    operations.update({"apply_config", "rollback"})
                else:
                    operations.update({"validate_config", "apply_config", "restart"})
            return {"backend": BACKEND, "maintenance_hold": hold,
                    "pending": pending["token"] if pending else None,
                    "profile_recovery_pending": bool(profile_pending),
                    "ready": not (pending or profile_pending) and self.probe(stack, release, record["routers"]),
                    "operations": sorted(operations),
                    "public_port": stack.plan["public"], "wss_path": stack.plan["wss_path"]}
        if op == "health":
            return {"ready": not (pending or profile_pending) and self.probe(stack, release, record["routers"])}
        if op == "version":
            output = docker("exec", container, "xray", "version")
            version = re.match(r"Xray ([0-9]+\.[0-9]+\.[0-9]+)\b", output)
            m.require(version, "Xray version unavailable")
            return {"version": version[1], "image": release["images"]["xray"]}

        if op in {"transport.list", "transport.detail", "transport.router_profiles", "transport.router_portals"}:
            result = transport_catalog.handle(self, stack, release, state, op, args, runtime=runtime)
            if op == "transport.list" and "verifier" in stack.plan:
                item = records.get("verifier")
                result["health_verifier"] = ("reachable" if item and item["State"]["Status"] == "running"
                                             and stack.verifier_ready(item) else "unavailable")
            return result
        stack.guard()
        from unified_core_manager import load_record
        m.require(load_record(stack).get("core_stopped") is None, "Xray is intentionally stopped")
        m.require(not m.pending_transaction(), "Pending HUB-only deployment")
        if profile_pending:
            runtime.recover(record)
            record = state.load()
        if op == "transport.recover":
            return {"recovered": bool(profile_pending)}
        if op == "rollback" or "commit" in args:
            token = args.get("commit", args.get("transaction"))
            if "commit" in args and record.get("committed") == token:
                return {}
            m.require(pending and pending["token"] == token, "Xray transaction is not pending")
            if op == "rollback":
                self.restore(stack, release, container, state, record)
            else:
                routers = pending["routers"]
                m.require(read_private(state.config, MAX_CONFIG) == state.render(record, routers),
                          "Prepared Xray configuration is missing")
                # The commit receipt in SQLite is authoritative after a HUB crash.
                self.ensure_ready(stack, release, container, routers)
                state.save(dict(record, routers=routers, previous=record["routers"],
                                committed=token, pending=None))
            return {}
        m.require(not pending, "Pending Xray transaction")
        if op in transport_catalog.OPERATIONS:
            return transport_catalog.handle(self, stack, release, state, op, args, container=container,
                                            runtime=runtime)
        if op == "restart":
            self.restart(stack, release, container, record["routers"])
            return {"ready": True}

        routers = dict(record["routers"])
        name, router = args["router_id"], args["router"]
        if router is None:
            m.require(name in routers, "Router is outside adapter ownership")
            m.require(not any(name in item.get("assignments", {}) for item in record.get("profiles", [])),
                      "Router has assigned transport profiles")
            del routers[name]
        else:
            routers[name] = router
        candidate = state.render(record, routers)
        old_ports = {port for spec in record["routers"].values() for port in spec["ports"]}
        if router:
            for port in set(router["ports"]) - old_ports:
                with socket.socket() as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind(("127.0.0.1", port))
        self.test_config(stack, release, candidate)
        if op == "validate_config" or routers == record["routers"]:
            return {"changed": False}
        # The baseline and prior router inputs are durable before replacing the config.
        state.save(dict(record, pending={"token": args["transaction"], "routers": routers}))
        try:
            stack.guard()
            state.replace(candidate)
            self.restart(stack, release, container, routers)
        except Exception:
            self.restore(stack, release, container, state, record)
            raise
        return {"changed": True}

    def ensure_ready(self, stack, release, container, routers):
        if not self.probe(stack, release, routers):
            self.restart(stack, release, container, routers)

    def restore(self, stack, release, container, state, record):
        stack.guard()
        state.replace(state.render(record, record["routers"]))
        self.restart(stack, release, container, record["routers"])
        state.save(dict(record, pending=None))

    def serve(self, channel):
        channel.settimeout(4)
        authenticated = False
        try:
            pid, uid, gid = struct.unpack("3i", channel.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if (uid, gid) != (m.HUB_UID, m.HUB_GID):
                return
            stack, release, records = self.open_project(allow_core_pending=True)
            service = "hub"
            if "hub" not in records or not peer_is_hub(pid, uid, gid, records["hub"]):
                if "verifier" not in records or not peer_is_hub(pid, uid, gid, records["verifier"]):
                    return
                service = "verifier"
            authenticated = True
            request = read_request(channel)
            op, args = parameters(request)
            if (service == "verifier" and op not in {"transport.health_portals", "transport.offline"}
                    or service == "hub" and op == "transport.offline"):
                raise m.Blocked("Verifier operation denied")
            if op == "core.job":
                from core_job_runner import missing_unified_job, settle_unified_job, unified_job_status
                job_id = args["job_id"]

                def lookup():
                    try:
                        return unified_job_status(stack, job_id)
                    except FileNotFoundError:
                        return {"job": None}

                result = lookup()
                if not result["job"] or result["job"]["status"] in ("pending", "running"):
                    try:
                        with m.deployment_lock():
                            result = lookup()
                            if not result["job"]:
                                result = missing_unified_job(stack, job_id)
                            elif result["job"]["status"] in ("pending", "running"):
                                settle_unified_job(stack, job_id)
                                result = unified_job_status(stack, job_id)
                    except m.Blocked:
                        pass
            elif op == "core.info":
                result = self.core_info(stack, release, records)
            else:
                with m.deployment_lock():
                    stack, release, records = self.open_project(allow_core_pending=op in {"core.start", "transport.offline"})
                    if service not in records or not peer_is_hub(pid, uid, gid, records[service]):
                        return
                    if op in {"core.start", "apply_config", "restart", "transport.publish", "transport.activate",
                              "transport.disable", "transport.rollback", "transport.assign", "transport.unassign",
                              "transport.tls_rotate", "transport.tls_rollback"}:
                        self.require_offline_idle(stack)
                    if op == "transport.offline":
                        result = self.offline(stack, release, records, args["payload"])
                    elif op == "core.start":
                        from core_job_runner import queue_unified
                        result = queue_unified(self, stack, args)
                    else:
                        result = self.handle(stack, release, records, request)
            response = {"ok": True, **result}
        except (m.Blocked, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
                subprocess.SubprocessError, sqlite3.Error):
            if not authenticated:
                return
            response = {"ok": False, "error": "Xray adapter request failed"}
        channel.settimeout(4)
        try:
            channel.sendall(json.dumps(response).encode() + b"\n")
        except OSError:
            pass

    def run(self):
        m.require_root()
        m.require(os.getegid() == 0, "Adapter requires root group")
        stack = Stack(self.env, open_settings(self.env))
        m.require(stack.config["RO_XRAY_BACKEND"] == BACKEND, "Xray adapter is disabled")
        protected(m.LOCK.parent)
        adapter = self

        from core_job_runner import recover_unified
        try:
            if stack.journal.exists() or stack.journal.is_symlink():
                recover_unified(self, startup=True)
        except (m.Blocked, OSError, ValueError, KeyError, TypeError,
                subprocess.SubprocessError, sqlite3.Error) as exc:
            known_reasons = {
                "Another Router Orchestrator operation is running": "deployment lock in use",
                "Another legacy lifecycle operation is running": "legacy Xray lock in use",
                "Stack release unavailable or pending": "Stack recovery required",
                "Active stack env changed": "Stack environment mismatch",
                "Pending HUB-only deployment": "HUB recovery pending",
                "Pending transport transaction": "transport recovery pending",
            }
            reason = known_reasons.get(str(exc), type(exc).__name__)
            if stack.xray_hold():
                reason = "maintenance HOLD"
            print(f"Core startup recovery deferred ({reason}); watchdog will retry", flush=True)

        if XrayState(stack).exists() and XrayState(stack).load().get("profile_pending"):
            try:
                with m.deployment_lock():
                    stack, release, records = self.open_project()
                    self.handle(stack, release, records, {"op": "transport.recover"})
            except (m.Blocked, OSError, ValueError, KeyError, subprocess.SubprocessError, sqlite3.Error):
                print("Profile recovery pending", flush=True)

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                adapter.serve(self.request)

        class Server(socketserver.UnixStreamServer):
            def service_actions(self):
                if adapter.core_worker is not None and adapter.core_worker.poll() is not None:
                    adapter.core_worker = None

        from unified_core_manager import check_catalog

        interval = int(os.environ.get("RO_CORE_RELEASE_INTERVAL_SECONDS", "86400"))
        m.require(60 <= interval <= 7 * 86400, "Invalid core release interval (60–604800 seconds)")

        def release_checker():
            while True:
                try:
                    check_catalog(stack, interval)
                except (m.Blocked, OSError, ValueError, TypeError):
                    print("Core release cache unavailable", flush=True)
                time.sleep(30)

        with Server(socket_address(stack), Handler) as server:
            threading.Thread(target=release_checker, daemon=True).start()
            server.serve_forever()

