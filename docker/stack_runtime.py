"""Root operator lifecycle for a dedicated Compose deployment."""
import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import time

import manager as m

sys.path.insert(0, str(m.ROOT / "tools"))
from orchestrator_stack_config import MODES, STACK_KEYS, VERIFIER_PATH, render_external, render_internal, stack_plan
from unified_xray_state import XrayState

OWNER = "org.router-orchestrator.stack-owner"
REVISION = "org.router-orchestrator.stack-revision"
IMAGES = {"hub": "RO_IMAGE", "verifier": "RO_IMAGE", "xray": "RO_XRAY_IMAGE", "nginx": "RO_NGINX_IMAGE"}
UPDATE_KEYS = set(IMAGES.values()) | {"RO_XRAY_CONFIG_DIR", "RO_XRAY_ASSET_DIR",
                                     "RO_TLS_DIR", "RO_NGINX_CONF"}
WS_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
WS_ACCEPT = base64.b64encode(hashlib.sha1(
    (WS_KEY + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
).digest()).decode()


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def protected(path):
    """Reject aliases and writes by other host users, including via ancestors."""
    m.require(path.is_absolute() and path.resolve() == path, "Unsafe path alias")
    for item in (path, *path.parents):
        info = item.lstat()
        sticky_parent = item != path and stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISVTX
        m.require(info.st_uid == 0 and (not info.st_mode & 0o022 or sticky_parent),
                  f"Stack inputs require root ownership and protected permissions: {item}")
    m.require(path.is_dir() or path.is_file(), "Stack input must be a regular file or directory")
    return path


def open_settings(path):
    m.require(protected(path).is_file() and not path.stat().st_mode & 0o077,
              "Require a private stack env file (0600)")
    config = m.read_env(path, m.ALLOWED | STACK_KEYS)
    m.require(all(not re.search(r"\s|['\"\x00\x60$]", value) for value in config.values()),
              "Unquoted/simple stack settings required")
    return config


def docker(*args, timeout=120):
    return m.call("docker", "--host", "unix:///var/run/docker.sock", *args,
                  env=m.local_docker_env(), timeout=timeout).stdout


def websocket(conn, host, path):
    """Exercise the WebSocket handshake without sending application credentials."""
    try:
        conn.request("GET", path, headers={"Host": host, "Connection": "Upgrade",
                     "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
                     "Sec-WebSocket-Key": WS_KEY})
        with conn.getresponse() as response:
            return (response.status == 101 and
                    response.getheader("Upgrade", "").lower() == "websocket" and
                    response.getheader("Sec-WebSocket-Accept") == WS_ACCEPT)
    finally:
        conn.close()


def check_xray(document, plan):
    m.require(isinstance(document, dict), "Require an Xray configuration object")
    inbounds = document.get("inbounds")
    m.require(isinstance(inbounds, list) and all(isinstance(item, dict) for item in inbounds),
              "Require explicit Xray inbounds")
    declared = {plan["wss"], *plan["routes"].values()}
    actual = [item.get("port") for item in inbounds]
    m.require(all(type(port) is int for port in actual) and
              len(actual) == len(declared) and set(actual) == declared and
              all(item.get("listen") == "127.0.0.1" for item in inbounds),
              "Xray inbounds must match the declared loopback ports")

    wss = next(item for item in inbounds if item["port"] == plan["wss"])
    stream = wss.get("streamSettings", {})
    m.require(isinstance(stream, dict) and isinstance(stream.get("wsSettings"), dict),
              "Require explicit Xray WebSocket settings")
    m.require(wss.get("protocol") == "vless" and stream.get("network") == "ws" and
              stream.get("security", "none") == "none" and
              stream.get("wsSettings", {}).get("path") == plan["wss_path"],
              "Xray must expose the declared VLESS WebSocket behind TLS termination")
    for inbound in inbounds:
        if inbound is wss:
            continue
        stream = inbound.get("streamSettings", {})
        m.require(isinstance(stream, dict) and stream.get("security") in ("tls", "reality") and
                  stream.get("network", "tcp") in {"tcp", "raw"},
                  "SNI passthrough requires a TLS or REALITY TCP inbound")


def verify_certificate(directory, host):
    cert, key = directory / "fullchain.pem", directory / "privkey.pem"
    m.require(cert.is_file() and key.is_file() and not key.stat().st_mode & 0o007,
              "TLS requires fullchain.pem and a private privkey.pem")
    m.call("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", host,
           "-partial_chain", "-trusted", str(cert), str(cert))
    public = m.call("openssl", "x509", "-in", str(cert), "-pubkey", "-noout").stdout
    m.require(public == m.call("openssl", "pkey", "-in", str(key), "-passin", "pass:",
                               "-pubout").stdout, "TLS private key does not match certificate")


class Stack:
    def __init__(self, path, config, *, command_timeout=120):
        self.command_timeout = command_timeout
        self.path = path
        self.config = config
        m.require(config.get("RO_STACK_MODE") in MODES and "RO_STACK_NAME" in config,
                  "Require an explicit stack mode and project name")
        self.plan = stack_plan(config)
        self.name = self.plan["name"]
        m.require(self.name != m.PROJECT and self.name != "router-orchestrator",
                  "The HUB-only Compose project is reserved")
        self.state = Path(config["RO_STATE_DIR"])
        m.require(self.state.parent == path.parent and self.state.name != "backups",
                  "HUB state must be a dedicated child of the stack env directory")
        m.require(not path.parent.stat().st_mode & 0o077, "Stack env directory must be private")
        m.require(not self.state.is_relative_to(m.LEGACY_HUB_STATE) and
                  not m.LEGACY_HUB_STATE.is_relative_to(self.state),
                  "The existing HUB state is reserved")
        self.services = ("hub", "xray") if self.plan["mode"] == "external-only" else ("hub", "xray", "nginx")
        if "verifier" in self.plan:
            self.services += ("verifier",)
        self.journal = path.parent / (".stack-" + self.name + ".json")
        self.owner = digest(str(path))

    @property
    def transport_store(self):
        return self.path.parent / (".transport-" + self.name)

    def backup(self, release):
        self.verify_release(release)
        m.require(all(item["State"]["Status"] in {"created", "exited"}
                      for item in self.inspect(release).values()),
                  "Stop the stack before consistency backup")
        state = XrayState(self)
        private = {"xray-active.json": state.config, "stack.env": protected(self.path),
                   "stack.json": protected(self.journal), "compose.yml": m.ROOT / "docker-compose.yml",
                   "compose-stack.yml": m.ROOT / "deploy/docker-compose.yml"}
        if self.plan["nginx_conf"] is not None:
            private["nginx-active.conf"] = protected(self.plan["nginx_conf"])
        if state.exists():
            private["xray.json"] = protected(state.path)
        for prefix, setting in (("tls", "RO_TLS_DIR"), ("xray-assets", "RO_XRAY_ASSET_DIR")):
            root = Path(self.config[setting])
            for item in sorted(root.rglob("*")):
                if protected(item).is_file():
                    private[prefix + "/" + item.relative_to(root).as_posix()] = item
        catalog = self.transport_store
        if catalog.exists() or catalog.is_symlink():
            protected(catalog)
            m.require(catalog.is_dir() and not catalog.stat().st_mode & 0o077,
                      "Unsafe private transport directory")
            db = catalog / "profiles.db"
            if db.exists() or db.is_symlink():
                protected(db)
                info = db.stat()
                m.require(db.is_file() and info.st_nlink == 1 and not info.st_mode & 0o077,
                          "Unsafe private transport database")
                for suffix in m.SQLITE_SUFFIXES:
                    sidecar = db.with_name(db.name + suffix)
                    if sidecar.exists() or sidecar.is_symlink():
                        protected(sidecar)
                        info = sidecar.stat()
                        m.require(sidecar.is_file() and info.st_nlink == 1 and not info.st_mode & 0o077,
                                  "Unsafe private transport database sidecar")
                private["profiles.db"] = db
            else:
                m.require(not any(catalog.iterdir()), "Transport database missing")
        return m.backup_state(self.state, self.path.parent / "backups", stack_private=private)

    def compose(self, *args, release=None):
        config = dict(self.config, RO_STACK_OWNER=self.owner)
        config["RO_PORT"] = str(self.plan["hub"])
        if "nginx" in self.services:
            config["RO_NGINX_HEALTH_PORT"] = str(self.plan["health"])
        runtime = None
        if release:
            config["RO_STACK_REVISION"] = release["revision"]
            if "nginx_revision" in release:
                config["RO_STACK_NGINX_REVISION"] = release["nginx_revision"]
            config["RO_XRAY_IMAGE"] = release["images"]["xray"]
            if "nginx" in self.services:
                config["RO_NGINX_IMAGE"] = release["images"]["nginx"]
            runtime = release["images"]["hub"]
        return m.compose(*args, config=config, runtime_image=runtime, project=self.name,
                         profile=self.plan["mode"], local=True, timeout=self.command_timeout).stdout

    def model(self, release):
        model = json.loads(self.compose("config", "--format", "json", release=release))
        m.require(set(model["services"]) == set(self.services), "Unexpected Compose services")
        hub = model["services"]["hub"]
        mounts = hub.get("volumes", [])
        m.require(hub["environment"].get("OWRT_REMOTE_XRAY_CONTROL_BACKEND") == self.config["RO_XRAY_BACKEND"] and
                  hub.get("read_only") is True and not hub.get("privileged") and
                  hub.get("user") == f"{m.HUB_UID}:{m.HUB_GID}" and
                  len(mounts) == 1 and mounts[0]["type"] == "bind" and
                  mounts[0]["source"] == str(self.state) and
                  mounts[0]["target"] == "/var/lib/owrt-remote",
                  "Compose HUB must have only its private state mount and the configured Xray backend")
        if "verifier" in self.services:
            verifier = model["services"]["verifier"]
            mount, = verifier["volumes"]
            m.require(verifier["image"] == hub["image"] and verifier.get("read_only") is True and
                      verifier["user"] == hub["user"] and mount["source"] == str(self.state) and
                      mount["target"] == "/var/lib/owrt-remote" and mount.get("read_only") is True,
                      "Verifier requires the HUB image and a read-only state mount")
        return digest(model)

    def owns_hub(self, item):
        mounts = [mount for mount in item["Mounts"] if mount["Type"] != "tmpfs"]
        environment = dict(entry.split("=", 1) for entry in item["Config"]["Env"])
        return (item["HostConfig"]["ReadonlyRootfs"] is True and
                item["HostConfig"]["NetworkMode"] == "host" and
                not item["HostConfig"].get("Privileged") and
                item["Config"]["User"] == f"{m.HUB_UID}:{m.HUB_GID}" and
                environment.get("OWRT_REMOTE_XRAY_CONTROL_BACKEND") == self.config["RO_XRAY_BACKEND"] and
                environment.get("OWRT_REMOTE_BIND") == "127.0.0.1" and
                environment.get("OWRT_REMOTE_PORT") == str(self.plan["hub"]) and
                len(mounts) == 1 and mounts[0]["Type"] == "bind" and mounts[0]["RW"] is True and
                mounts[0]["Source"] == str(self.state) and
                mounts[0]["Destination"] == "/var/lib/owrt-remote")

    def owns_verifier(self, item):
        host, config = item["HostConfig"], item["Config"]
        mounts = [mount for mount in item["Mounts"] if mount["Type"] != "tmpfs"]
        environment = dict(entry.split("=", 1) for entry in config["Env"])
        return (host["ReadonlyRootfs"] is True and host["NetworkMode"] == "host" and
                not host.get("Privileged") and not host.get("CapAdd") and not host.get("Devices") and
                host.get("PidMode", "") in {"", "private"} and
                config["User"] == f"{m.HUB_UID}:{m.HUB_GID}" and
                config["Entrypoint"] == ["python", "/opt/owrt-remote/transport_health_verifier.py"] and
                environment.get("OWRT_REMOTE_XRAY_CONTROL_BACKEND") == self.config["RO_XRAY_BACKEND"] and
                environment.get("OWRT_REMOTE_PORT") == str(self.plan["hub"]) and
                environment.get("OWRT_REMOTE_VERIFIER_PORT") == str(self.plan["verifier"]) and
                len(mounts) == 1 and mounts[0]["Type"] == "bind" and mounts[0]["RW"] is False and
                mounts[0]["Source"] == str(self.state) and
                mounts[0]["Destination"] == "/var/lib/owrt-remote")

    def xray_hold(self):
        holds = (self.state / ".xray-maintenance-hold",
                 m.LEGACY_HUB_STATE / ".xray-maintenance-hold")
        return any(path.exists() or path.is_symlink() for path in holds)

    def guard(self):
        m.require(not self.xray_hold(), "Xray maintenance HOLD is active")
        m.require(not m.status_service(timeout=self.command_timeout), "Existing host HUB is active")
        legacy = m.ENV
        if legacy.exists() or legacy.is_symlink():
            other = Path(m.settings()["RO_STATE_DIR"]).resolve()
            m.require(not other.is_relative_to(self.state) and not self.state.is_relative_to(other),
                      "Stack state overlaps the existing HUB-only installation")

    def state_permissions(self, initializing=False):
        if initializing and not self.state.exists():
            return
        info = self.state.lstat()
        owner = (info.st_uid, info.st_gid)
        m.require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700 and
                  (owner == (m.HUB_UID, m.HUB_GID) or
                   (initializing and owner == (0, 0) and not any(self.state.iterdir()))),
                  "HUB state requires a private directory owned by 23088:23088")

    def material(self, *, recover_xray=False):
        from secure_certificate_import import MANAGED_SLOT, verify_managed_slot
        from secure_certificate_inventory import CONTAINER_TLS

        paths = [Path(self.config[key]) for key in ("RO_XRAY_CONFIG_DIR", "RO_XRAY_ASSET_DIR", "RO_TLS_DIR")]
        state = XrayState(self)
        baseline = state.baseline(recover=recover_xray)
        staging = None
        if self.config["RO_XRAY_BACKEND"] == "unified_adapter" and (
                state.staging.exists() or state.staging.is_symlink()):
            m.require(recover_xray and baseline is not None, "Unexpected Xray staging directory")
            staging = state.check_staging()
        files = {}
        managed_tls = set()
        total = 0
        for directory in paths:
            m.require(protected(directory).is_dir(), "Expected an Xray or TLS directory")
            for item in (directory, *sorted(directory.rglob("*"))):
                if staging is not None and item.is_relative_to(staging):
                    continue
                if self.config["RO_XRAY_BACKEND"] == "unified_adapter" and directory == paths[2] and item != directory:
                    slot = item.relative_to(directory).parts[0]
                    if MANAGED_SLOT.fullmatch(slot):
                        if slot not in managed_tls:
                            m.require(len(managed_tls) < 32, "Too many managed certificate slots")
                            verify_managed_slot(protected(directory / slot), m.HUB_GID)
                            managed_tls.add(slot)
                        continue
                protected(item)
                info = item.stat()
                m.require(len(files) < 256, "Too many stack input paths")
                if item.is_file():
                    total += info.st_size
                    m.require(total <= 512 * 1024**2, "Stack inputs exceed preflight size limit")
                files[str(item)] = [m.file_hash(item) if item.is_file() else None,
                                    stat.S_IMODE(info.st_mode), info.st_gid]
        config = paths[0] / "owrt-remote.json"
        m.require(config.is_file() and config.stat().st_size <= 4 * 1024**2 and
                  not config.stat().st_mode & 0o007,
                  "Xray configuration must be private and no larger than 4 MiB")
        if baseline is not None:
            files[str(config)][0] = hashlib.sha256(baseline).hexdigest()
            record = state.load()
            retained = list(record.get("profiles", []))
            retained.extend(entry for entry in record.get("profile_rollbacks", {}).values() if entry)
            if record.get("profile_pending"):
                retained.extend(record["profile_pending"]["profiles"])
            for entry in retained:
                for field in ("certificate_file", "key_file"):
                    path = Path(entry["profile"].get(field, ""))
                    if path.is_relative_to(CONTAINER_TLS):
                        parts = path.relative_to(CONTAINER_TLS).parts
                        if parts and MANAGED_SLOT.fullmatch(parts[0]):
                            m.require(parts[0] in managed_tls, "Referenced managed certificate slot is missing")
        check_xray(json.loads(config.read_bytes() if baseline is None else baseline), self.plan)
        nginx = self.plan["nginx_conf"]
        if nginx is not None:
            m.require(not nginx.is_relative_to(self.state), "nginx config overlaps HUB state")
            original = render_internal(self.plan)
            allowed = [original]
            if baseline is not None:
                record = state.load()
                allowed = [self.render_profile_nginx(record.get("profiles", []))]
                if recover_xray and record.get("profile_pending"):
                    allowed.append(self.render_profile_nginx(record["profile_pending"]["profiles"]))
            m.require(protected(nginx).is_file() and nginx.stat().st_size <= 1024**2 and
                      nginx.read_text() in allowed,
                      "nginx config differs from the renderer for this env")
            files[str(nginx)] = [hashlib.sha256(original.encode()).hexdigest(),
                                 stat.S_IMODE(nginx.stat().st_mode)]
        return digest(files)

    def render_profile_nginx(self, profiles):
        from secure_ingress import plan_ingress

        plan = self.plan
        if plan["mode"] != "standalone":
            return render_internal(plan)
        routes = dict(plan["routes"])
        reserved = {plan["host"], *routes}
        for item in profiles:
            ingress = plan_ingress(item["profile"], public_port=plan["public"])
            for route in ingress["routes"]:
                name = route["sni"]
                m.require(name not in reserved, "Profile SNI conflicts with a stack route")
                reserved.add(name)
                routes[name] = ingress["backend_port"]
        return render_internal(dict(plan, routes=routes))

    def release(self, *, recover_xray=False, nginx_revision=None):
        images = {}
        for service in self.services:
            if service == "verifier":
                images[service] = images["hub"]
                continue
            reference = self.config[IMAGES[service]]
            records = json.loads(self.inspect_docker("image", "inspect", reference))
            info, = records
            m.require(info["Os"] == "linux" and info["Architecture"] == "amd64" and
                      re.fullmatch(r"sha256:[0-9a-f]{64}", info["Id"]),
                      "Require a local Linux amd64 image for " + service)
            if service != "hub":
                # Require the supplied digest to be associated with the local image.
                m.require(reference in (info.get("RepoDigests") or []),
                          "Image does not match the pinned repository digest for " + service)
            else:
                m.require(re.fullmatch(r"[0-9a-f]{64}", (info["Config"].get("Labels") or {}).get(
                    m.SOURCE_LABEL, "")), "HUB image is missing its source revision")
            images[service] = info["Id"]
        release = {"config": self.config, "images": images, "material": self.material(recover_xray=recover_xray)}
        if nginx_revision is not None:
            m.require("nginx" in self.services and re.fullmatch(r"[a-f0-9]{64}", nginx_revision),
                      "Invalid retained nginx revision")
            release["nginx_revision"] = nginx_revision
        release["revision"] = digest(release)
        release["model"] = self.model(release)
        return release

    def verify_release(self, release, *, recover_xray=False):
        m.require(self.config == release["config"] and self.release(recover_xray=recover_xray,
                      nginx_revision=release.get("nginx_revision")) == release,
                  "Stack images, configuration or rendered model changed")

    def preflight(self, release):
        self.verify_release(release)
        if "nginx" in self.services:
            verify_certificate(Path(self.config["RO_TLS_DIR"]), self.plan["host"])
        for service, command in (("xray", ("run", "-test", "-config", "/etc/xray/owrt-remote.json")),
                                 ("nginx", ("nginx", "-t"))):
            if service in self.services:
                try:
                    self.compose("run", "--rm", "--no-deps", "--pull", "never", "-T", service,
                                 *command, release=release)
                except subprocess.CalledProcessError as exc:
                    raise m.Blocked(service + " configuration test failed") from exc
        self.verify_release(release)

    def inspect_docker(self, *args):
        return docker(*args, timeout=self.command_timeout)

    def inspect(self, *releases):
        project_label = "com.docker.compose.project"
        service_label = "com.docker.compose.service"
        ids = self.inspect_docker("ps", "-aq", "--filter", "label=" + project_label + "=" + self.name).split()
        names = {self.name + "-" + service for service in self.services}
        # Detect foreign containers occupying a reserved name before Compose acts.
        for name in names:
            ids.extend(self.inspect_docker("ps", "-aq", "--filter", "name=^/" + name + "$").split())
        containers = json.loads(self.inspect_docker("container", "inspect", *sorted(set(ids)))) if ids else []
        result = {}
        for item in containers:
            labels = item["Config"]["Labels"] or {}
            service = labels.get(service_label)
            m.require(service in self.services and service not in result and
                      labels.get(project_label) == self.name and
                      item["Name"] == "/" + self.name + "-" + service,
                      "Unexpected container in the stack project")
            m.require(any(item["Image"] == r["images"].get(service) and
                          (service in {"hub", "verifier"} or labels.get(REVISION) ==
                           (r.get("nginx_revision", r["revision"]) if service == "nginx" else r["revision"])) for r in releases) and
                      (self.owns_hub(item) if service == "hub" else labels.get(OWNER) == self.owner) and
                      (service != "verifier" or self.owns_verifier(item)),
                      "Unexpected container in the stack project")
            result[service] = item
        return result

    def ports(self):
        plan = self.plan
        ports = {"hub": [("127.0.0.1", plan["hub"])],
                 "xray": [("127.0.0.1", port) for port in
                          {plan["wss"], *plan["routes"].values(), *XrayState(self).managed_ports()}]}
        if "verifier" in self.services:
            ports["verifier"] = [("127.0.0.1", plan["verifier"])]
        if "nginx" in self.services:
            ports["nginx"] = [("127.0.0.1", plan["tls"]), ("127.0.0.1", plan["health"])]
        if plan["mode"] == "standalone":
            ports["nginx"].extend(("0.0.0.0", plan[key]) for key in ("http", "public"))
        return ports

    def ports_free(self, running=()):
        with contextlib.ExitStack() as resources:
            for service, ports in self.ports().items():
                if service in running:
                    continue
                for addr, port in ports:
                    sock = resources.enter_context(socket.socket())
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        sock.bind((addr, port))
                    except OSError as exc:
                        raise m.Blocked(f"{service} TCP port {port} is occupied") from exc

    def readiness(self, release):
        records = self.inspect(release)
        ready = {service: False for service in self.services}
        for service, probe in (("hub", self.hub_ready), ("xray", self.xray_ready), ("nginx", self.nginx_ready),
                               ("verifier", self.verifier_ready)):
            item = records.get(service)
            if item and item["State"]["Status"] == "running":
                try:
                    ready[service] = probe(item)
                except (OSError, http.client.HTTPException, ValueError):
                    ready[service] = False
        return ready

    def verifier_ready(self, _item):
        return m.health(self.plan["verifier"], attempts=1)

    def hub_ready(self, item):
        revision = item["Config"]["Labels"][m.SOURCE_LABEL]
        return m.health(self.plan["hub"], attempts=1, revision=revision)

    def xray_ready(self, _item, extra_ports=None):
        if extra_ports is None:
            extra_ports = XrayState(self).managed_ports()
        for port in set(self.plan["routes"].values()):
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                pass
        deadline = time.monotonic() + 3
        for port in extra_ports:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            with socket.create_connection(("127.0.0.1", port), timeout=min(0.5, remaining)):
                pass
        return websocket(http.client.HTTPConnection("127.0.0.1", self.plan["wss"], timeout=2),
                         self.plan["host"], self.plan["wss_path"])

    def nginx_ready(self, _item):
        plan = self.plan
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", plan["health"], timeout=2)) as conn:
            conn.request("GET", "/healthz")
            with conn.getresponse() as response:
                if response.status != 200:
                    return False
        with contextlib.closing(self.ingress()) as conn:
            conn.connect()
            return True

    def ingress(self):
        # Use SNI and verify the configured TLS leaf on the actual ingress socket.
        plan = self.plan
        cert = Path(self.config["RO_TLS_DIR"]) / "fullchain.pem"
        tls = ssl.create_default_context(cafile=str(cert))
        tls.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        port = plan["public"] if plan["mode"] == "standalone" else plan["tls"]
        return Ingress(plan["host"], port, tls)

    def routed_ready(self):
        with contextlib.closing(self.ingress()) as conn:
            conn.request("GET", "/health")
            with conn.getresponse() as response:
                payload = json.loads(response.read(4096))
                if (response.status != 200 or not isinstance(payload, dict) or
                        payload.get("ok") is not True):
                    return False
        if "verifier" in self.services:
            with contextlib.closing(self.ingress()) as conn:
                conn.request("POST", VERIFIER_PATH, body="{}")
                with conn.getresponse() as response:
                    if response.status != 403 or json.loads(response.read(1024)) != {"ok": False}:
                        return False
        return websocket(self.ingress(), self.plan["host"], self.plan["wss_path"])

    def await_ready(self, release):
        deadline = time.monotonic() + 45
        while True:
            ready = self.readiness(release)
            if all(ready.values()):
                try:
                    if "nginx" not in self.services or self.routed_ready():
                        return
                except (OSError, http.client.HTTPException, ValueError):
                    pass
                ready["HTTPS routing"] = False
            m.require(time.monotonic() < deadline, "Readiness failed: " +
                      ", ".join(name for name, ok in ready.items() if not ok))
            time.sleep(1)

    def stop(self, *releases):
        self.guard()
        containers = self.inspect(*releases)
        for service in reversed(self.services):
            item = containers.get(service)
            if item and item["State"]["Status"] not in {"created", "exited"}:
                docker("stop", item["Id"])
        m.require(all(item["State"]["Status"] in {"created", "exited"}
                      for item in self.inspect(*releases).values()), "Stack did not stop")

    def up(self, release, *allowed):
        self.guard()
        self.state_permissions()
        self.verify_release(release)
        containers = self.inspect(release, *allowed)
        running = [service for service, item in containers.items()
                   if item["State"]["Status"] == "running"]
        self.ports_free(running)
        self.compose("up", "-d", "--no-build", "--pull", "never", *self.services, release=release)
        self.await_ready(release)

    def repair(self, release):
        # Restart only unhealthy services from the verified release. A process
        # can be alive while its application listener is unavailable.
        failed = {service for service, ready in self.readiness(release).items() if not ready}
        self.guard()
        for service, item in self.inspect(release).items():
            if service in failed and item["State"]["Status"] in {"running", "restarting"}:
                docker("stop", item["Id"])
        self.up(release)

    def save(self, journal):
        m.durable_write(self.journal, json.dumps(dict(journal, version=1), sort_keys=True) + "\n")

    def publish(self, config):
        m.durable_write(self.path, "".join(f"{key}={value}\n" for key, value in sorted(config.items())))


class Ingress(http.client.HTTPSConnection):
    """Connect to the local ingress port while using the configured DNS SNI."""
    def __init__(self, domain, port, context):
        super().__init__(domain, port, timeout=3, context=context)
        self._create_connection = lambda addr, *args: socket.create_connection(("127.0.0.1", addr[1]), *args)


def recovered(stack, record):
    tx = record["pending"]
    source, target = record["current"], tx["target"]
    stack.guard()
    if stack.config == target["config"]:
        # On initial start or after the env commit, converge the selected release.
        stack.preflight(target)
        if source:
            m.require(m.schema_fingerprint(stack.config) == tx["target_schema"],
                      "Committed SQLite schema changed")
        stack.up(target, *([source] if source else []))
        observed_schema = m.schema_fingerprint(stack.config)
        if source:
            m.require(observed_schema == tx["target_schema"],
                      "Committed SQLite schema changed after restart")
        stack.save(dict(record, current=target, previous=source, previous_schema=tx.get("schema"),
                        snapshot=tx.get("snapshot"), pending=None))
        return

    m.require(source is not None and stack.config == source["config"],
              "Stack env differs from both journal releases")
    stack.stop(source, target)
    m.require(m.schema_fingerprint(stack.config) == tx["schema"],
              "SQLite schema changed; automatic rollback blocked, live state preserved")
    stack.preflight(source)
    stack.up(source, target)
    m.require(m.schema_fingerprint(stack.config) == tx["schema"], "Recovered SQLite schema changed")
    stack.save(dict(record, pending=None))


def update(stack, record, candidate, *, rollback=False, acknowledge=False):
    source = record["current"]
    m.require(source is not None, "Start the stack before changing releases")
    m.require({key: value for key, value in candidate.config.items() if key not in UPDATE_KEYS} ==
              {key: value for key, value in stack.config.items() if key not in UPDATE_KEYS},
              "Update cannot change project, endpoints, mode or HUB state")
    if XrayState(stack).exists():
        m.require(candidate.config["RO_XRAY_CONFIG_DIR"] == stack.config["RO_XRAY_CONFIG_DIR"],
                  "An enrolled stack must retain its managed Xray config directory")
    stack.verify_release(source)
    target = candidate.release(nginx_revision=record["previous"].get("nginx_revision")
                               if rollback else None)
    m.require(source["material"] != target["material"] or source["images"] != target["images"],
              "Candidate does not change images or staged inputs")
    if source["images"]["hub"] != target["images"]["hub"]:
        m.require(acknowledge or rollback, "HUB update requires --acknowledge-schema-risk")
    m.require(all(stack.readiness(source).values()), "Current release is not ready")
    candidate.preflight(target)
    schema = m.schema_fingerprint(stack.config)
    if rollback:
        m.require(target == record["previous"] and schema == record["previous_schema"],
                  "Prior images or SQLite schema are incompatible")

    tx = {"target": target, "schema": schema, "target_schema": None, "snapshot": None}
    stack.save(dict(record, pending=tx))
    try:
        stack.stop(source)
        m.require(m.schema_fingerprint(stack.config) == schema, "SQLite schema changed before switch")
        tx["snapshot"] = str(stack.backup(source))
        stack.save(dict(record, pending=tx))
        candidate.up(target, source)
        tx["target_schema"] = m.schema_fingerprint(candidate.config)
        if rollback:
            m.require(tx["target_schema"] == schema, "Rollback changed the SQLite schema")
        stack.save(dict(record, pending=tx))
        stack.publish(candidate.config)
        stack.save(dict(record, current=target, previous=source, previous_schema=schema,
                        snapshot=tx["snapshot"], pending=None))
    except Exception:
        # Read the journal and active env again in case an atomic rename already succeeded.
        persisted = json.loads(stack.journal.read_text())
        if persisted["pending"]:
            recovered(Stack(stack.path, open_settings(stack.path)), persisted)
        raise


def initialize(stack, record):
    stack.guard()
    stack.inspect()
    stack.state_permissions(initializing=True)
    m.require(not stack.state.exists() or not any(stack.state.iterdir()),
              "Initial start requires empty stack state")
    stack.ports_free()
    release = stack.release()
    stack.preflight(release)
    if not stack.state.exists():
        stack.state.mkdir(mode=0o700)
    os.chown(stack.state, m.HUB_UID, m.HUB_GID)
    m.sync_directory(stack.state)
    m.sync_directory(stack.state.parent)
    tx = {"target": release}
    stack.save(dict(record, pending=tx))
    try:
        stack.up(release)
        m.schema_fingerprint(stack.config)
    except Exception:
        stack.stop(release)
        raise
    stack.save(dict(record, current=release, pending=None))


def run(args):
    stack = Stack(args.env_file, open_settings(args.env_file))
    record = {"version": 1, "current": None, "pending": None}
    if stack.journal.exists() or stack.journal.is_symlink():
        record = json.loads(protected(stack.journal).read_text())
        m.require(record.get("version") == 1, "Unsupported stack journal")
    current, pending = record["current"], record["pending"]
    action = args.operation
    state = XrayState(stack)
    if state.exists():
        state.baseline()
    m.require(not pending or action in {"recover", "status"}, "Pending stack transaction: run stack recover")
    m.require(record.get("core_stopped") is None or action in {"status", "backup", "validate", "install-host-services"} or (action == "recover" and pending and pending.get("kind") == "core"),
              "Xray is intentionally stopped; use Core Manager to start it")
    if not pending and current:
        m.require(current["config"] == stack.config, "Active env changed outside Docker Manager")

    if action == "status":
        release = pending["target"] if pending and pending["target"]["config"] == stack.config else current
        if pending:
            print("Pending stack transaction")
        if release:
            ready = stack.readiness(release) if not pending else {"ready": False}
            print(json.dumps(ready))
            m.require(all(ready.values()), "Stack is not ready")
        else:
            stack.inspect()
            print("Stack is uninitialized")
        return
    if action == "install-host-services":
        from stack_host_install import prepare
        m.require(not m.pending_transaction(), "Pending HUB-only transaction: run recover")
        prepare(stack)
    elif action == "validate":
        stack.state_permissions(initializing=current is None)
        containers = stack.inspect(*([current] if current else []))
        stack.ports_free({service for service, item in containers.items()
                          if item["State"]["Status"] == "running"})
        stack.preflight(current or stack.release())
        for filename in render_external(stack.plan):
            print("External ingress review artifact:", filename)
    else:
        m.require(not m.pending_transaction(), "Pending HUB-only transaction: run recover")
        stack.guard()
        if action == "recover" and pending:
            if pending.get("kind") == "core":
                from core_job_runner import settle_unified_jobs
                from unified_core_manager import CoreManager, legacy_exclusion
                from unified_xray_adapter import Adapter
                with legacy_exclusion():
                    CoreManager(Adapter(stack.path)).recover(stack, record)
                    settle_unified_jobs(stack)
            else:
                recovered(stack, record)
        elif action == "start" and not current:
            initialize(stack, record)
        else:
            m.require(current is not None, "Stack is uninitialized")
            if action == "backup":
                stack.backup(current)
            elif action == "stop":
                stack.stop(current)
            elif action in {"start", "recover"}:
                stack.preflight(current)
                m.schema_fingerprint(stack.config)
                if action == "recover":
                    stack.repair(current)
                else:
                    stack.up(current)
            elif action == "update":
                candidate = Stack(stack.path, open_settings(args.candidate_env))
                update(stack, record, candidate, acknowledge=args.acknowledge_schema_risk)
            elif action == "rollback":
                m.require(record.get("previous"), "No verified prior stack release")
                update(stack, record, Stack(stack.path, record["previous"]["config"]), rollback=True)
    print("STACK", action, "PASS")


if __name__ == "__main__":
    raise SystemExit("Use docker/manager.py stack")
