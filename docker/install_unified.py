#!/usr/bin/env python3
"""Bootstrap a private, lifecycle-managed Router Orchestrator deployment."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, closing
import errno
import fcntl
import getpass
import http.client
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import manager as m
from stack_runtime import Ingress, Stack, open_settings, protected, verify_certificate, websocket
from install_nginx import Config, Transaction, capture, plan_changes, verify_probes
from orchestrator_stack_config import MODES, VERIFIER_PATH, nginx_host, stack_plan
from orchestrator_setup_profiles import InvalidPlan
from secure_publication_transaction import atomic
from stack_host_install import ADAPTER, TIMER, UNIT_DIRECTORY, WATCHDOG
from transport_profiles import ProfileError

BASE = m.HUB_DEPLOY_ROOT
SOURCE = BASE / "src"
PRIVATE = BASE / "installation"
ENV = PRIVATE / "stack.env"
JOURNAL = PRIVATE / "installer.json"
SOURCE_URL = "https://github.com/indie-master/luci-app-owrt-remote.git"
PROJECT = "router-orchestrator-managed"
TERMINAL_USER = "roterm"
TERMINAL_MARK = "Router Orchestrator managed terminal"
TERMINAL_HOME = BASE / "terminal-home"
TERMINAL_SERVICE = "router-orchestrator-terminal.service"
TERMINAL_TIMER = "router-orchestrator-terminal.timer"
TERMINAL = PRIVATE / "terminal"
HUB_UNITS = (ADAPTER, WATCHDOG, TIMER)
ACTIVE_UNITS = (ADAPTER, TIMER, TERMINAL_TIMER)
LOCK = Path("/run/lock/router-orchestrator-installer.lock")
XRAY = "ghcr.io/xtls/xray-core@sha256:447ffc750a0b87d6e4f2c38425f68105bfc8c789e59c22d83b94eb7e1e648c50"
NGINX = "nginx@sha256:667473807103639a0aca5b49534a216d2b64f0fb868aaa801f023da0cdd781c7"


def run(*argv, data=None, timeout=60, check=True, live=False, cwd=None):
    command = [str(arg) for arg in argv]
    result = subprocess.run(command, input=data, text=True, cwd=cwd, timeout=timeout,
                            stdin=subprocess.DEVNULL if data is None else None,
                            stdout=None if live else subprocess.PIPE,
                            stderr=None if live else subprocess.PIPE)
    if check and result.returncode:
        # Owner, keys and input file contents are passed on stdin and excluded from diagnostics.
        error = (result.stdout or "") + (result.stderr or "")
        raise m.Blocked(f"{' '.join(command[:3])} failed ({result.returncode})" +
                        (f"\n{error.strip()[-1800:]}" if data is None and error else ""))
    return result


def exists(path):
    return path.exists() or path.is_symlink()


def save(record):
    m.durable_write(JOURNAL, json.dumps(record, sort_keys=True) + "\n")


def record_on_disk():
    return json.loads(protected(JOURNAL).read_text()) if exists(JOURNAL) else None


def stack_cli(*args, check=True, live=False):
    return run(sys.executable, SOURCE / "docker/manager.py", "stack", "--env-file", ENV, *args,
               timeout=600, check=check, live=live)


def root_guard():
    m.require(not exists(BASE / "data") and not exists(Path("/var/lib/owrt-remote")),
              "Existing Router Orchestrator/legacy state was found. Dedicated installer stopped.")
    m.require(not exists(PRIVATE / "state/.xray-maintenance-hold"),
              "Xray maintenance HOLD is active")


def distro():
    m.require(sys.platform == "linux" and platform.machine() == "x86_64", "Linux amd64 is required")
    info = platform.freedesktop_os_release()
    supported = {("ubuntu", "24.04"): ("docker.io", "docker-compose-v2"),
                 ("debian", "12"): ("docker.io", "docker-compose-plugin")}
    version = (info["ID"], info["VERSION_ID"])
    m.require(version in supported, "Ubuntu 24.04 or Debian 12 is required")
    return supported[version]


def yes(args, flag, question):
    if getattr(args, flag):
        return
    m.require(not args.non_interactive, f"Approval requires --{flag.replace('_', '-')}")
    m.require(ask(question, "no").lower() in {"yes", "y"}, "Operator declined")


def ask(label, default=None):
    with open("/dev/tty", "w") as prompt, open("/dev/tty") as answers:
        print(label + (f" [{default}]" if default else ""), end=": ", file=prompt, flush=True)
        value = answers.readline()
    m.require(bool(value), "Interactive input closed")
    return value.strip() or default or ""


def apt(packages, *, live=True):
    run("apt-get", "update", timeout=600, live=live)
    run("apt-get", "install", "-y", "--no-install-recommends", "--no-upgrade", *packages,
        timeout=1200, live=live)


def preflight(args, *, managed):
    packages = distro()
    root_guard()
    protected(BASE.parent)
    m.require(Path("/run/systemd/system").is_dir(), "A booted systemd host is required")
    m.require((os.cpu_count() or 0) >= 2, "At least two CPUs are required")
    memory = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines() if ":" in line)
    m.require(int(memory["MemTotal"].split()[0]) >= 1800000 and
              int(memory["MemAvailable"].split()[0]) >= 850000, "Insufficient system or available memory")
    m.require(shutil.disk_usage(BASE.parent).free >= 8 * 1024**3, "At least 8 GiB free under /opt is required")
    required = {"git": "git", "openssl": "openssl", "curl": "curl", "ss": "iproute2",
                "ssh": "openssh-client", "ssh-keygen": "openssh-client"}
    if args.mode != "standalone":
        required.update(unshare="util-linux", mount="mount")
    if args.acme_email:
        required["certbot"] = "certbot"
    missing = {package for cmd, package in required.items() if not shutil.which(cmd)}
    if args.acme_email and ("certbot" in missing or
                            "dns-cloudflare" not in run("certbot", "plugins", check=False).stdout):
        missing.update(("certbot", "python3-certbot-dns-cloudflare"))
    need_docker = not shutil.which("docker")
    if need_docker:
        m.require(args.mode == "standalone", "Shared hosts must already provide rootful Docker")
        missing.update(packages)
    elif run("docker", "compose", "version", "--short", check=False).returncode:
        plugin = "docker-compose-plugin" if run("apt-cache", "show", "docker-ce",
                                               check=False).returncode == 0 else packages[1]
        missing.add(plugin)
    if missing:
        print("Missing dependencies:", ", ".join(sorted(missing)), flush=True)
        m.require(not args.preflight, "Read-only preflight found missing dependencies")
        apt(sorted(missing))
    info = json.loads(run("docker", "info", "--format", "{{json .}}").stdout)
    m.require(not any("rootless" in option for option in info["SecurityOptions"]) and
              run("docker", "context", "show").stdout.strip() == "default",
              "Default local rootful Docker is required")
    m.require(shutil.disk_usage(info["DockerRootDir"]).free >= 8 * 1024**3,
              "At least 8 GiB available for the local Docker data root is required")
    version = run("docker", "compose", "version", "--short").stdout.strip()
    match = re.match(r"v?(\d+)\.(\d+)", version)
    m.require(match and tuple(map(int, match.groups())) >= (2, 39),
              "Docker Compose 2.39 or newer is required")
    m.require(not m.status_service(), "A legacy HUB service is active")
    if not managed:
        m.require(not run("docker", "ps", "-aq", "--filter",
                          f"label=com.docker.compose.project={PROJECT}").stdout.strip(),
                  "A Docker project already uses the Router Orchestrator name")
        for unit in (*HUB_UNITS, TERMINAL_SERVICE, TERMINAL_TIMER, "owrt-remote.service"):
            m.require(run("systemctl", "show", "-p", "LoadState", "--value", unit,
                          check=False).stdout.strip() == "not-found", f"Existing systemd unit {unit}")
        m.require(account() is None and not exists(TERMINAL_HOME), "The terminal account or home already exists")
    m.require(Path("/etc/ssh/ssh_host_ed25519_key.pub").is_file(), "Existing sshd needs an Ed25519 host key")
    with socket.create_connection(("127.0.0.1", 22), timeout=3) as connection:
        m.require(connection.recv(255).startswith(b"SSH-"), "Existing local sshd must listen on 127.0.0.1:22")
    print(f"Preflight: {socket.gethostname()} | {version} | Docker {info['ServerVersion']}", flush=True)


def fill_args(args, record):
    if record:
        for field in ("mode", "host"):
            value = record[field]
            m.require(getattr(args, field) in (None, value), f"Cannot change installed {field}")
            setattr(args, field, value)
    if not args.non_interactive and (not record or record["phase"] == "preparing"):
        if not args.mode:
            args.mode = ask("Mode (external-stream, external-only, standalone)", "external-stream")
        if not args.host:
            args.host = ask("DNS name for the HTTPS panel")
        if not (args.preflight or exists(PRIVATE / "material-ready") or args.cert or args.key or args.acme_email):
            if ask("TLS (existing, acme)", "existing") == "acme":
                args.acme_email = ask("ACME account email")
                args.acme_credentials = Path(ask("Path to a root-private Cloudflare DNS API ini"))
            else:
                args.cert = Path(ask("Path to the complete TLS certificate chain"))
                args.key = Path(ask("Path to the TLS private key"))
        if not record and not args.preflight and args.mode != "standalone" and not args.transport_route:
            routes = ask("Optional transport SNI[:loopback-port], separated by commas")
            args.transport_route = [route.strip() for route in routes.split(",") if route.strip()]
    m.require(args.mode in MODES and args.host, "Provide --mode and --host")
    args.host = nginx_host(args.host)
    m.require(bool(args.cert) == bool(args.key) and bool(args.acme_email) == bool(args.acme_credentials)
              and not (args.cert and args.acme_email), "Supply a TLS pair or ACME email and credentials together")
    if not args.preflight and (not record or record["phase"] == "preparing" and not exists(PRIVATE / "material-ready")):
        m.require(args.cert or args.acme_email, "Provide TLS inputs")
    if args.public_ip:
        addresses = {address[4][0] for address in socket.getaddrinfo(args.host, 443, socket.AF_INET)}
        m.require(addresses == {args.public_ip}, "Panel A records must resolve to the specified staging VPS")


def password(args):
    owner = args.owner or (ask("Owner username", "owner") if not args.non_interactive else "")
    m.require(re.fullmatch(r"[a-zA-Z0-9_.-]{1,48}", owner or ""), "Provide a valid Owner username")
    if args.owner_password_file:
        secret = private_input(args.owner_password_file).read_text().rstrip("\r\n")
    else:
        m.require(not args.non_interactive, "Provide --owner-password-file")
        secret = getpass.getpass("Owner password: ")
        m.require(secret == getpass.getpass("Repeat Owner password: "), "Owner passwords differ")
    m.require(16 <= len(secret) <= 256, "Owner password must contain 16 to 256 characters")
    return owner, secret


def private_input(path):
    resolved = protected(path.resolve(strict=True))
    m.require(resolved.is_file() and not resolved.stat().st_mode & 0o077, f"Expected a root-private file: {path}")
    return resolved


def reserve_ports():
    resources = ExitStack()

    def reserve():
        sock = resources.enter_context(socket.socket())
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

    return resources, reserve


def config_for(args, reserve):
    config = {
        "RO_STACK_NAME": PROJECT, "RO_STACK_MODE": args.mode, "RO_XRAY_BACKEND": "unified_adapter",
        "RO_IMAGE": "router-orchestrator-hub:" + args.sha[:12],
        "RO_XRAY_IMAGE": XRAY, "RO_NGINX_IMAGE": NGINX,
        "RO_PUBLIC_URL": "https://" + args.host, "RO_STATE_DIR": str(PRIVATE / "state"),
        "RO_XRAY_CONFIG_DIR": str(PRIVATE / "xray"), "RO_XRAY_ASSET_DIR": str(PRIVATE / "assets"),
        "RO_TLS_DIR": str(PRIVATE / "tls"), "RO_NGINX_CONF": str(PRIVATE / "generated/nginx.conf"),
        "RO_PORT": str(reserve()), "RO_WSS_PORT": str(reserve()), "RO_VERIFIER_PORT": str(reserve()),
    }
    if args.mode != "external-only":
        config.update(RO_TLS_PORT=str(reserve()), RO_NGINX_HEALTH_PORT=str(reserve()))
    if args.acme_email:
        config.update(RO_ACME_EMAIL=args.acme_email, RO_ACME_DNS_CLOUDFLARE_INI=str(PRIVATE / "cloudflare.ini"))
    return config


def verify_port(port):
    with socket.socket() as sock:
        try:
            sock.bind(("0.0.0.0", port))
        except OSError as exc:
            raise m.Blocked(f"Standalone TCP {port} is already occupied") from exc


def external_config():
    m.require(shutil.which("nginx") and not run("systemctl", "is-active", "nginx", check=False).returncode,
              "External mode requires the existing nginx systemd service")
    return Config(run("nginx", "-T").stdout)


def plan_ingress(args, config, reserve, *, prepare=False, module=None):
    plan = stack_plan(config)
    if args.mode == "standalone":
        m.require(not args.transport_route, "Standalone manages profile SNI through the existing Host Adapter")
        if not exists(ENV) or not exists(Stack(ENV, config).journal):
            for port in (80, 443):
                verify_port(port)
        return None
    discovered = external_config()
    routes = {}
    reserved = set(int(config[key]) for key in ("RO_PORT", "RO_WSS_PORT", "RO_VERIFIER_PORT"))
    reserved.update(value for value in (plan["health"], plan["tls"]) if value)
    for route in args.transport_route:
        hostname, sep, value = route.partition(":")
        hostname = nginx_host(hostname)
        port = int(value) if sep else reserve()
        m.require(hostname != args.host and hostname not in routes and 1024 <= port <= 65535
                  and port not in reserved, "Conflicting transport SNI or loopback port")
        if sep:
            sock = socket.socket()
            try:
                sock.bind(("127.0.0.1", port))
            finally:
                sock.close()
        routes[hostname] = port
    auxiliary = {"stream": PRIVATE / "nginx-stream.conf", "http": PRIVATE / "nginx-http.conf",
                 "tls": Path(config["RO_TLS_DIR"])}
    files, names, addresses, migration = plan_changes(
        discovered, dict(plan, routes=routes), auxiliary, reserve, True, stream_module=module)
    print("nginx plan:", "move existing HTTPS listeners to loopback; front them with one SNI stream server"
          if migration else "add project routes to the current TCP 443 topology", flush=True)
    for path in sorted(files):
        print(f"  {path}", flush=True)
    for hostname, target in routes.items():
        print(f"  transport: {hostname}:443 -> 127.0.0.1:{target}", flush=True)
    if migration and prepare:
        yes(args, "approve_http_migration", "Approve migration of legacy HTTPS to a loopback listener? yes/no")
    return discovered, files, names, addresses, migration


def stream_dependency(discovered):
    version = run("nginx", "-V").stderr
    m.require("--with-http_realip_module" in version, "HTTP migration requires nginx real-IP support")
    if re.search(r"--with-stream(?:\s|$)", version):
        return None
    for node in discovered.root:
        if node.name == "load_module" and "ngx_stream_module.so" in node.words[1]:
            return None
    m.require("--with-stream=dynamic" in version, "External nginx has no stream module support")
    for path in (Path("/usr/lib/nginx/modules/ngx_stream_module.so"), Path("/usr/share/nginx/modules/ngx_stream_module.so")):
        if path.is_file():
            return protected(path.resolve())
    # Extract the distribution's module to project files. Package installation
    # scripts must not implicitly reload the already active host nginx.
    with TemporaryDirectory(prefix="router-orchestrator-") as directory:
        scratch = Path(directory)
        run("apt-get", "update", timeout=600, live=True)
        run("apt-get", "download", "libnginx-mod-stream", cwd=scratch, timeout=180, live=True)
        archive, = scratch.glob("libnginx-mod-stream_*.deb")
        run("dpkg-deb", "-x", archive, scratch / "package")
        source, = (scratch / "package").rglob("ngx_stream_module.so")
        dest = PRIVATE / "ngx_stream_module.so"
        atomic(dest, source.read_bytes(), 0o644)
        return dest


def write_env(config, path=ENV):
    m.durable_write(path, "".join(f"{key}={value}\n" for key, value in config.items()))


def clear_default_acl(path):
    protected(path)
    try:
        os.removexattr(path, "system.posix_acl_default", follow_symlinks=False)
    except OSError as exc:
        if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
            raise


def configure_sources(args, record):
    if not exists(SOURCE):
        pending = BASE / ".src-pending"
        if exists(pending):
            shutil.rmtree(protected(pending))
        pending.mkdir(mode=0o700)
        clear_default_acl(pending)
        run("git", "clone", "--no-hardlinks", "--no-checkout", m.ROOT, pending, timeout=180)
        run("git", "-C", pending, "checkout", "--detach", args.sha)
        run("git", "-C", pending, "remote", "set-url", "origin", SOURCE_URL)
        os.replace(pending, SOURCE)
        m.sync_directory(BASE)
    actual = run("git", "-C", SOURCE, "rev-parse", "HEAD").stdout.strip()
    m.require(actual == record["sha"], "Installed source differs from the installer record")
    m.require(not run("git", "-C", SOURCE, "status", "--porcelain").stdout.strip(), "Installed source has local edits")
    for path in ("docker/manager.py", "docker/host_adapter.py", "docker/xray_watchdog.py"):
        protected(SOURCE / path)


def inspect_image(ref):
    item, = json.loads(run("docker", "image", "inspect", ref).stdout)
    m.require(item["Os"] == "linux" and item["Architecture"] == "amd64", f"Incorrect image architecture: {ref}")
    m.require(re.fullmatch(r"sha256:[0-9a-f]{64}", item["Id"]), f"Invalid local image ID: {ref}")
    return item


def build(sha, config, *, source=SOURCE):
    for ref, version in ((XRAY, "26.10.21"), (NGINX, "1.29.3")):
        if ref == NGINX and config["RO_STACK_MODE"] == "external-only":
            continue
        if run("docker", "image", "inspect", ref, check=False).returncode:
            run("docker", "pull", "--platform", "linux/amd64", ref, timeout=600, live=True)
        m.require(ref in (inspect_image(ref)["RepoDigests"] or ()), f"Image digest differs: {ref}")
        if ref == XRAY:
            output = run("docker", "run", "--rm", "--network=none", "--pull=never", ref, "version").stdout
            m.require(output.startswith("Xray " + version + " "), "Unexpected Xray version")
        else:
            query = run("docker", "run", "--rm", "--network=none", "--pull=never", "--entrypoint",
                        "nginx", ref, "-V").stderr
            m.require(f"nginx/{version}" in query and "--with-stream_ssl_preread_module" in query,
                      "Unexpected nginx version or build options")
    hub = "router-orchestrator-hub:" + sha[:12]
    if run("docker", "image", "inspect", hub, check=False).returncode:
        run(sys.executable, source / "docker/manager.py", "build", timeout=900, live=True)
    image = inspect_image(hub)
    m.require(image["Config"]["Labels"][m.SOURCE_LABEL] == m.file_hash(source / "vps/owrt-remote-hub.py"),
              "HUB image source label does not match the reviewed checkout")
    return hub, image["Id"]


def material(args, config):
    for folder in ("xray", "assets", "tls"):
        path = PRIVATE / folder
        path.mkdir(mode=0o755, exist_ok=True)
        # Container bind mounts expose these directories to the fixed service UID
        # without exposing the private parent on the host.
        protected(path).chmod(0o755)
    plan = stack_plan(config)
    if args.cert:
        cert, key = protected(args.cert.resolve(strict=True)), private_input(args.key)
    else:
        atomic(PRIVATE / "cloudflare.ini", private_input(args.acme_credentials).read_bytes(), 0o600)
        from secure_certificate_import import issue_acme
        stack = Stack(ENV, config)
        stack.transport_store.mkdir(mode=0o700, exist_ok=True)
        _, lineage = issue_acme(stack, args.host)
        cert, key = lineage / "fullchain.pem", lineage / "privkey.pem"
    tls = Path(config["RO_TLS_DIR"])
    atomic(tls / "fullchain.pem", cert.read_bytes(), 0o644)
    atomic(tls / "privkey.pem", key.read_bytes(), 0o640, (0, m.HUB_GID))
    verify_certificate(tls, args.host)
    run("openssl", "x509", "-in", tls / "fullchain.pem", "-noout", "-checkend", "604800")
    xray = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": plan["wss"], "protocol": "vless",
                      "settings": {"clients": [], "decryption": "none"},
                      "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": plan["wss_path"]}}}],
        "outbounds": [{"protocol": "blackhole", "tag": "deny"}],
    }
    atomic(PRIVATE / "xray/owrt-remote.json", json.dumps(xray).encode(), 0o640, (0, m.HUB_GID))
    generated = PRIVATE / "generated"
    if exists(generated):
        shutil.rmtree(protected(generated))
    run(sys.executable, SOURCE / "tools/orchestrator_stack_config.py",
        "--env-file", ENV, "--output-dir", generated)
    ready = PRIVATE / "material-ready"
    m.durable_write(ready, "1\n")


def account():
    try:
        return pwd.getpwnam(TERMINAL_USER)
    except KeyError:
        return None


def prepare_terminal():
    TERMINAL.mkdir(mode=0o700, exist_ok=True)
    key = TERMINAL / "key"
    if not exists(key):
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
    # A default filesystem ACL can override ssh-keygen's umask.
    protected(key).chmod(0o600)
    public = run("ssh-keygen", "-y", "-f", private_input(key)).stdout.strip()
    hostkey = protected(Path("/etc/ssh/ssh_host_ed25519_key.pub")).read_text().split()
    m.require(len(hostkey) >= 2 and hostkey[0] == "ssh-ed25519", "Invalid local SSH host key")
    m.durable_write(TERMINAL / "known", "127.0.0.1 " + " ".join(hostkey[:2]) + "\n")
    user = account()
    if not user:
        m.require(not exists(TERMINAL_HOME), "Unexpected terminal home")
        run("useradd", "--create-home", "--home-dir", TERMINAL_HOME, "--shell", "/bin/bash",
            "--comment", TERMINAL_MARK, "-K", "CREATE_MAIL_SPOOL=no", TERMINAL_USER)
        user = account()
    m.require(user.pw_gecos == TERMINAL_MARK and user.pw_dir == str(TERMINAL_HOME)
              and user.pw_uid != 0, "Foreign terminal user")
    # Use a password-locked account. The dedicated authorized key admits only loopback SSH.
    os.chown(TERMINAL_HOME, 0, 0)
    TERMINAL_HOME.chmod(0o755)
    auth = TERMINAL_HOME / ".ssh"
    m.require(not auth.is_symlink() and not TERMINAL_HOME.is_symlink(), "Unexpected terminal SSH files")
    auth.mkdir(mode=0o755, exist_ok=True)
    auth.chmod(0o755)
    authorized = auth / "authorized_keys"
    payload = f'from="127.0.0.1",restrict,pty {public}\n'
    if exists(authorized):
        m.require(authorized.is_file() and not authorized.is_symlink() and authorized.read_text() == payload,
                  "Terminal authorized key changed")
    else:
        atomic(authorized, payload.encode(), 0o644)
    m.durable_write(TERMINAL / "ready", f"{user.pw_uid}\n")


def install_terminal_units():
    service = (
        "[Unit]\nDescription=Load Router Orchestrator VPS Terminal key into the HUB runtime\n"
        "After=docker.service\n\n[Service]\nType=oneshot\n"
        f"ExecStart=/usr/bin/python3 -B {SOURCE}/docker/install_unified.py --terminal-sync\n"
        "NoNewPrivileges=true\n"
    )
    timer = ("[Unit]\nDescription=Restore Router Orchestrator VPS Terminal key after HUB restart\n"
             "\n[Timer]\nOnBootSec=15s\nOnUnitInactiveSec=15s\nAccuracySec=5s\n"
             "\n[Install]\nWantedBy=timers.target\n")
    for name, body in ((TERMINAL_SERVICE, service), (TERMINAL_TIMER, timer)):
        path = UNIT_DIRECTORY / name
        if exists(path):
            m.require(protected(path).read_text() == body, f"Foreign systemd unit {name}")
        else:
            m.durable_write(path, body, exclusive=True)
            path.chmod(0o644)


def terminal_sync(*, verify=False):
    stack = Stack(ENV, open_settings(ENV))
    entries = json.loads(protected(stack.journal).read_text())
    release = entries.get("current")
    if not release or entries.get("pending"):
        m.require(not verify, "HUB lifecycle transaction is pending")
        return
    hub = stack.inspect(release).get("hub")
    if not hub or not hub["State"]["Running"]:
        m.require(not verify, "HUB is not running")
        return
    identifier = hub["Id"]
    base = "/run/roterm"
    for source, target in (("key", ".host-terminal-key"), ("known", ".host-terminal-known")):
        dest = base + "/" + target
        payload = private_input(TERMINAL / source).read_text()
        expected = m.file_hash(TERMINAL / source)
        observed = run("docker", "exec", identifier, "sha256sum", dest, check=False).stdout.split()
        if not observed or observed[0] != expected:
            run("docker", "exec", "-i", identifier, "sh", "-ec",
                'umask 077; mkdir -p /run/roterm; temp=$(mktemp /run/roterm/key.XXXXXX); '
                'cat > "$temp"; mv -f "$temp" "$1"', "sh", dest, data=payload)
    if verify:
        observed = run("docker", "exec", identifier, "ssh", "-i", base + "/.host-terminal-key",
                       "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                       "-o", "UserKnownHostsFile=" + base + "/.host-terminal-known",
                       "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
                       TERMINAL_USER + "@127.0.0.1", "id", "-un").stdout.strip()
        m.require(observed == TERMINAL_USER, "VPS Terminal SSH check failed")


def configure_owner(owner, secret):
    run("docker", "exec", "-i", PROJECT + "-hub", "python", "-c",
        "import importlib,json,sys; importlib.import_module('owrt-remote-hub').save_auth(*json.load(sys.stdin))",
        data=json.dumps([owner, secret]))


def ready(config, ca_file=None, *, timeout=20):
    plan = stack_plan(config)
    context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
    if ca_file:
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN

    def ingress():
        return Ingress(plan["host"], 443, context)

    end = time.monotonic() + timeout
    error = None
    while time.monotonic() < end:
        try:
            with closing(ingress()) as conn:
                conn.request("GET", "/health")
                with conn.getresponse() as response:
                    m.require(response.status == 200 and json.load(response)["ok"] is True, "HUB HTTPS check failed")
            with closing(ingress()) as conn:
                conn.request("POST", VERIFIER_PATH, body="{}", headers={"Content-Type": "application/json"})
                with conn.getresponse() as response:
                    m.require(response.status == 403 and json.load(response) == {"ok": False}, "Verifier routing check failed")
            m.require(websocket(ingress(), plan["host"], plan["wss_path"]), "VLESS WebSocket routing check failed")
            return
        except (m.Blocked, OSError, http.client.HTTPException, ValueError, KeyError) as exc:
            error = exc
            time.sleep(0.5)
    raise m.Blocked(f"Public HTTPS, Verifier or WSS readiness failed: {error}")


def legacy_probes(args, discovered):
    _, _, names, addresses, _ = discovered
    additional = []
    for value in args.legacy_probe:
        host, sep, path = value.partition("/")
        host = nginx_host(host)
        path = "/" + path if sep else "/"
        m.require(re.fullmatch(r"/[A-Za-z0-9_./%?&=~+-]*", path), "Invalid HTTPS probe path")
        additional.append((host, path, False))
    for value in args.legacy_tls_probe:
        additional.append((nginx_host(value), "/", True))
    return capture(names, addresses, additional)


def report(args):
    print(f"\nRouter Orchestrator is ready: https://{args.host}")
    print("Sign in as Owner, add the test OpenWrt router, then open its connection instructions in the panel.")
    print("Use the checkout at /opt/router-orchestrator/src and the same installer for maintenance.")


def open_and_start():
    stack = Stack(ENV, open_settings(ENV))
    if exists(stack.journal):
        stack_cli("recover", live=True)
    else:
        stack_cli("validate", live=True)
        stack_cli("start", live=True)
    stack_cli("install-host-services", live=True)
    install_terminal_units()
    run("systemctl", "daemon-reload")
    run("systemd-analyze", "verify", *(UNIT_DIRECTORY / name for name in (*HUB_UNITS, TERMINAL_SERVICE, TERMINAL_TIMER)))
    run("systemctl", "enable", "--now", *ACTIVE_UNITS)
    run("systemctl", "is-active", *ACTIVE_UNITS)
    stack_cli("status", live=True)
    terminal_sync(verify=True)


def existing_install():
    record = record_on_disk()
    if exists(BASE):
        path = protected(BASE)
        if record:
            return record
        tolerated = {PRIVATE} if exists(PRIVATE) and protected(PRIVATE).is_dir() and not any(PRIVATE.iterdir()) else set()
        m.require(path.is_dir() and set(path.iterdir()) <= tolerated,
                  "Existing deployment directory is not owned by this installer")
    return record


def readonly_preflight(args):
    record = existing_install()
    fill_args(args, record)
    preflight(args, managed=bool(record))
    if not record:
        resources, reserve = reserve_ports()
        with resources:
            plan_ingress(args, config_for(args, reserve), reserve)
    print("Read-only preflight passed.")


def install(args, record, tx):
    if record and record["phase"] == "active":
        m.require(record["sha"] == args.sha, "Use --action update to select a different verified Git SHA")
        ca = Path(record["ca"]) if record.get("ca") else None
        if contents := tx.load():
            tx.check_installed(contents)
            verify_probes(contents["legacy"])
        if stack_cli("status", check=False).returncode:
            stack_cli("recover", live=True)
        run("systemctl", "enable", "--now", *ACTIVE_UNITS)
        terminal_sync(verify=True)
        ready(open_settings(ENV), ca)
        report(args)
        return

    if record:
        m.require(record["sha"] == args.sha, "Resume using the original Git SHA")
        tx.restore(uninstall=True)
    owner, secret = password(args)
    resources, reserve = reserve_ports()
    with resources:
        config = open_settings(ENV) if exists(ENV) else config_for(args, reserve)
        discovered = plan_ingress(args, config, reserve, prepare=True)
        if not record:
            BASE.mkdir(mode=0o755, exist_ok=True)
            clear_default_acl(BASE)
            BASE.chmod(0o755)
            PRIVATE.mkdir(mode=0o700, exist_ok=True)
            clear_default_acl(PRIVATE)
            record = {"phase": "preparing", "sha": args.sha, "host": args.host, "mode": args.mode}
            save(record)
        if discovered and discovered[-1]:
            module = stream_dependency(discovered[0])
            if module:
                # The actual plan uses the same reserved backend/relay ports
                # already identified in the plan shown to the operator.
                discovered[1][discovered[0].main] = (
                    f"load_module {module};\n" +
                    discovered[1].get(discovered[0].main, discovered[0].source[discovered[0].main]))
        if not exists(ENV):
            write_env(config)
    try:
        configure_sources(args, record)
        if not exists(PRIVATE / "material-ready"):
            material(args, config)
        build(args.sha, config)
        ca = None
        if args.ca_file:
            ca = PRIVATE / "trust-anchor.pem"
            atomic(ca, protected(args.ca_file.resolve(strict=True)).read_bytes(), 0o644)
        elif exists(PRIVATE / "trust-anchor.pem"):
            ca = PRIVATE / "trust-anchor.pem"
        prepare_terminal()
        open_and_start()
        configure_owner(owner, secret)
        if discovered:
            source, files, *_ = discovered
            previous = legacy_probes(args, discovered)
            tx.stage(files, previous, Path("/etc/nginx"), source.source)
            yes(args, "approve_nginx_reload", "nginx -t succeeded. Reload and verify existing services? yes/no")
            tx.activate(lambda: ready(config, ca), root_guard)
        else:
            ready(config, ca)
        save(dict(record, phase="active", ca=str(ca) if ca else None, units=unit_hashes()))
    except BaseException:
        tx.restore(uninstall=True)
        raise
    report(args)


def remove_terminal():
    user = account()
    if user:
        marker = TERMINAL / "ready"
        observed = protected(marker).read_text().strip() if exists(marker) else str(user.pw_uid)
        m.require(user.pw_gecos == TERMINAL_MARK and user.pw_dir == str(TERMINAL_HOME) and
                  observed == str(user.pw_uid), "Foreign terminal user")
        if not exists(marker):
            protected(BASE)
            if exists(TERMINAL_HOME):
                m.require(TERMINAL_HOME.is_dir() and not TERMINAL_HOME.is_symlink() and
                          TERMINAL_HOME.stat().st_uid in {0, user.pw_uid}, "Foreign terminal home")
                os.chown(TERMINAL_HOME, 0, 0)
                TERMINAL_HOME.chmod(0o755)
            m.durable_write(marker, observed + "\n")
        run("userdel", TERMINAL_USER)
    if exists(TERMINAL_HOME):
        m.require(exists(TERMINAL / "ready"), "Terminal home has no installer ownership record")
        shutil.rmtree(protected(TERMINAL_HOME))


def stack_record():
    stack = Stack(ENV, open_settings(ENV))
    entries = json.loads(protected(stack.journal).read_text())
    m.require(entries["current"] and not entries.get("pending"), "Recover the pending stack release first")
    return stack, entries


def remove(args, record, tx):
    yes(args, "approve_remove", "Remove installer-owned ingress, containers, services and terminal account? yes/no")
    if tx.load():
        yes(args, "approve_nginx_reload", "Restore the prior nginx configuration and reload nginx? yes/no")
        tx.restore(uninstall=True)
    if record["phase"] != "removing":
        units = record.get("units", unit_hashes())
        m.require(all(units.get(name) == digest for name, digest in unit_hashes().items()),
                  "An installer systemd unit has changed")
        # Backup an initialized stack using its own stopped-state SQLite backup path.
        if exists(ENV):
            stack = Stack(ENV, open_settings(ENV))
            if exists(stack.journal):
                stack, entries = stack_record()
                stack.guard()
                run("systemctl", "stop", *ACTIVE_UNITS, check=False)
                stack_cli("stop", live=True)
                stack_cli("backup", live=True)
                entries = [item["Id"] for item in stack.inspect(entries["current"]).values()]
                save(dict(record, phase="removing", containers=entries, units=units))
                record = record_on_disk()
        if record["phase"] != "removing":
            save(dict(record, phase="removing", containers=[], units=units))
            record = record_on_disk()
    for identifier in record["containers"]:
        if not run("docker", "container", "inspect", identifier, check=False).returncode:
            run("docker", "container", "rm", identifier)
    run("systemctl", "disable", "--now", *ACTIVE_UNITS, check=False)
    remove_terminal()
    for name in (*HUB_UNITS, TERMINAL_SERVICE, TERMINAL_TIMER):
        path = UNIT_DIRECTORY / name
        if exists(path):
            m.require(record["units"].get(name) == m.file_hash(protected(path)),
                      f"Unexpected systemd unit {path}")
            path.unlink()
    selector = BASE / "managed-stack.conf"
    if exists(selector):
        m.require(protected(selector).read_text().rstrip().endswith("=" + str(ENV)), "Foreign systemd selector")
        selector.unlink()
    run("systemctl", "daemon-reload")
    if TERMINAL.exists():
        shutil.rmtree(protected(TERMINAL))
    # Keep state, image rollback references and backup for explicit operator recovery.
    save(dict(record, phase="removed"))
    print(f"Router Orchestrator removed. Private recovery data retained under {PRIVATE}.")


def unit_hashes():
    return {name: m.file_hash(protected(UNIT_DIRECTORY / name))
            for name in (*HUB_UNITS, TERMINAL_SERVICE, TERMINAL_TIMER) if exists(UNIT_DIRECTORY / name)}


def settle_update(record):
    switch = record.get("update")
    if not switch:
        return record
    stack = Stack(ENV, open_settings(ENV))
    entries = json.loads(protected(stack.journal).read_text())
    if entries.get("pending"):
        stack_cli("recover", live=True)
    image = open_settings(ENV)["RO_IMAGE"]
    sha, = [sha for sha in switch.values() if image == "router-orchestrator-hub:" + sha[:12]]
    run("git", "-C", SOURCE, "checkout", "--detach", sha)
    run("systemctl", "restart", ADAPTER)
    previous = switch["from"] if sha == switch["to"] else record.get("previous_sha")
    updated = dict(record, sha=sha, previous_sha=previous)
    del updated["update"]
    save(updated)
    (PRIVATE / "candidate.env").unlink(missing_ok=True)
    return updated


def update(args, record, tx):
    m.require(record["phase"] == "active", "Finish the original install before updating")
    stack, _ = stack_record()
    stack.guard()
    if contents := tx.load():
        tx.check_installed(contents)
    ca = Path(record["ca"]) if record.get("ca") else None
    if args.action == "rollback":
        previous = record.get("previous_sha")
        m.require(previous, "No prior installer HUB revision is available")
        pending = dict(record, update={"from": record["sha"], "to": previous})
        save(pending)
        try:
            stack_cli("rollback", live=True)
        finally:
            settle_update(pending)
    elif args.sha != record["sha"]:
        for path in ("docker-compose.yml", *(f"deploy/systemd/{name}" for name in HUB_UNITS)):
            m.require((m.ROOT / path).read_bytes() == (SOURCE / path).read_bytes(),
                      f"This update changes {path} and requires a reviewed migration")
        yes(args, "approve_update", "Back up the stack and deploy the reviewed HUB update? yes/no")
        hub, _ = build(args.sha, stack.config, source=m.ROOT)
        incoming = PRIVATE / "candidate.env"
        write_env(dict(stack.config, RO_IMAGE=hub), incoming)
        run("git", "-C", SOURCE, "fetch", "--no-tags", m.ROOT, args.sha)
        pending = dict(record, update={"from": record["sha"], "to": args.sha})
        save(pending)
        try:
            stack_cli("update", "--candidate-env", incoming, "--acknowledge-schema-risk", live=True)
        finally:
            settle_update(pending)
    terminal_sync(verify=True)
    ready(open_settings(ENV), ca)
    if contents := tx.load():
        verify_probes(contents["legacy"])
    report(args)


def recover_interrupted_ingress():
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        record = record_on_disk()
        if record and record["phase"] == "preparing":
            Transaction(PRIVATE / "nginx-journal.json", run).restore(uninstall=True)


def main():
    m.require_root()
    os.umask(0o077)
    for variable in ("DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
        os.environ.pop(variable, None)
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    if sys.argv[1:] == ["--terminal-sync"]:
        recover_interrupted_ingress()
        terminal_sync()
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha")
    parser.add_argument("--action", choices=("install", "update", "rollback", "uninstall"), default="install")
    parser.add_argument("--mode", choices=MODES)
    parser.add_argument("--host")
    parser.add_argument("--public-ip")
    parser.add_argument("--cert", type=Path)
    parser.add_argument("--key", type=Path)
    parser.add_argument("--ca-file", type=Path, help="Alternative trust anchor for an isolated test")
    parser.add_argument("--acme-email")
    parser.add_argument("--acme-credentials", type=Path)
    parser.add_argument("--owner")
    parser.add_argument("--owner-password-file", type=Path)
    parser.add_argument("--transport-route", action="append", default=[], metavar="SNI[:PORT]")
    parser.add_argument("--legacy-probe", action="append", default=[], metavar="HOST[/PATH]")
    parser.add_argument("--legacy-tls-probe", action="append", default=[], metavar="HOST")
    for flag in ("non-interactive", "preflight", "approve-http-migration", "approve-nginx-reload",
                 "approve-remove", "approve-update"):
        parser.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    m.require(re.fullmatch(r"[0-9a-f]{40}", args.sha) and m.git_sha() == args.sha, "Source revision differs from pinned SHA")
    root_guard()
    if args.preflight:
        m.require(args.action == "install", "Preflight is an install operation")
        readonly_preflight(args)
        return
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = existing_install()
        fill_args(args, record)
        tx = Transaction(PRIVATE / "nginx-journal.json", run)
        if record and record.get("update"):
            record = settle_update(record)
        if args.action == "install":
            m.require(not record or record["phase"] in {"preparing", "active"}, "Installation was removed or removal is pending")
            preflight(args, managed=bool(record))
            install(args, record, tx)
        else:
            m.require(record and record["phase"] in {"preparing", "active", "removing"},
                      "No installer-owned deployment")
            if args.action == "uninstall":
                remove(args, record, tx)
            else:
                update(args, record, tx)


def interrupted(signum, _frame):
    raise InterruptedError(f"Interrupted by signal {signum}")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main()
    except (m.Blocked, InvalidPlan, ProfileError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        sys.exit(2)
