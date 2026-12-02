"""Discover a local nginx ingress and transact narrowly scoped configuration changes."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import glob
import hashlib
import http.client
import json
from pathlib import Path
import re
import socket
import ssl
from tempfile import TemporaryDirectory
import time

from manager import Blocked, durable_write, require, sync_directory
from orchestrator_stack_config import nginx_host, render_external
from orchestrator_setup_profiles import InvalidPlan

HEADER = re.compile(r"^# configuration file (/[^:\n]+):\n", re.M)
TOKEN = re.compile(r"""#[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\$\{[^}]+\}|[{};]|(?:\\.|[^#\s{};"'\\])+""")
WILDCARD_443 = {"443", "*:443", "0.0.0.0:443", "[::]:443"}
MARKER = "# Router Orchestrator installer"


@dataclass
class Directive:
    words: list[str]
    path: Path
    start: int
    end: int
    children: list[Directive] | None = None

    @property
    def name(self):
        return self.words[0]


def parse(path, source):
    tokens = [match for match in TOKEN.finditer(source) if not match[0].startswith("#")]
    root = []
    stack = [root]
    words = []
    for token in tokens:
        value = token[0]
        if value == "}":
            require(not words and len(stack) > 1, f"Unexpected closing brace in {path}")
            stack.pop()
            stack[-1][-1].end = token.end()
        elif value in {"{", ";"}:
            require(words, f"Empty directive in {path}")
            node = Directive([word[0] for word in words], path, words[0].start(), token.end())
            stack[-1].append(node)
            if value == "{":
                node.children = []
                stack.append(node.children)
            words = []
        else:
            words.append(token)
    require(not words and len(stack) == 1, f"Incomplete configuration in {path}")
    return root


def literal(word):
    if word.startswith(("'", '"')):
        word = word[1:-1]
    require("\\" not in word, "Escaped nginx routing values require a reviewed configuration")
    return word


class Config:
    def __init__(self, dump):
        headers = list(HEADER.finditer(dump))
        require(headers, "nginx -T did not report its configuration files")
        self.main = Path(headers[0][1]).resolve()
        self.source = {}
        for index, header in enumerate(headers):
            path = Path(header[1]).resolve()
            body = dump[header.end():headers[index + 1].start() if index + 1 < len(headers) else len(dump)]
            # nginx -T adds one separator newline. Compare the remaining bytes to disk.
            actual = path.read_text()
            require(body in {actual, actual + "\n"}, f"nginx configuration changed while reading {path}")
            self.source[path] = actual
        self.trees = {path: parse(path, body) for path, body in self.source.items()}
        self.root = list(self.expand(self.trees[self.main], (self.main,)))

    def expand(self, nodes, seen=()):
        for node in nodes:
            if node.name == "include":
                require(len(node.words) == 2, "Unsupported nginx include")
                pattern = self.main.parent / literal(node.words[1])
                for name in sorted(glob.glob(str(pattern))):
                    path = Path(name).resolve()
                    require(path in self.trees and path not in seen, f"Cannot trace nginx include {name}")
                    yield from self.expand(self.trees[path], (*seen, path))
            else:
                yield node

    def inside(self, node, name=None):
        return [child for child in self.expand(node.children or (), (node.path,))
                if name is None or child.name == name]


def one(items, message):
    require(len(items) == 1, message)
    return items[0]


def listens(config, servers, port):
    result = []
    for server in servers:
        for node in config.inside(server, "listen"):
            address = literal(node.words[1])
            if address == str(port) or address.endswith(":" + str(port)):
                result.append((server, node))
    return result


def conflict(name, old):
    lower = literal(old).lower()
    require(not lower.startswith("~"), "Regex SNI/server_name requires operator review")
    if lower.startswith("*."):
        return name.endswith(lower[1:])
    if lower.startswith("."):
        return name == lower[1:] or name.endswith(lower)
    if lower.endswith(".*"):
        return name.startswith(lower[:-1])
    require("$" not in lower, "Dynamic server_name requires operator review")
    return name == lower


def exact_hostname(value):
    try:
        if "." in value:
            return nginx_host(value)
    except (InvalidPlan, ValueError):
        pass
    return None


def plan_changes(config, plan, auxiliary, reserve, migration_enabled, stream_module=None):
    """Return file edits and the existing names to verify on TCP 443."""
    stream_contexts = [node for node in config.root if node.name == "stream"]
    http_contexts = [node for node in config.root if node.name == "http"]
    require(len(stream_contexts) <= 1 and len(http_contexts) == 1, "Unsupported nginx topology")
    http = http_contexts[0]
    http_servers = config.inside(http, "server")
    https = listens(config, http_servers, 443)
    stream = stream_contexts[0] if stream_contexts else None
    streams = listens(config, config.inside(stream, "server"), 443) if stream else []
    require(not (https and streams), "nginx has competing HTTP and stream listeners on TCP 443")
    require(https or streams, "External nginx has no supported TCP 443 listener")

    edits = {}
    routes = dict(plan["routes"])
    requested = set(routes) | {plan["host"]}
    require(len(requested) == len(routes) + 1, "Panel SNI conflicts with a transport SNI")

    def add(node, text, *, replace=False):
        start = node.start if replace else node.end - 1
        end = node.end if replace else start
        edits.setdefault(node.path, []).append((start, end, text))

    backend_port = 443
    ingress_map = None
    prior_routes = set()
    listener_addresses = set()
    if streams:
        listeners = {(server.path, server.start): server for server, _ in streams}
        server = one(list(listeners.values()), "TCP 443 must use one nginx stream server")
        for _, listen in streams:
            addr, *opts = map(literal, listen.words[1:])
            require(addr in WILDCARD_443 and "reuseport" in opts and
                    set(opts) <= {"reuseport", "ipv6only=on", "bind", "default_server"},
                    "External stream 443 must use wildcard TCP with reuseport")
            listener_addresses.add("::1" if addr.startswith("[") else "127.0.0.1")
        preread = one(config.inside(server, "ssl_preread"), "TCP 443 needs ssl_preread on")
        require(preread.words == ["ssl_preread", "on"], "TCP 443 needs ssl_preread on")
        require(not config.inside(server, "proxy_protocol") and not config.inside(stream, "proxy_protocol"),
                "PROXY protocol requires a reviewed topology")
        proxy = one(config.inside(server, "proxy_pass"), "Expected one stream proxy_pass")
        require(len(proxy.words) == 2 and re.fullmatch(r"\$[a-zA-Z0-9_]+", proxy.words[1]),
                "Expected stream proxy_pass to use an SNI map variable")
        ingress_map = one([node for node in config.inside(stream, "map")
                           if node.words[1:] == ["$ssl_preread_server_name", proxy.words[1]]],
                          "Expected one map for the TCP 443 ssl_preread destination")
        for rule in config.inside(ingress_map):
            key = literal(rule.name)
            if key == "default":
                match = re.fullmatch(r"127\.0\.0\.1:(\d+)", literal(rule.words[1]))
                if match:
                    backend_port = int(match[1])
            elif key not in {"hostnames", "volatile"}:
                for sni in requested:
                    require(not conflict(sni, rule.name), f"SNI conflict for {sni} in {rule.path}")
                if name := exact_hostname(key):
                    prior_routes.add(name)
        https = listens(config, http_servers, backend_port) if backend_port != 443 else []
    else:
        listener_addresses = {"::1" if node.words[1].startswith("[") else "127.0.0.1" for _, node in https}

    previous = set(prior_routes)
    for server, _ in https:
        for directive in config.inside(server, "server_name"):
            for name in directive.words[1:]:
                for sni in requested:
                    require(not conflict(sni, name), f"SNI conflict for {sni} in {directive.path}")
                if host := exact_hostname(literal(name)):
                    previous.add(host)

    migration = not streams and (plan["mode"] == "external-stream" or bool(routes))
    if migration:
        require(migration_enabled, "HTTP 443 must move to a loopback listener. Review and approve the migration plan first")
        require(not config.inside(http, "real_ip_header") and not config.inside(http, "set_real_ip_from"),
                "Existing nginx real-IP policy requires a reviewed migration")
        backend_port = reserve()
        grouped = {}
        for server, node in https:
            addr, *opts = map(literal, node.words[1:])
            require(addr in WILDCARD_443 and "ssl" in opts and
                    set(opts) <= {"ssl", "http2", "default_server", "ipv6only=on"} and
                    ("ipv6only=on" not in opts or addr.startswith("[")),
                    f"Complex HTTPS listener in {node.path} requires a reviewed migration")
            group = grouped.setdefault((server.path, server.start), [])
            require(not config.inside(server, "real_ip_header") and not config.inside(server, "set_real_ip_from"),
                    "Existing virtual host real-IP policy requires a reviewed migration")
            require(not group or set(group[0].words[2:]) - {"ipv6only=on"} == set(opts) - {"ipv6only=on"},
                    "IPv4 and IPv6 HTTPS options differ")
            group.append(node)
        for group in grouped.values():
            for index, node in enumerate(group):
                options = " ".join(option for option in node.words[2:] if option != "ipv6only=on")
                text = "" if index else (
                    f"listen 127.0.0.1:{backend_port} {options} proxy_protocol;\n"
                    "    set_real_ip_from 127.0.0.1;\n    real_ip_header proxy_protocol;"
                )
                add(node, text, replace=True)
        proxy_targets = dict(routes)
        if plan["mode"] == "external-stream":
            proxy_targets[plan["host"]] = plan["tls"]
        relay_ports = {target: reserve() for target in sorted(set(proxy_targets.values()))}
        routes = {hostname: relay_ports[target] for hostname, target in routes.items()}
        if plan["mode"] == "external-stream":
            plan = dict(plan, tls=relay_ports[plan["tls"]])
        stream_body = (
            "\n  map $ssl_preread_server_name $router_orchestrator_backend {\n"
            f"    default 127.0.0.1:{backend_port};\n"
            f"    include {auxiliary['stream']};\n  }}\n"
            "  server {\n"
            + ("    listen 443 reuseport;\n" if "127.0.0.1" in listener_addresses else "")
            + ("    listen [::]:443 reuseport;\n" if "::1" in listener_addresses else "")
            + "    ssl_preread on;\n    proxy_protocol on;\n    proxy_pass $router_orchestrator_backend;\n  }\n"
            + "".join(f"  server {{ listen 127.0.0.1:{relay} proxy_protocol; proxy_pass 127.0.0.1:{target}; }}\n"
                      for target, relay in relay_ports.items())
        )
        if stream:
            add(stream, stream_body)
        else:
            edits.setdefault(config.main, [])
            source = config.source[config.main]
            edits[config.main].append((len(source), len(source), "\nstream {" + stream_body + "}\n"))
        if stream_module:
            edits.setdefault(config.main, []).append((0, 0, f"load_module {stream_module};\n"))

    files = {}
    if plan["mode"] == "external-stream" or routes or streams:
        route_plan = dict(plan, routes=routes)
        stream_snippet = render_external(route_plan).get("external-stream.snippet", "")
        if plan["mode"] == "external-only":
            stream_snippet += f"    {plan['host']} 127.0.0.1:{backend_port};\n"
        files[auxiliary["stream"]] = MARKER + "\n" + stream_snippet
        if ingress_map:
            add(ingress_map, f"\n    include {auxiliary['stream']};\n")
    if plan["mode"] == "external-only":
        if streams or migration:
            require(backend_port != 443 and https, "External-only needs a local nginx HTTP TLS backend")
            bind = f"127.0.0.1:{backend_port}"
        else:
            require(all(literal(node.words[1]) in WILDCARD_443 and "ssl" in node.words[2:]
                        for _, node in https), "Unsupported external HTTPS listener")
            bind = "443"
        listeners = f"  listen {bind} ssl;\n"
        if migration:
            listeners = (f"  listen {bind} ssl proxy_protocol;\n"
                         "  set_real_ip_from 127.0.0.1;\n  real_ip_header proxy_protocol;\n")
        if bind == "443" and "::1" in listener_addresses:
            listeners += "  listen [::]:443 ssl;\n"
        tls = auxiliary["tls"]
        files[auxiliary["http"]] = (
            f"{MARKER}\nserver {{\n{listeners}  server_name {plan['host']};\n"
            f"  ssl_certificate {tls}/fullchain.pem;\n  ssl_certificate_key {tls}/privkey.pem;\n"
            + render_external(plan)["external-http.snippet"] + "}\n"
        )
        add(http, f"\n  include {auxiliary['http']};\n")

    for path, changes in edits.items():
        source = config.source[path]
        for start, end, body in sorted(changes, reverse=True):
            source = source[:start] + body + source[end:]
        if source != config.source[path]:
            files[path] = source
    require("127.0.0.1" in listener_addresses, "External nginx must accept IPv4 loopback on TCP 443")
    if not previous:
        previous.add("router-orchestrator-default.invalid")
    return files, previous, listener_addresses, migration


def probe(address, host, path="/", *, tls_only=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((address, 443), timeout=5) as conn:
        with context.wrap_socket(conn, server_hostname=host) as tls:
            certificate = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
            if tls_only:
                return [certificate]
            request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            tls.sendall(request.encode("ascii"))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                return [certificate, response.status]


def verify_probes(probes, timeout=20):
    deadline = time.monotonic() + timeout
    while True:
        failed = []
        for address, name, path, tls_only, expected in probes:
            try:
                if probe(address, name, path, tls_only=tls_only) == expected:
                    continue
            except (OSError, http.client.HTTPException):
                pass
            failed.append(f"{name}{path} via {address}")
        if not failed:
            return
        require(time.monotonic() < deadline, "nginx legacy probes changed: " + ", ".join(failed))
        time.sleep(0.5)


def capture(names, addresses, explicit):
    targets = {(address, name, "/", False) for address in addresses for name in names}
    targets.update((address, name, path, tls_only) for address in addresses
                   for name, path, tls_only in explicit)
    for address in addresses:
        for name, _, tls_only in explicit:
            if tls_only:
                targets.discard((address, name, "/", False))
    result = []
    for address, name, path, tls_only in sorted(targets):
        try:
            expected = probe(address, name, path, tls_only=tls_only)
        except (OSError, http.client.HTTPException) as exc:
            raise Blocked(f"Cannot capture existing TLS service {name}{path} via {address}") from exc
        result.append([address, name, path, tls_only, expected])
    return result


def snapshot(path):
    if not path.exists():
        require(not path.is_symlink(), f"Unexpected broken link {path}")
        return None
    info = path.stat()
    require(path.is_file() and not path.is_symlink() and info.st_uid == info.st_gid == 0 and
            not info.st_mode & 0o022 and info.st_nlink == 1,
            f"nginx file must be a private root-owned regular file {path}")
    return [base64.b64encode(path.read_bytes()).decode(), info.st_mode & 0o777]


def write_snapshot(path, value):
    if value is None:
        path.unlink(missing_ok=True)
        sync_directory(path.parent)
        return
    content, mode = value
    from secure_publication_transaction import atomic
    atomic(path, base64.b64decode(content), mode, (0, 0))


class Transaction:
    def __init__(self, journal, run):
        self.journal = journal
        self.run = run

    def load(self):
        if self.journal.exists():
            from stack_runtime import protected
            return json.loads(protected(self.journal).read_text())
        require(not self.journal.is_symlink(), "Unsafe nginx transaction journal")
        return None

    def save(self, data):
        durable_write(self.journal, json.dumps(data))

    def stage(self, files, legacy, unmanaged_root, read_config):
        require(not self.load(), "Recover the existing nginx transaction first")
        changes = {}
        for path, body in files.items():
            previous = snapshot(path)
            if path in read_config:
                require(previous is not None and
                        base64.b64decode(previous[0]) == read_config[path].encode() and
                        path.is_relative_to(unmanaged_root),
                        f"nginx configuration changed or is outside {unmanaged_root}: {path}")
            else:
                require(previous is None, f"Unexpected file at managed include {path}")
            changes[str(path)] = [previous, [base64.b64encode(body.encode()).decode(),
                                             previous[1] if previous else 0o644]]
        unchanged = {str(path): hashlib.sha256(body.encode()).hexdigest()
                     for path, body in read_config.items() if path not in files}
        self.save({"phase": "pending", "files": changes, "legacy": legacy, "unchanged": unchanged,
                   "boot": Path("/proc/sys/kernel/random/boot_id").read_text()})
        # Inspect the complete candidate using nginx itself. Existing host
        # configuration is visible only in its original form outside this
        # private mount namespace while the operator reviews the plan.
        with TemporaryDirectory(prefix="nginx-preview-", dir=self.journal.parent) as directory:
            mounts = []
            for index, (path, (previous, target)) in enumerate(changes.items()):
                require(snapshot(Path(path)) == previous, f"nginx file changed before staging {path}")
                if previous is None:
                    write_snapshot(Path(path), target)
                    continue
                candidate = Path(directory) / str(index)
                write_snapshot(candidate, target)
                mounts.extend((candidate, path))
            self.run("unshare", "--mount", "--propagation", "private", "--", "sh", "-ec",
                     'while [ "$#" -gt 0 ]; do mount --bind "$1" "$2"; shift 2; done; exec nginx -t',
                     "router-orchestrator-nginx-preview", *mounts)

    def check_installed(self, contents):
        for path, (_, target) in contents["files"].items():
            require(snapshot(Path(path)) == target, f"Managed nginx configuration changed {path}")

    def activate(self, panel_check, guard):
        contents = self.load()
        guard()
        for path, (previous, target) in contents["files"].items():
            require(snapshot(Path(path)) == (target if previous is None else previous),
                    f"Managed nginx configuration changed {path}")
        # Mark intent first. Recovery will reload the original configuration
        # even if a different nginx reload raced this installation's writes.
        self.save(dict(contents, phase="reloading"))
        for path, (previous, target) in contents["files"].items():
            if previous is not None:
                write_snapshot(Path(path), target)
        self.check_installed(contents)
        current = Config(self.run("nginx", "-T").stdout)
        observed = {str(path): hashlib.sha256(body.encode()).hexdigest()
                    for path, body in current.source.items() if str(path) not in contents["files"]}
        require(observed == contents["unchanged"], "External nginx includes changed after staging")
        self.run("nginx", "-t")
        guard()
        self.run("systemctl", "reload", "nginx")
        verify_probes(contents["legacy"])
        panel_check()
        self.save(dict(contents, phase="active"))

    def restore(self, *, uninstall=False):
        contents = self.load()
        if not contents or (contents["phase"] == "active" and not uninstall):
            return
        if contents["phase"] == "active":
            self.check_installed(contents)
        # At reboot any of these files may have been published before interruption.
        for path, (previous, target) in contents["files"].items():
            require(snapshot(Path(path)) in (previous, target), f"Concurrent nginx edit at {path}")
        reload_needed = (contents.get("reload_needed") or contents["phase"] in {"active", "reloading"} or
                         Path("/proc/sys/kernel/random/boot_id").read_text() != contents["boot"])
        self.save(dict(contents, phase="restoring", reload_needed=reload_needed))
        for path, (previous, _) in contents["files"].items():
            write_snapshot(Path(path), previous)
        self.run("nginx", "-t")
        if reload_needed:
            action = "reload"
            rebooted = Path("/proc/sys/kernel/random/boot_id").read_text() != contents["boot"]
            if rebooted and self.run("systemctl", "is-active", "nginx", check=False).returncode:
                action = "start"
            self.run("systemctl", action, "nginx")
        verify_probes(contents["legacy"])
        self.journal.unlink()
        sync_directory(self.journal.parent)
