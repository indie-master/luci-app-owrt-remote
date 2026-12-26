"""Compatibility with the existing Router Orchestrator host adapter and reverse configuration."""
import json
import os
from pathlib import Path
import socket

MAX_MESSAGE = 2 * 1024 * 1024


def adapter(operation, **arguments):
    if operation not in {"health", "xray.status", "xray.current", "xray.restart", "xray.preview", "xray.apply",
                         "xray.retirement.preview"}:
        raise ValueError("Unsupported host operation")
    if os.environ.get("OWRT_REMOTE_XRAY_CONTROL_BACKEND") != "host_adapter":
        raise RuntimeError("The Router Orchestrator Host Adapter is required for server Xray operations")
    endpoint = os.environ.get("OWRT_REMOTE_HOST_ADAPTER_SOCKET", "/run/router-orchestrator/control.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(90)
        channel.connect(endpoint)
        channel.sendall(json.dumps({"op": operation, **arguments}).encode() + b"\n")
        with channel.makefile("rb") as stream:
            response = stream.readline(MAX_MESSAGE + 1)
    if not response.endswith(b"\n") or len(response) > MAX_MESSAGE:
        raise RuntimeError("Incomplete Host Adapter response")
    result = json.loads(response)
    if not isinstance(result, dict) or result.get("ok") is not True:
        detail = result.get("error", "") if isinstance(result, dict) else ""
        raise RuntimeError("Host Adapter rejected the request: " + str(detail)[:180])
    return result


INGRESS_TAGS = {"tcp": "owrt-remote-vless", "ws": "owrt-remote-wss"}


def reverse_channels(config, router):
    inbounds = {}
    for inbound in config["inbounds"]:
        tag = inbound["tag"]
        if tag in inbounds:
            raise RuntimeError(f"Дублирующийся inbound Xray: {tag}")
        inbounds[tag] = inbound
    listeners = {mode: inbounds[tag] for mode, tag in INGRESS_TAGS.items() if tag in inbounds}
    channels = {}
    router_id = router["id"]
    for role, portal, port, identity, suffix in (
        ("luci", "entry", router["entry_port"], router["vless_uuid"], ""),
        ("ssh", "ssh", router["ssh_entry_port"], router["ssh_vless_uuid"], "-ssh"),
    ):
        tag = f"{portal}-{router_id}"
        reverse = f"reverse-{router_id}{suffix}"
        email = f"{router_id}{suffix}@owrt-remote"
        allowed, errors = [], []
        for mode, listener in listeners.items():
            settings = listener.get("settings", {})
            clients = [client for client in settings.get("clients", []) if client.get("email") == email]
            if not clients:
                continue
            if len(clients) != 1 or clients[0].get("id") != identity:
                errors.append(f"{mode}: UUID клиента не совпадает или клиент дублируется")
            elif clients[0].get("reverse", {}).get("tag") != reverse:
                errors.append(f"{mode}: серверный reverse-тег должен быть {reverse}")
            elif (listener.get("protocol") != "vless"
                  or (listener.get("streamSettings", {}).get("network") or "tcp") != mode):
                errors.append(f"{mode}: тип listener не совпадает")
            else:
                allowed.append(mode)
        portal_config = inbounds.get(tag, {})
        if not port or (portal_config.get("listen"), portal_config.get("port"), portal_config.get("protocol")) != (
                "127.0.0.1", port, "tunnel"):
            errors.append(f"не подтверждён loopback listener {tag}:{port}")
        routes = [rule for rule in config["routing"]["rules"] if tag in rule.get("inboundTag", [])]
        if (len(routes) != 1 or routes[0].get("outboundTag") != reverse
                or set(routes[0]) - {"type", "inboundTag", "outboundTag"}):
            errors.append(f"не подтверждён маршрут {tag} → {reverse}")
        if router.get("vps_transport") not in allowed:
            errors.append("нет клиента на назначенном транспорте")
        channels[role] = {"allowed_transports": allowed, "port": port, "server_reverse_tag": reverse,
                          "errors": errors}
    return channels, listeners


def verify_reverse(config, rows, pending_ids=()):
    count = 0
    for row in rows:
        router = dict(row)
        if not router["entry_port"] and not router["ssh_entry_port"]:
            continue
        if router["id"] in pending_ids:
            try:
                verify_unassigned_reverse(config, router)
            except ValueError:
                pass  # A pending card with live resources still requires verification.
            else:
                continue
        status = reverse_status(config, router)
        for role, channel in status["channels"].items():
            if channel["errors"]:
                raise RuntimeError(f"{router['id']} / {role}: " + "; ".join(channel["errors"]))
        count += 1
    return count


def verify_unassigned_reverse(config, row):
    router_id = row["id"]
    references = {
        f"entry-{router_id}", f"ssh-{router_id}", f"tachyon-{router_id}",
        f"{router_id}@owrt-remote", f"{router_id}-ssh@owrt-remote",
        f"reverse-{router_id}", f"reverse-{router_id}-ssh",
    } - {"", None}
    identities = {row["vless_uuid"].lower(), row["ssh_vless_uuid"].lower()} - {""}
    ports = {row["entry_port"], row["ssh_entry_port"], row["tachyon_entry_port"]} - {0, None}

    def values(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(key, str):
                    yield key
                yield from values(item)
        elif isinstance(value, list):
            for item in value:
                yield from values(item)
        elif isinstance(value, str):
            yield value

    if (not isinstance(config, dict) or not all(isinstance(config.get(key), list) for key in ("inbounds", "outbounds"))
            or not isinstance(config.get("routing"), dict) or not isinstance(config["routing"].get("rules"), list)):
        raise ValueError("Host Adapter не подтвердил полную конфигурацию Xray")
    if any(value in references or value.lower() in identities for value in values(config)):
        raise ValueError("Карточка связана с клиентом, тегом или маршрутом действующего Xray")
    for inbound in config["inbounds"]:
        if not isinstance(inbound, dict):
            raise ValueError("Host Adapter не подтвердил структуру слушателей Xray")
        spec = inbound.get("port")
        if spec is None:  # Unix sockets do not claim a TCP or UDP port.
            continue
        for item in str(spec).split(","):
            first, _, last = item.strip().partition("-")
            if not first.isascii() or not first.isdecimal() or (last and (not last.isascii() or not last.isdecimal())):
                raise ValueError("Host Adapter не подтвердил диапазон портов Xray")
            if any(int(first) <= port <= int(last or first) for port in ports):
                raise ValueError("Один из reverse-портов карточки занят слушателем действующего Xray")


def restart(rows, state, pending_ids=()):
    if os.path.lexists(Path(state) / ".xray-maintenance-hold"):
        raise RuntimeError("Xray maintenance HOLD is active")
    verify_reverse(adapter("xray.current")["config"], rows, pending_ids)
    # The host service verifies the HOLD and its approved restart policy again.
    return adapter("xray.restart")


def reverse_status(config, row):
    """Expose the verified mapping without returning client IDs or server keys."""
    row = dict(row)
    channels, listeners = reverse_channels(config, row)
    transport = row["vps_transport"]
    ingress = listeners.get(transport, {})
    stream = ingress.get("streamSettings", {})
    return {
        "transport": transport,
        "listener_host": ingress.get("listen"),
        "listener_port": ingress.get("port"),
        "listener_security": stream.get("security") or "none",
        "ws_path": stream.get("wsSettings", {}).get("path") if transport == "ws" else None,
        "luci_reverse_port": row["entry_port"],
        "ssh_reverse_port": row["ssh_entry_port"],
        "allowed_transports": [mode for mode in listeners
                               if all(mode in channel["allowed_transports"] for channel in channels.values())],
        "channels": channels,
        "vless_identities_match": not any(channel["errors"] for channel in channels.values()),
    }


def terminal_argv():
    return [
        "ssh", "-tt", "-i", "/opt/owrt-remote/.host-terminal-key",
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "ClearAllForwardings=yes",
        "-o", "UserKnownHostsFile=/opt/owrt-remote/.host-terminal-known",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ServerAliveInterval=15",
        "-o", "ConnectTimeout=5", "roterm@127.0.0.1",
    ]


def export_profile(config, row, public_url):
    """Return the retained v119 client shape after verifying both server channels."""
    from urllib.parse import urlsplit

    verify_reverse(config, [row])
    status = reverse_status(config, row)
    assigned = row["vps_transport"]
    port = row["vless_port"]
    if not status["vless_identities_match"] or not 1 <= port <= 65535:
        raise ValueError("Профиль клиента не подтверждён сервером")
    if assigned == "tcp":
        if status["listener_port"] != port:
            raise ValueError("Назначенный TCP-порт не совпадает с listener Xray")
        if status["listener_security"] == "tls" and row["transport_security"] == "tls":
            return None  # The existing v126 native TLS export.
        if status["listener_security"] != "none" or row["transport_security"] == "tls":
            raise ValueError("Защита назначенного TCP-профиля не совпадает с Xray")
        stream = {"network": "tcp", "security": "none"}
        sni, path = "", ""
    elif assigned == "ws":
        origin = urlsplit(public_url)
        if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password
                or (origin.port or 443) != port or status["ws_path"] != "/owrt-ws/"
                or status["listener_security"] != "none"
                or status["listener_host"] != "127.0.0.1" or status["listener_port"] != 18444):
            raise ValueError("Публичный WSS не соответствует профилю Router Orchestrator /owrt-ws/")
        sni, path = origin.hostname, status["ws_path"]
        stream = {"network": "ws", "security": "tls",
                  "tlsSettings": {"serverName": sni, "allowInsecure": False, "alpn": ["http/1.1"]},
                  "wsSettings": {"path": path, "host": sni}}
    else:
        raise ValueError("Транспорт экспорта не подтверждён")
    return {"vps_transport": assigned, "vps_sni": sni, "vps_ws_path": path, "stream": stream,
            "public": f"WSS · {sni}:{port}{path}" if sni else f"TCP · {port}"}


def prepare_wss_registration(config, row, public_url):
    """Add exactly one unassigned router to the existing WSS listener."""
    from copy import deepcopy
    from urllib.parse import urlsplit

    origin = urlsplit(public_url)
    if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password
            or row["vps_host"] != origin.hostname or row["vless_port"] != (origin.port or 443)
            or row["vps_transport"] != "ws" or row["transport_security"] != "tls"):
        raise ValueError("Карточка не соответствует публичному WSS Router Orchestrator")
    verify_unassigned_reverse(config, row)
    candidate = deepcopy(config)
    wss, = [item for item in candidate["inbounds"] if item.get("tag") == INGRESS_TAGS["ws"]]
    stream = wss.get("streamSettings", {})
    if (wss.get("protocol"), wss.get("listen"), wss.get("port"), stream.get("network"),
        stream.get("security", "none"), stream.get("wsSettings", {}).get("path")) != (
            "vless", "127.0.0.1", 18444, "ws", "none", "/owrt-ws/"):
        raise ValueError("Xray не подтвердил действующий listener WSS Router Orchestrator")
    router_id = row["id"]
    for prefix, suffix, uuid, port, host, target in (
        ("entry", "", row["vless_uuid"], row["entry_port"], row["admin_host"], row["admin_port"]),
        ("ssh", "-ssh", row["ssh_vless_uuid"], row["ssh_entry_port"], row["ssh_host"], row["ssh_port"]),
    ):
        tag, reverse = f"{prefix}-{router_id}", f"reverse-{router_id}{suffix}"
        wss["settings"]["clients"].append({"id": uuid, "email": f"{router_id}{suffix}@owrt-remote",
                                           "reverse": {"tag": reverse}})
        candidate["inbounds"].append({
            "tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "tunnel",
            "settings": {"allowedNetwork": "tcp", "rewriteAddress": host, "rewritePort": target,
                         "network": "tcp", "address": host, "port": target},
        })
        candidate["routing"]["rules"].insert(0, {"type": "field", "inboundTag": [tag], "outboundTag": reverse})
    verify_reverse(candidate, [row])
    return candidate


def wss_retirement_candidate(config, router_id):
    """Pure, fail-closed removal of exactly one canonical WSS reverse pair.

    Also suitable for independent validation at the privileged boundary.
    No I/O, no restart, no database changes. Custom/legacy or ambiguous
    configurations are deliberately not eligible for this first operation.
    """
    from copy import deepcopy
    import re
    import uuid

    if (not isinstance(router_id, str)
            or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?", router_id)
            or router_id.lower() == "main"):
        raise ValueError("Invalid or protected router ID")
    if (not isinstance(config, dict) or not isinstance(config.get("inbounds"), list)
            or not isinstance(config.get("outbounds"), list)
            or not isinstance(config.get("routing"), dict)
            or not isinstance(config["routing"].get("rules"), list)):
        raise ValueError("Incomplete Xray configuration")
    candidate = deepcopy(config)
    inbounds = {}
    for inbound in candidate["inbounds"]:
        if not isinstance(inbound, dict) or not isinstance(inbound.get("tag"), str):
            raise ValueError("Invalid Xray inbound")
        if inbound["tag"] in inbounds:
            raise ValueError("Duplicate Xray inbound")
        inbounds[inbound["tag"]] = inbound
    wss = inbounds.get(INGRESS_TAGS["ws"], {})
    stream = wss.get("streamSettings", {})
    if (wss.get("protocol"), wss.get("listen"), wss.get("port"), stream.get("network"),
        stream.get("security", "none"), stream.get("wsSettings", {}).get("path")) != (
            "vless", "127.0.0.1", 18444, "ws", "none", "/owrt-ws/"):
        raise ValueError("Canonical WSS listener required")
    clients = wss.get("settings", {}).get("clients")
    if not isinstance(clients, list) or not all(isinstance(item, dict) for item in clients):
        raise ValueError("Invalid WSS client collection")

    row = {"id": router_id, "tachyon_entry_port": 0}
    owned_clients, owned_portals, owned_routes = [], [], []
    for prefix, suffix, identity_key, port_key in (
        ("entry", "", "vless_uuid", "entry_port"),
        ("ssh", "-ssh", "ssh_vless_uuid", "ssh_entry_port"),
    ):
        tag, reverse = f"{prefix}-{router_id}", f"reverse-{router_id}{suffix}"
        email = f"{router_id}{suffix}@owrt-remote"
        matches = [item for item in clients if item.get("email") == email]
        if len(matches) != 1:
            raise ValueError("Expected exactly one owned WSS client per channel")
        item = matches[0]
        identity = item.get("id")
        try:
            canonical_uuid = str(uuid.UUID(identity))
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Invalid owned WSS identity") from None
        if identity != canonical_uuid or item != {"id": identity, "email": email, "reverse": {"tag": reverse}}:
            raise ValueError("Noncanonical WSS client")
        row[identity_key] = identity
        portal = inbounds.get(tag, {})
        settings = portal.get("settings", {})
        port = portal.get("port")
        target = settings.get("rewritePort")
        host = settings.get("rewriteAddress")
        if (type(port) is not int or not 1024 <= port <= 65535
                or type(target) is not int or not 1 <= target <= 65535
                or not isinstance(host, str) or not host
                or portal != {"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "tunnel",
                              "settings": {"allowedNetwork": "tcp", "rewriteAddress": host, "rewritePort": target,
                                           "network": "tcp", "address": host, "port": target}}):
            raise ValueError("Noncanonical loopback reverse portal")
        row[port_key] = port
        row["admin_host" if prefix == "entry" else "ssh_host"] = host
        row["admin_port" if prefix == "entry" else "ssh_port"] = target
        route = {"type": "field", "inboundTag": [tag], "outboundTag": reverse}
        if candidate["routing"]["rules"].count(route) != 1:
            raise ValueError("Expected exactly one exclusive reverse route per channel")
        owned_clients.append(item)
        owned_portals.append(portal)
        owned_routes.append(route)

    if row["vless_uuid"] == row["ssh_vless_uuid"] or row["entry_port"] == row["ssh_entry_port"]:
        raise ValueError("Shared identity or port within reverse pair")

    # Preserve the order and exact content of all surviving collections.
    for item in owned_clients:
        clients.remove(item)
    for item in owned_portals:
        candidate["inbounds"].remove(item)
    for item in owned_routes:
        candidate["routing"]["rules"].remove(item)

    # Reject TCP clients, custom Tachyon bindings, shared rules/ports,
    # dangling UUIDs/tags (including additional clients), and unknown layouts.
    verify_unassigned_reverse(candidate, row)
    return candidate, row


def validate_wss_retirement(previous, candidate, router_id):
    """Validate an explicit deletion independently of the caller's row data."""
    expected, _ = wss_retirement_candidate(previous, router_id)
    # JSON serialization distinguishes booleans from integers, while dict
    # ordering is immaterial. List order remains part of the contract.
    canonical = lambda obj: json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if canonical(candidate) != canonical(expected):
        raise ValueError("Retirement changed unrelated Xray resources")


def prepare_wss_retirement(config, row, rows, pending_ids=()):
    """Bind the independently derived candidate to the HUB's active roster."""
    row = dict(row)
    routers = [dict(item) for item in rows]
    matches = [item for item in routers if item["id"] == row["id"]]
    if (matches != [row] or row.get("role") != "node"
            or row["id"] in pending_ids or row["vps_transport"] != "ws"
            or row["transport_security"] != "tls"):
        raise ValueError("Only a uniquely registered WSS/TLS node can be retired")
    verify_reverse(config, routers, pending_ids)
    candidate, owned = wss_retirement_candidate(config, row["id"])
    for key in ("entry_port", "ssh_entry_port", "vless_uuid", "ssh_vless_uuid",
                "admin_host", "admin_port", "ssh_host", "ssh_port"):
        if owned[key] != row[key]:
            raise ValueError("Xray reverse ownership differs from the active roster")
    # Verify the full database mapping, including allocated-but-unbound ports.
    target_ports = {row[key] for key in ("entry_port", "ssh_entry_port", "tachyon_entry_port")} - {0, None}
    target_uuids = {row[key].lower() for key in ("vless_uuid", "ssh_vless_uuid")}
    retired_id = row["id"]
    for other in routers:
        if other["id"] == retired_id:
            continue
        other_ports = {other[key] for key in ("entry_port", "ssh_entry_port", "tachyon_entry_port")} - {0, None}
        other_uuids = {other[key].lower() for key in ("vless_uuid", "ssh_vless_uuid")} - {""}
        if (target_ports & other_ports or target_uuids & other_uuids
                or other["id"].lower() in {retired_id.lower(), retired_id.lower() + "-ssh"}
                or retired_id.lower() == other["id"].lower() + "-ssh"):
            raise ValueError("Retirement conflicts with another registered router")
    verify_unassigned_reverse(candidate, row)
    verify_reverse(candidate, [item for item in routers if item["id"] != retired_id], pending_ids)
    validate_wss_retirement(config, candidate, retired_id)
    return candidate


def preview_wss_retirement(row, rows, pending_ids=()):
    """Verify roster ownership, then ask the root service to validate the removal.

    Returns only a receipt; this is not consent, a tombstone or an apply.
    The caller must take a fresh owner-authorized roster snapshot under the
    lifecycle transaction before using any future mutation capability.
    """
    import re

    row = dict(row)
    current = adapter("xray.current")
    expected = current.get("sha256")
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("Host Adapter did not return a valid configuration digest")
    prepare_wss_retirement(current.get("config"), row, rows, pending_ids)
    confirmation = adapter("xray.retirement.preview", router_id=row["id"],
                           expected_sha256=expected)
    digest = confirmation.get("candidate_sha256")
    if (confirmation.get("validated") is not True
            or confirmation.get("router_id") != row["id"]
            or confirmation.get("expected_sha256") != expected
            or confirmation.get("luci_port") != row["entry_port"]
            or confirmation.get("ssh_port") != row["ssh_entry_port"]
            or confirmation.get("xray_config_unchanged") is not True
            or confirmation.get("apply_performed") is not False
            or confirmation.get("restart_performed") is not False
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or digest == expected):
        raise ValueError("Host Adapter did not confirm the requested read-only retirement")
    return {"router_id": row["id"], "expected_sha256": expected,
            "candidate_sha256": digest, "luci_port": row["entry_port"],
            "ssh_port": row["ssh_entry_port"], "validated": True,
            "apply_performed": False, "restart_performed": False}
